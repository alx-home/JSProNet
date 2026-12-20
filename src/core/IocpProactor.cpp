/*
MIT License

Copyright (c) 2026 Alexandre GARCIN

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

#include <jspronet/core/Proactor.h>

#if JSPRONET_HAS_IOCP

#   include "IocpDetail.h"

#   include <algorithm>
#   include <bit>
#   include <condition_variable>
#   include <map>
#   include <mutex>
#   include <system_error>
#   include <thread>
#   include <vector>

namespace transport {
namespace {

/** @brief Completion key that asks a thread to exit; no socket value can collide with it. */
constexpr ULONG_PTR STOP_KEY = static_cast<ULONG_PTR>(-1);

/** @brief Throw the last Win32 error, with context. */
[[noreturn]] void
Throw(char const* what) {
   throw std::system_error{static_cast<int>(::GetLastError()), std::system_category(), what};
}

/**
 * @brief I/O completion port driver.
 *
 * One port, N blocking threads, and one timer thread that implements deadlines. The port handle is
 * created first and closed last, because closing it discards queued completions - and a discarded
 * completion means a waiting coroutine that never resumes.
 */
class IocpProactor final : public IIoProactor {
public:
   explicit IocpProactor(std::size_t threads)
      : port_(::CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0)) {
      if (port_ == nullptr) {
         Throw("CreateIoCompletionPort");
      }

      auto const count = std::max<std::size_t>(threads, 1);
      threads_.reserve(count);
      for (std::size_t i = 0; i < count; ++i) {
         threads_.emplace_back([this]() {
            Run();
         });
      }

      timer_ = std::jthread{[this](std::stop_token token) {
         RunTimer(token);
      }};
   }

   ~IocpProactor() override { Stop(); }

   IocpProactor(IocpProactor const&)            = delete;
   IocpProactor& operator=(IocpProactor const&) = delete;
   IocpProactor(IocpProactor&&)                 = delete;
   IocpProactor& operator=(IocpProactor&&)      = delete;

   void Associate(NativeSocket socket) noexcept(false) override {
      auto const key    = static_cast<ULONG_PTR>(socket);
      auto const handle = std::bit_cast<HANDLE>(static_cast<std::uintptr_t>(socket));
      if (::CreateIoCompletionPort(handle, port_, key, 0) == nullptr) {
         Throw("CreateIoCompletionPort (associate)");
      }
   }

   std::uint64_t
   Schedule(std::chrono::steady_clock::time_point when, std::function<void()> callback) override {
      std::scoped_lock lock{timer_mutex_};
      if (stopping_) {
         return 0;
      }

      auto const token = ++timer_sequence_;
      auto       entry = timers_.emplace(TimerKey{when, token}, std::move(callback)).first;
      index_.emplace(token, entry);

      timer_cv_.notify_one();
      return token;
   }

   void Cancel(std::uint64_t token) noexcept override {
      if (token == 0) {
         return;
      }

      std::scoped_lock lock{timer_mutex_};

      // The entry itself is erased, not just its callback. Leaving the node queued until it would
      // have fired makes pending timers grow with the request rate times the timeout - which at
      // 100k requests per second and a 10 s deadline is hundreds of megabytes, and is exactly the
      // leak the soak harness reported.
      if (auto it = index_.find(token); it != index_.end()) {
         timers_.erase(it->second);
         index_.erase(it);
      }
   }

   void Stop() noexcept override {
      if (stopping_.exchange(true)) {
         return;
      }

      // Wake every completion thread: they block indefinitely, so a posted packet is the only way
      // to make them re-check the flag.
      for (std::size_t i = 0; i < threads_.size(); ++i) {
         ::PostQueuedCompletionStatus(port_, 0, STOP_KEY, nullptr);
      }

      for (auto& thread : threads_) {
         if (thread.joinable()) {
            thread.join();
         }
      }

      timer_.request_stop();
      timer_cv_.notify_all();
      if (timer_.joinable()) {
         timer_.join();
      }

      // Only now: closing the port first would discard completions that transports are awaiting.
      if (port_ != nullptr) {
         ::CloseHandle(port_);
         port_ = nullptr;
      }
   }

   [[nodiscard]] std::size_t Threads() const noexcept override { return threads_.size(); }

private:
   /** @brief Block on the port and settle whatever completes. */
   void Run() {
      for (;;) {
         DWORD        bytes = 0;
         ULONG_PTR    key   = 0;
         LPOVERLAPPED over  = nullptr;

         auto const ok = ::GetQueuedCompletionStatus(port_, &bytes, &key, &over, INFINITE);

         if (over == nullptr) {
            // A null overlapped is a wake-up packet, not an I/O completion.
            if (key == STOP_KEY || stopping_) {
               return;
            }
            continue;
         }

         auto* operation =
           std::bit_cast<detail::IocpOperation*>(std::bit_cast<std::uintptr_t>(over));

         // Moved out before the call: settling may drop the last reference to the operation, and
         // the callable must not be reached through a destroyed object.
         auto settle = std::move(operation->complete_);
         auto error  = ok ? 0 : static_cast<int>(::GetLastError());

         try {
            if (settle) {
               settle(static_cast<std::uint32_t>(bytes), error);
            }
         } catch (...) {
            // A completion handler that throws would take the thread down with it; there is no
            // caller to report to at this point.
            static_cast<void>(0);
         }
      }
   }

   /** @brief Fire scheduled callbacks when their deadline arrives. */
   void RunTimer(std::stop_token token) {
      std::unique_lock lock{timer_mutex_};

      while (!token.stop_requested()) {
         if (timers_.empty()) {
            timer_cv_.wait(lock, token, [this] {
               return !timers_.empty();
            });
            continue;
         }

         // `wait_until` re-checks the predicate under the lock, so a callback cancelled or a new
         // earlier deadline inserted while waiting is handled on the next pass.
         timer_cv_.wait_until(lock, token, timers_.begin()->first.first, [] {
            return false;
         });

         auto const                         now = std::chrono::steady_clock::now();
         std::vector<std::function<void()>> ready{};

         while (!timers_.empty() && timers_.begin()->first.first <= now) {
            auto it = timers_.begin();
            ready.push_back(std::move(it->second));
            index_.erase(it->first.second);
            timers_.erase(it);
         }

         lock.unlock();
         for (auto& callback : ready) {
            try {
               callback();
            } catch (...) {
               // One misbehaving deadline callback must not stop the timer thread from firing
               // the remaining deadlines.
               static_cast<void>(0);
            }
         }
         lock.lock();
      }
   }

   HANDLE                      port_{nullptr};
   std::vector<std::jthread>   threads_{};
   std::jthread                timer_{};
   std::mutex                  timer_mutex_{};
   std::condition_variable_any timer_cv_{};

   /** @brief Deadline key: the time first, so the map is ordered by expiry, then a unique token. */
   using TimerKey = std::pair<std::chrono::steady_clock::time_point, std::uint64_t>;

   std::map<TimerKey, std::function<void()>> timers_{};
   /** @brief Token to entry, so a completion can erase its own deadline in O(log n). */
   std::map<std::uint64_t, std::map<TimerKey, std::function<void()>>::iterator> index_{};
   std::uint64_t                                                                timer_sequence_{0};
   std::atomic<bool>                                                            stopping_{false};
};

}  // namespace

std::shared_ptr<IIoProactor>
MakeIocpProactor(std::size_t threads) noexcept(false) {
   return std::make_shared<IocpProactor>(threads);
}

}  // namespace transport

#endif
