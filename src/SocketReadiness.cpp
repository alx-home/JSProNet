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

#include <jspronet/SocketPlatform.h>
#include <jspronet/SocketReadiness.h>

#ifndef NDEBUG
#   if defined(_WIN32)
#      include <windows.h>
#   elif (defined(__linux__) || defined(__APPLE__))
#      include <pthread.h>
#   endif
#endif

#include <condition_variable>
#include <exception>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <vector>

namespace transport {

class SocketReadiness::Impl : public std::enable_shared_from_this<SocketReadiness::Impl> {
public:
   /**
    * @brief Create the poller and start its thread.
    *
    * @param dispatcher Schedules readiness completions.
    */
   explicit Impl(CompletionDispatcher dispatcher)
      : dispatcher_(std::move(dispatcher)) {}

   /** @brief Start the poller with shared state retained until its thread exits. */
   void Start() {
      thread_ = std::thread([self = shared_from_this()] {
#ifndef NDEBUG
#   if defined(_WIN32)
         HRESULT const result{SetThreadDescription(GetCurrentThread(), L"SocketReadiness")};
         if (FAILED(result)) {
            std::cerr << "Failed to name socket readiness thread: " << result << std::endl;
         }
#   elif (defined(__linux__) || defined(__APPLE__))
#      ifdef __APPLE__
         int const result{pthread_setname_np("SocketReadiness")};
#      else
         int const result{pthread_setname_np(pthread_self(), "SocketReadiness")};
#      endif

         if (result != 0) {
            std::cerr << "Failed to name socket readiness thread: "
                      << std::error_code(result, std::generic_category()).message() << std::endl;
         }
#   endif
#endif

         self->Run();
         {
            std::scoped_lock lock{self->mutex_};
            self->exited_ = true;
         }

         self->cv_.notify_all();
      });
   }

   /**
    * @brief Register a readiness wait.
    *
    * @param socket Socket to monitor.
    * @param event Read or write readiness to monitor.
    *
    * @return A promise for the wait result.
    */
   WPromise<void> Wait(NativeSocket socket, Event event) {
      auto [promise, resolve, reject] = Promise<void>::Create();

      {
         std::scoped_lock lock{mutex_};
         if (stopped_) {
            reject->Apply<std::runtime_error>("Socket readiness poller is stopped");
            return std::move(promise);
         }

         if (!SocketPlatform::Valid(socket)) {
            reject->Apply<std::invalid_argument>("Invalid socket");
            return std::move(promise);
         }

         if (event != Event::READ && event != Event::WRITE) {
            reject->Apply<std::invalid_argument>("Invalid socket readiness event");
            return std::move(promise);
         }

         auto const id = next_id_++;
         pending_.emplace(
           id,
           Waiter{
             .socket_  = socket,
             .event_   = event,
             .resolve_ = std::move(resolve),
             .reject_  = std::move(reject)
           }
         );

         ++revision_;
      }

      platform_.Wake();
      return std::move(promise);
   }

   /**
    * @brief Remove waits and wait for the corresponding poll snapshot to retire.
    *
    * @param socket Socket whose waits should be cancelled.
    */
   void Cancel(NativeSocket socket) {
      std::vector<Waiter> cancelled{};

      std::unique_lock lock{mutex_};
      for (auto it = pending_.begin(); it != pending_.end();) {
         if (it->second.socket_ == socket) {
            cancelled.push_back(std::move(it->second));
            it = pending_.erase(it);
         } else {
            ++it;
         }
      }

      auto const revision = ++revision_;
      platform_.Wake();
      if (std::this_thread::get_id() != reactor_id_) {
         cv_.wait(lock, [&] { return observed_revision_ >= revision || finished_; });
      }
      lock.unlock();

      for (auto& waiter : cancelled) {
         Complete(std::move(waiter), Cancelled());
      }
   }

   /** @brief Stop and join the poller, scheduling rejection of remaining waits. */
   void Stop() {
      bool on_reactor = false;
      {
         std::scoped_lock lock{mutex_};
         stopped_   = true;
         on_reactor = reactor_id_ == std::this_thread::get_id();
      }

      platform_.Wake();
      std::thread joiner;
      {
         std::scoped_lock lock{stop_mutex_};
         if (thread_.joinable()) {
            if (on_reactor) {
               thread_.detach();
            } else {
               joiner = std::move(thread_);
            }
         }
      }

      if (joiner.joinable()) {
         joiner.join();
      } else if (!on_reactor) {
         std::unique_lock lock{mutex_};
         cv_.wait(lock, [&] { return exited_; });
      }
   }

private:
   struct Waiter {
      NativeSocket                            socket_;
      Event                                   event_;
      std::shared_ptr<promise::Resolve<void>> resolve_;
      std::shared_ptr<promise::Reject>        reject_;
   };

   /** @brief Create the exception used for cancelled readiness waits. */
   static std::exception_ptr Cancelled() {
      return std::make_exception_ptr(std::runtime_error("Socket readiness wait cancelled"));
   }

   /**
    * @brief Dispatch a waiter's resolution or rejection.
    *
    * @param waiter Waiter to complete.
    * @param error Error to report, or an empty exception pointer for success.
    */
   void Complete(Waiter waiter, std::exception_ptr error = {}) {
      auto               reject = waiter.reject_;
      std::exception_ptr dispatch_error;
      {
         std::scoped_lock lock{dispatch_mutex_};
         if (!dispatch_error_) {
            try {
               dispatcher_([waiter = std::move(waiter), error]() {
                  if (error) {
                     (*waiter.reject_)(error);
                  } else {
                     (*waiter.resolve_)();
                  }
               });
            } catch (QueueStopped const& exception) {
               std::cerr << "Socket readiness completion failed: " << exception.what() << std::endl;
               dispatch_error_ = std::make_exception_ptr(exception);
            }
         }

         dispatch_error = dispatch_error_;
      }

      if (dispatch_error) {
         (*reject)(dispatch_error);
      }
   }

   /** @brief Poll registered sockets until stopped or a fatal polling error occurs. */
   void Run() {
      std::exception_ptr failure{};
      {
         std::scoped_lock lock{mutex_};
         reactor_id_ = std::this_thread::get_id();
      }

      for (;;) {
         std::vector<SocketPlatform::PollDescriptor> descriptors{};
         std::vector<std::uint64_t>                  ids{};

         {
            std::scoped_lock lock{mutex_};
            observed_revision_ = revision_;
            cv_.notify_all();
            if (stopped_) {
               break;
            }

            descriptors.push_back({.fd = platform_.WakeSocket(), .events = POLLIN, .revents = 0});
            for (auto const& [id, waiter] : pending_) {
               descriptors.push_back(
                 {.fd      = waiter.socket_,
                  .events  = static_cast<short>(waiter.event_ == Event::READ ? POLLIN : POLLOUT),
                  .revents = 0}
               );
               ids.push_back(id);
            }
         }

         int const result = platform_.Poll(descriptors);
         if (result < 0) {
            int const error = SocketPlatform::LastError();
            if (SocketPlatform::Interrupted(error)) {
               continue;
            }

            failure = std::make_exception_ptr(
              std::system_error(error, std::system_category(), "socket readiness poll")
            );
            break;
         }

         if (descriptors.front().revents) {
            try {
               platform_.DrainWake();
            } catch (std::system_error const&) {
               failure = std::current_exception();
               break;
            }
         }

         std::vector<std::pair<Waiter, std::exception_ptr>> ready{};
         {
            std::scoped_lock lock{mutex_};
            for (std::size_t i = 0; i < ids.size(); ++i) {
               auto const events = descriptors[i + 1].revents;
               if (!events) {
                  continue;
               }

               auto it = pending_.find(ids[i]);
               if (it != pending_.end()) {
                  std::exception_ptr error;
                  if (events & POLLNVAL) {
                     error = std::make_exception_ptr(std::runtime_error("Invalid polled socket"));
                  }

                  ready.emplace_back(std::move(it->second), std::move(error));
                  pending_.erase(it);
               }
            }
         }

         for (auto& [waiter, error] : ready) {
            Complete(std::move(waiter), std::move(error));
         }
      }

      std::unordered_map<std::uint64_t, Waiter> pending{};
      {
         std::scoped_lock lock{mutex_};
         stopped_  = true;
         finished_ = true;
         pending.swap(pending_);
         cv_.notify_all();
      }

      for (auto& [id, waiter] : pending) {
         Complete(std::move(waiter), failure ? failure : Cancelled());
      }

      if (failure) {
         try {
            std::rethrow_exception(failure);
         } catch (std::exception const& error) {
            std::cerr << error.what() << std::endl;
         }
      }
   }

   SocketPlatform                            platform_{};
   CompletionDispatcher                      dispatcher_{};
   std::mutex                                mutex_{};
   std::mutex                                stop_mutex_{};
   std::mutex                                dispatch_mutex_{};
   std::exception_ptr                        dispatch_error_{};
   std::condition_variable                   cv_{};
   std::unordered_map<std::uint64_t, Waiter> pending_{};
   std::uint64_t                             next_id_{};
   std::uint64_t                             revision_{};
   std::uint64_t                             observed_revision_{};
   bool                                      stopped_{};
   bool                                      finished_{};
   bool                                      exited_{};
   std::thread::id                           reactor_id_{};
   std::thread                               thread_{};
};

SocketReadiness::SocketReadiness(CompletionDispatcher dispatcher)
   : impl_(std::make_shared<Impl>(std::move(dispatcher))) {
   impl_->Start();
}

SocketReadiness::~SocketReadiness() { impl_->Stop(); }

WPromise<void>
SocketReadiness::Wait(NativeSocket socket, Event event) {
   auto impl = impl_;
   return impl->Wait(socket, event);
}

void
SocketReadiness::Cancel(NativeSocket socket) {
   auto impl = impl_;
   impl->Cancel(socket);
}

void
SocketReadiness::Stop() {
   auto impl = impl_;
   impl->Stop();
}

}  // namespace transport
