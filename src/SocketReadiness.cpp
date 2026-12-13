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
         auto const processed = [&] { return observed_revision_ >= revision || finished_; };
         cv_.wait(lock, processed);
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

      if (on_reactor) {
         // A reactor cannot join itself: the owner reports the failure on its next Stop().
         return;
      }

      if (joiner.joinable()) {
         joiner.join();
      } else {
         std::unique_lock lock{mutex_};
         auto const       exited = [&] { return exited_; };
         cv_.wait(lock, exited);
      }

      // Reported here rather than from the reactor thread: printing `what()` from the reactor
      // races with the owner releasing the very same exception object once its wait completes.
      ReportStoredFailure();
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

   /** @brief Outcome of one reactor cycle. */
   enum class CycleOutcome {
      /** @brief Sockets were polled, ready waiters must be completed. */
      READY,
      /** @brief The interrupt was spurious, poll again immediately. */
      RETRY,
      /** @brief The reactor must shut down. */
      STOP,
   };

   /** @brief Descriptors and ids collected for one poll cycle. */
   struct Cycle {
      /** @brief Descriptors handed to `poll`, the wake socket first. */
      std::vector<SocketPlatform::PollDescriptor> descriptors{};
      /** @brief Pending waiter ids, aligned with `descriptors[1..]`. */
      std::vector<std::uint64_t> ids{};
      /** @brief Whether the reactor was asked to stop. */
      bool stop{};
   };

   /** @brief Record the reactor thread. */
   void MarkReactor() {
      std::scoped_lock lock{mutex_};
      reactor_id_ = std::this_thread::get_id();
   }

   /**
    * @brief Collect the descriptors to poll for the next cycle.
    *
    * Publishes the current revision before blocking in `poll`, which is what `Wake()` waits for.
    *
    * @return The cycle, flagged `stop` when shutdown was requested.
    */
   Cycle NextCycle() {
      Cycle cycle{};
      std::scoped_lock lock{mutex_};

      // Publish the revision *before* the stop check: a waiter must observe that this cycle has
      // started even when it is the cycle that shuts the reactor down.
      observed_revision_ = revision_;
      cv_.notify_all();

      if (stopped_) {
         cycle.stop = true;
         return cycle;
      }

      cycle.descriptors.push_back({.fd = platform_.WakeSocket(), .events = POLLIN, .revents = 0});
      for (auto const& [id, waiter] : pending_) {
         cycle.descriptors.push_back(
           {.fd      = waiter.socket_,
            .events  = static_cast<short>(waiter.event_ == Event::READ ? POLLIN : POLLOUT),
            .revents = 0}
         );
         cycle.ids.push_back(id);
      }

      return cycle;
   }

   /**
    * @brief Poll once and report a fatal error, if any.
    *
    * @param cycle Descriptors to poll.
    * @param failure Receives the failure to report on shutdown.
    *
    * @return The cycle outcome.
    */
   CycleOutcome PollOnce(Cycle& cycle, std::exception_ptr& failure) {
      if (platform_.Poll(cycle.descriptors) < 0) {
         return PollFailure(failure);
      }

      return DrainWake(cycle, failure);
   }

   /**
    * @brief Translate a negative poll result.
    *
    * @param failure Receives the failure to report on shutdown.
    *
    * @return `RETRY` for a spurious interrupt, `STOP` otherwise.
    */
   static CycleOutcome PollFailure(std::exception_ptr& failure) {
      int const error = SocketPlatform::LastError();
      if (SocketPlatform::Interrupted(error)) {
         return CycleOutcome::RETRY;
      }

      failure = std::make_exception_ptr(
        std::system_error(error, std::system_category(), "socket readiness poll")
      );
      return CycleOutcome::STOP;
   }

   /**
    * @brief Clear the wake socket when it is readable.
    *
    * @param cycle Polled descriptors.
    * @param failure Receives the failure to report on shutdown.
    *
    * @return `READY` when the cycle can continue, `STOP` when draining failed.
    */
   CycleOutcome DrainWake(Cycle const& cycle, std::exception_ptr& failure) {
      if (!cycle.descriptors.front().revents) {
         return CycleOutcome::READY;
      }

      try {
         platform_.DrainWake();
         return CycleOutcome::READY;
      } catch (std::system_error const&) {
         failure = std::current_exception();
         return CycleOutcome::STOP;
      }
   }

   /**
    * @brief Remove and complete every waiter the poll reported as ready.
    *
    * @param cycle Polled descriptors.
    */
   void CompleteReady(Cycle const& cycle) {
      std::vector<std::pair<Waiter, std::exception_ptr>> ready{};
      {
         std::scoped_lock lock{mutex_};
         for (std::size_t i = 0; i < cycle.ids.size(); ++i) {
            auto const events = cycle.descriptors[i + 1].revents;
            if (events) {
               TakeReady(cycle.ids[i], events, ready);
            }
         }
      }

      for (auto& [waiter, error] : ready) {
         Complete(std::move(waiter), std::move(error));
      }
   }

   /**
    * @brief Move one pending waiter out of the registry, with the error its events imply.
    *
    * @param id Waiter id.
    * @param events Reported poll events.
    * @param ready Destination list.
    */
   void TakeReady(
     std::uint64_t                                       id,
     short                                               events,
     std::vector<std::pair<Waiter, std::exception_ptr>>& ready
   ) {
      auto const it = pending_.find(id);
      if (it == pending_.end()) {
         return;
      }

      std::exception_ptr error;
      if (events & POLLNVAL) {
         error = std::make_exception_ptr(std::runtime_error("Invalid polled socket"));
      }

      ready.emplace_back(std::move(it->second), std::move(error));
      pending_.erase(it);
   }

   /**
    * @brief Mark the reactor stopped and fail whatever was still pending.
    *
    * @param failure Failure to report to the remaining waiters and on the console.
    */
   void Shutdown(std::exception_ptr const& failure) {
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

      // Reported by Stop() once this thread has been joined, see Stop().
   }

   /** @brief Report the failure that stopped the reactor, if any, exactly once. */
   void ReportStoredFailure() {
      std::exception_ptr failure{};
      {
         std::scoped_lock lock{mutex_};
         failure  = failure_;
         failure_ = {};
      }

      ReportFailure(failure);
   }

   /**
    * @brief Print the failure that stopped the reactor.
    *
    * @param failure Failure to report, or an empty pointer.
    */
   static void ReportFailure(std::exception_ptr const& failure) {
      if (!failure) {
         return;
      }

      try {
         std::rethrow_exception(failure);
      } catch (std::exception const& error) {
         std::cerr << error.what() << std::endl;
      }
   }

   /** @brief Poll registered sockets until stopped or a fatal polling error occurs. */
   void Run() {
      std::exception_ptr failure{};
      MarkReactor();

      for (;;) {
         auto cycle = NextCycle();
         if (cycle.stop) {
            break;
         }

         auto const outcome = PollOnce(cycle, failure);
         if (outcome == CycleOutcome::STOP) {
            break;
         }

         if (outcome == CycleOutcome::RETRY) {
            continue;
         }

         CompleteReady(cycle);
      }

      Shutdown(failure);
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
   std::exception_ptr                        failure_{};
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
