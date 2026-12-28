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

#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/Observability.h>
#include <jspronet/core/SocketReadiness.h>

#ifndef NDEBUG
#   if defined(_WIN32)
#      include <windows.h>
#   elif (defined(__linux__) || defined(__APPLE__))
#      include <pthread.h>
#   endif
#endif

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <mutex>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace transport {
namespace {

/** @brief A single registered readiness wait. */
struct Waiter {
   NativeSocket                            socket_;
   SocketReadiness::Event                  event_;
   std::shared_ptr<promise::Resolve<void>> resolve_;
   std::shared_ptr<promise::Reject>        reject_;
   /** @brief Absolute point after which this wait is rejected; epoch means unbounded. */
   std::chrono::steady_clock::time_point deadline_{};
};

/** @brief Outcome of one reactor cycle. */
enum class CycleOutcome {
   /** @brief Sockets were polled, ready waiters must be completed. */
   READY,
   /** @brief The interrupt was spurious, poll again immediately. */
   RETRY,
   /** @brief The reactor must shut down. */
   STOP,
};

/** @brief Default blocking budget for a poll cycle when no waiter deadline is nearer. */
constexpr std::int64_t DEFAULT_POLL_TIMEOUT_MS = 1000;

/** @brief Descriptors and ids collected for one poll cycle. */
struct Cycle {
   /** @brief Descriptors handed to `poll`, the wake socket first. */
   std::vector<SocketPlatform::PollDescriptor> descriptors_{};
   /** @brief Pending waiter ids, aligned with `descriptors[1..]`. */
   std::vector<std::uint64_t> ids_{};
   /** @brief Whether the reactor was asked to stop. */
   bool stop_{};
   /** @brief Blocking budget for this cycle, shortened to the nearest waiter deadline. */
   std::chrono::milliseconds timeout_{DEFAULT_POLL_TIMEOUT_MS};
   /** @brief Registry revision this cycle was snapshotted from. */
   std::uint64_t revision_{};
};

/**
 * @brief Create the exception used for cancelled readiness waits.
 *
 * @return The exception to reject a cancelled wait with.
 *
 * @throws std::bad_alloc if the exception object cannot be allocated.
 */
std::exception_ptr
Cancelled() noexcept(false) {
   return std::make_exception_ptr(std::runtime_error("Socket readiness wait cancelled"));
}

/**
 * @brief Name the poller thread so it shows up in a debugger and in crash dumps.
 *
 * Reports through `ReportDiagnostic`, which never throws, so a failure to name the thread cannot
 * escape as an exception.
 */
void
NamePollerThread() noexcept {
#ifndef NDEBUG
#   if defined(_WIN32)
   HRESULT const result{SetThreadDescription(GetCurrentThread(), L"SocketReadiness")};
   if (FAILED(result)) {
      // Formatting the diagnostic allocates; naming the thread is best-effort, so a failure to
      // build the message must not escape a noexcept function.
      try {
         ReportDiagnostic(
           LogLevel::WARNING, "Failed to name socket readiness thread: " + std::to_string(result)
         );
      } catch (...) {
         static_cast<void>(0);
      }
   }
#   elif (defined(__linux__) || defined(__APPLE__))
#      ifdef __APPLE__
   int const result{pthread_setname_np("SocketReadiness")};
#      else
   int const result{pthread_setname_np(pthread_self(), "SocketReadiness")};
#      endif

   if (result != 0) {
      try {
         ReportDiagnostic(
           LogLevel::WARNING,
           "Failed to name socket readiness thread: "
             + std::error_code(result, std::generic_category()).message()
         );
      } catch (...) {
         static_cast<void>(0);
      }
   }
#   endif
#endif
}

/**
 * @brief Translate a negative poll result.
 *
 * @param failure Receives the failure to report on shutdown.
 *
 * @return `RETRY` for a spurious interrupt, `STOP` otherwise.
 *
 * @throws std::bad_alloc if the failure cannot be stored.
 */
CycleOutcome
PollFailure(std::exception_ptr& failure) noexcept(false) {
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
 * @param platform Poller primitives owning the wake socket.
 * @param cycle Polled descriptors.
 * @param failure Receives the failure to report on shutdown.
 *
 * @return `READY` when the cycle can continue, `STOP` when draining failed.
 *
 * @throws std::bad_alloc if the drain failure cannot be stored.
 */
CycleOutcome
DrainWake(IIoBackend const& backend, Cycle const& cycle, std::exception_ptr& failure) noexcept(
  false
) {
   if (!cycle.descriptors_.front().revents) {
      return CycleOutcome::READY;
   }

   try {
      backend.Drain();
      return CycleOutcome::READY;
   } catch (std::system_error const&) {
      failure = std::current_exception();
      return CycleOutcome::STOP;
   }
}

/**
 * @brief Error implied by the poll events of a ready waiter.
 *
 * @param events Reported poll events.
 *
 * @return The error to report, or an empty pointer when the socket is still usable.
 *
 * @throws std::bad_alloc if the error object cannot be allocated.
 */
std::exception_ptr
ReadinessError(short events) noexcept(false) {
   if (events & POLLNVAL) {
      return std::make_exception_ptr(std::runtime_error("Invalid polled socket"));
   }

   return {};
}

/**
 * @brief Print the failure that stopped the reactor.
 *
 * @param failure Failure to report, or an empty pointer.
 *
 * Reports through `ReportDiagnostic`, which never throws, and swallows non-standard exceptions
 * so it cannot throw either.
 */
void
ReportFailure(std::exception_ptr const& failure) noexcept {
   if (!failure) {
      return;
   }

   try {
      std::rethrow_exception(failure);
   } catch (std::exception const& error) {
      ReportDiagnostic(LogLevel::ERR, error.what());
   } catch (...) {
      ReportDiagnostic(LogLevel::ERR, "Socket readiness poller stopped on an unknown failure");
   }
}

/**
 * @brief Pending readiness waits, with the revision handshake that keeps cancellation in step
 *        with the poll cycle.
 *
 * Holding the shared state here leaves the poller with nothing but polling and completion logic.
 */
class WaitRegistry {
public:
   /**
    * @brief Install the clock deadlines are measured with.
    *
    * @param clock Time source; must not be null.
    *
    * @note Called once, before the poller thread starts, so no synchronisation is needed.
    */
   void SetClock(std::shared_ptr<Clock> clock) noexcept { clock_ = std::move(clock); }

   /** @brief Read the deadline clock. */
   std::chrono::steady_clock::time_point Now() const noexcept { return clock_->Now(); }
   /**
    * @brief Register a wait, rejecting it when it cannot be served.
    *
    * @param socket Socket to monitor.
    * @param event Read or write readiness to monitor.
    * @param resolve Resolution of the wait.
    * @param reject Rejection of the wait.
    *
    * @return Whether the poller must be woken. That is only needed when it is already parked in
    *         `poll`: a running poller takes a fresh snapshot for its next cycle anyway, so waking
    * it would cost a syscall for nothing. This is what makes registering N waits cost one wake
    *         instead of N.
    *
    * @throws std::bad_alloc if the wait cannot be stored.
    */
   bool Register(
     NativeSocket                            socket,
     SocketReadiness::Event                  event,
     std::shared_ptr<promise::Resolve<void>> resolve,
     std::shared_ptr<promise::Reject>        reject,
     std::chrono::steady_clock::time_point   deadline = {}
   ) noexcept(false) {
      std::scoped_lock lock{mutex_};

      if (auto error = Rejection(socket, event)) {
         (*reject)(error);
         return false;
      }

      pending_.emplace(
        next_id_++,
        Waiter{
          .socket_   = socket,
          .event_    = event,
          .resolve_  = std::move(resolve),
          .reject_   = std::move(reject),
          .deadline_ = deadline
        }
      );

      ++revision_;
      return parked_;
   }

   /**
    * @brief Remove every wait registered for a socket.
    *
    * @param socket Socket whose waits should be cancelled.
    * @param revision Receives the revision that no longer contains them.
    * @param wake Receives whether the poller must be woken to observe that revision.
    *
    * @return The removed waits.
    *
    * @throws std::bad_alloc if the removed waits cannot be collected.
    */
   std::vector<Waiter>
   TakeCancelled(NativeSocket socket, std::uint64_t& revision, bool& wake) noexcept(false) {
      std::vector<Waiter> cancelled{};
      std::scoped_lock    lock{mutex_};

      for (auto it = pending_.begin(); it != pending_.end();) {
         if (it->second.socket_ == socket) {
            cancelled.push_back(std::move(it->second));
            it = pending_.erase(it);
         } else {
            ++it;
         }
      }

      revision = ++revision_;
      wake     = parked_;
      return cancelled;
   }

   /** @brief Mark the poller as running again, after `poll` returned. */
   void MarkAwake() noexcept {
      std::scoped_lock lock{mutex_};
      parked_ = false;
   }

   /**
    * @brief Wait until the poller has prepared a cycle that observed the given revision.
    *
    * @param revision Revision to wait for.
    *
    * @note A prepared cycle has already synchronised the backend's kernel registrations, so once
    *       this returns the poller will not issue any backend call referring to a descriptor that
    *       the revision removed.
    */
   void WaitForRevision(std::uint64_t revision) noexcept {
      std::unique_lock lock{mutex_};
      if (std::this_thread::get_id() == reactor_id_) {
         return;
      }

      cv_.wait(lock, [this, revision] {
         return observed_revision_ >= revision || finished_;
      });
   }

   /**
    * @brief Publish that a snapshot's backend registrations have been applied.
    *
    * @param revision Revision recorded in the snapshot that was just prepared.
    */
   void PublishRevision(std::uint64_t revision) noexcept {
      std::scoped_lock lock{mutex_};
      observed_revision_ = std::max(observed_revision_, revision);
      cv_.notify_all();
   }

   /**
    * @brief Snapshot the registered waits for one poll cycle.
    *
    * Records the revision the cycle was built from; the reactor publishes it through
    * `PublishRevision()` once the backend prepared the snapshot, which is what
    * `WaitForRevision()` waits for.
    *
    * @param wake_socket Descriptor the poller wakes on.
    *
    * @return The descriptors and ids to poll, flagged `stop` when shutdown was requested.
    *
    * @throws std::bad_alloc if the snapshot cannot be built.
    */
   Cycle Snapshot(NativeSocket wake_socket) noexcept(false) {
      Cycle            cycle{};
      std::scoped_lock lock{mutex_};

      cycle.revision_ = revision_;

      if (stopped_) {
         cycle.stop_ = true;
         return cycle;
      }

      cycle.descriptors_.push_back({.fd = wake_socket, .events = POLLIN, .revents = 0});
      auto nearest = std::chrono::steady_clock::time_point::max();

      for (auto const& [id, waiter] : pending_) {
         cycle.descriptors_.push_back(
           {.fd = waiter.socket_,
            .events =
              static_cast<short>(waiter.event_ == SocketReadiness::Event::READ ? POLLIN : POLLOUT),
            .revents = 0}
         );
         cycle.ids_.push_back(id);

         if (waiter.deadline_ != std::chrono::steady_clock::time_point{}) {
            nearest = std::min(nearest, waiter.deadline_);
         }
      }

      // Wake up in time to reject the nearest deadline, instead of sleeping through it: this is
      // what turns a registered timeout into an actual bound rather than a best effort.
      if (nearest != std::chrono::steady_clock::time_point::max()) {
         auto const remaining = nearest - clock_->Now();
         auto const budget    = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
         cycle.timeout_       = std::clamp(budget, std::chrono::milliseconds{0}, cycle.timeout_);
      }

      // Set under the same lock as the snapshot: a wait registered from here on sees `parked_` and
      // wakes the poller, while one registered before is already covered by this cycle.
      parked_ = true;
      return cycle;
   }

   /**
    * @brief Remove the waits whose deadline has passed.
    *
    * @return The expired waits, each rejected with `ErrorCode::TIMEOUT`.
    *
    * @throws std::bad_alloc if the expired waits cannot be collected.
    */
   std::vector<std::pair<Waiter, std::exception_ptr>> TakeExpired() noexcept(false) {
      std::vector<std::pair<Waiter, std::exception_ptr>> expired{};
      std::scoped_lock                                   lock{mutex_};

      auto const now = clock_->Now();
      for (auto it = pending_.begin(); it != pending_.end();) {
         if (
           it->second.deadline_ != std::chrono::steady_clock::time_point{}
           && it->second.deadline_ <= now
         ) {
            expired.emplace_back(
              std::move(it->second),
              std::make_exception_ptr(
                TransportError{ErrorCode::TIMEOUT, "Socket readiness wait timed out"}
              )
            );

            it = pending_.erase(it);
         } else {
            ++it;
         }
      }

      return expired;
   }

   /**
    * @brief Remove the waits the poll reported as ready.
    *
    * @param cycle Polled descriptors.
    *
    * @return The removed waits, each with the error its events imply.
    *
    * @throws std::bad_alloc if the ready waits cannot be collected.
    */
   std::vector<std::pair<Waiter, std::exception_ptr>> TakeReady(Cycle const& cycle) noexcept(
     false
   ) {
      std::vector<std::pair<Waiter, std::exception_ptr>> ready{};
      std::scoped_lock                                   lock{mutex_};

      for (std::size_t i = 0; i < cycle.ids_.size(); ++i) {
         auto const events = cycle.descriptors_.at(i + 1).revents;
         if (!events) {
            continue;
         }

         auto const it = pending_.find(cycle.ids_.at(i));
         if (it == pending_.end()) {
            continue;
         }

         auto error = ReadinessError(events);
         ready.emplace_back(std::move(it->second), std::move(error));
         pending_.erase(it);
      }

      return ready;
   }

   /**
    * @brief Mark the poller stopped and hand over whatever was still pending.
    *
    * @return The waits that still have to be completed.
    *
    * @throws std::bad_alloc if the pending waits cannot be handed over.
    */
   std::unordered_map<std::uint64_t, Waiter> TakePending() noexcept(false) {
      std::unordered_map<std::uint64_t, Waiter> pending{};
      std::scoped_lock                          lock{mutex_};

      stopped_  = true;
      finished_ = true;
      pending.swap(pending_);
      cv_.notify_all();

      return pending;
   }

   /** @brief Record the poller thread, so waits can tell whether they run on it. */
   void MarkReactor() noexcept {
      std::scoped_lock lock{mutex_};
      reactor_id_ = std::this_thread::get_id();
   }

   /**
    * @brief Whether the calling thread is the poller thread.
    *
    * @return True when called from the poller thread.
    */
   [[nodiscard]] bool OnReactor() const noexcept {
      std::scoped_lock lock{mutex_};
      return reactor_id_ == std::this_thread::get_id();
   }

   /** @brief Ask the poller to shut down. */
   void MarkStopped() noexcept {
      std::scoped_lock lock{mutex_};
      stopped_ = true;
   }

   /** @brief Record that the poller thread is about to exit. */
   void MarkExited() noexcept {
      {
         std::scoped_lock lock{mutex_};
         exited_ = true;
      }

      cv_.notify_all();
   }

   /** @brief Wait until the poller thread has exited. */
   void WaitExited() noexcept {
      std::unique_lock lock{mutex_};
      cv_.wait(lock, [this] {
         return exited_;
      });
   }

private:
   /**
    * @brief Reason a wait request cannot be registered, if any.
    *
    * @param socket Socket to monitor.
    * @param event Read or write readiness to monitor.
    *
    * @return The rejection to report, or an empty pointer when the wait is valid.
    *
    * @throws std::bad_alloc if the rejection object cannot be allocated.
    */
   [[nodiscard]] std::exception_ptr
   Rejection(NativeSocket socket, SocketReadiness::Event event) const noexcept(false) {
      if (stopped_) {
         return std::make_exception_ptr(std::runtime_error("Socket readiness poller is stopped"));
      }

      if (!SocketPlatform::Valid(socket)) {
         return std::make_exception_ptr(std::invalid_argument("Invalid socket"));
      }

      if (event != SocketReadiness::Event::READ && event != SocketReadiness::Event::WRITE) {
         return std::make_exception_ptr(std::invalid_argument("Invalid socket readiness event"));
      }

      return {};
   }

   mutable std::mutex mutex_{};
   /** @brief Time source for deadlines; set by the owning poller before it starts. */
   std::shared_ptr<Clock> clock_{MakeSystemClock()};

   std::condition_variable                   cv_{};
   std::unordered_map<std::uint64_t, Waiter> pending_{};
   std::uint64_t                             next_id_{};
   std::uint64_t                             revision_{};
   std::uint64_t                             observed_revision_{};
   std::thread::id                           reactor_id_{};
   bool                                      stopped_{};
   bool                                      finished_{};
   bool                                      exited_{};
   /** @brief Whether the poller is blocked (or about to block) in `poll`. Guarded by `mutex_`. */
   bool parked_{};
};

/**
 * @brief Hands settled waits to the completion dispatcher, one task per batch or per waiter.
 *
 * Kept apart from the poller so the poller reads as a reactor loop and this as the
 * dispatch-once-and-latch-the-failure policy it is. Every completion goes through the dispatcher
 * as one task; once the dispatcher has reported `QueueStopped`, later attempts fail immediately
 * with the same error instead of calling into a stopped pool.
 */
class Completions {
public:
   /**
    * @param dispatcher Schedules completion tasks; must outlive this object.
    */
   explicit Completions(SocketReadiness::CompletionDispatcher dispatcher) noexcept
      : dispatcher_{std::move(dispatcher)} {}

   /**
    * @brief Complete a whole batch of waiters with one dispatch.
    *
    * This is the hot path when several sockets become ready in the same poll cycle. Dispatching
    * each waiter separately would wake a pool worker per completion; one task per cycle turns N
    * cross-thread wake-ups into one, which is exactly what the 64-socket benchmark measures.
    *
    * @param batch Waiters to complete, each with the error to report (empty for success).
    *
    * @throws std::bad_alloc if the completion work cannot be allocated.
    */
   void CompleteBatch(std::vector<std::pair<Waiter, std::exception_ptr>> batch) noexcept(false) {
      if (batch.empty()) {
         return;
      }

      // Keep the rejects reachable: the batch itself is moved into the dispatched task.
      std::vector<std::shared_ptr<promise::Reject>> rejects{};
      rejects.reserve(batch.size());
      for (auto const& [waiter, error] : batch) {
         rejects.push_back(waiter.reject_);
      }

      if (auto const dispatch_error = DispatchBatch(std::move(batch))) {
         for (auto const& reject : rejects) {
            (*reject)(dispatch_error);
         }
      }
   }

   /**
    * @brief Dispatch one waiter resolution or rejection.
    *
    * @param waiter Waiter to complete.
    * @param error Error to report, or an empty exception pointer for success.
    *
    * @throws std::bad_alloc if the completion work cannot be allocated.
    */
   void Complete(Waiter waiter, std::exception_ptr error = {}) noexcept(false) {
      auto const         reject = waiter.reject_;
      std::exception_ptr failure{};
      {
         std::scoped_lock lock{dispatch_mutex_};
         TryDispatchLocked([waiter = std::move(waiter), error]() {
            if (error) {
               (*waiter.reject_)(error);
            } else {
               (*waiter.resolve_)();
            }
         });
         failure = dispatch_error_;
      }

      if (failure) {
         (*reject)(failure);
      }
   }

private:
   /**
    * @brief Hand a whole batch to the dispatcher as one task.
    *
    * @param batch Waiters to complete, each with the error to report.
    *
    * @return The dispatch failure, or an empty pointer when the batch was accepted.
    *
    * @throws std::bad_alloc if the dispatched task cannot be allocated.
    */
   std::exception_ptr DispatchBatch(
     std::vector<std::pair<Waiter, std::exception_ptr>> batch
   ) noexcept(false) {
      std::scoped_lock lock{dispatch_mutex_};
      TryDispatchLocked([batch = std::move(batch)]() {
         for (auto const& [waiter, error] : batch) {
            if (error) {
               (*waiter.reject_)(error);
            } else {
               (*waiter.resolve_)();
            }
         }
      });

      return dispatch_error_;
   }

   /**
    * @brief Run @p task on the dispatcher unless an earlier dispatch has already failed.
    *
    * @param task Completion work to dispatch.
    *
    * @throws std::bad_alloc if the dispatcher's queue cannot be allocated.
    *
    * @note Caller holds `dispatch_mutex_`. A `QueueStopped` failure is latched rather than thrown:
    *       the waiters it concerned are rejected by the caller with `dispatch_error_`.
    */
   template <class TASK>
   void TryDispatchLocked(TASK&& task) noexcept(false) {
      if (dispatch_error_) {
         return;
      }

      try {
         dispatcher_(std::forward<TASK>(task));
      } catch (QueueStopped const& exception) {
         ReportDiagnostic(
           LogLevel::ERR, std::string{"Socket readiness completion failed: "} + exception.what()
         );
         dispatch_error_ = std::make_exception_ptr(exception);
      }
   }

   SocketReadiness::CompletionDispatcher dispatcher_{};
   std::mutex                            dispatch_mutex_{};
   std::exception_ptr                    dispatch_error_{};
};

}  // namespace

class SocketReadiness::Impl : public std::enable_shared_from_this<SocketReadiness::Impl> {
public:
   /**
    * @brief Create the poller and start its thread.
    *
    * @param dispatcher Schedules readiness completions.
    *
    * @throws std::bad_alloc if the dispatcher cannot be stored.
    */
   Impl(
     CompletionDispatcher        dispatcher,
     std::shared_ptr<Metrics>    metrics,
     std::shared_ptr<IIoBackend> backend,
     std::shared_ptr<Clock>      clock
   ) noexcept(false)
      : io_(backend ? std::move(backend) : MakeDefaultIoBackend())
      , metrics_(std::move(metrics))
      , completions_(std::move(dispatcher)) {
      // The registry measures deadlines, so it must read the same clock as the poller.
      registry_.SetClock(clock ? std::move(clock) : MakeSystemClock());
   }
   std::string_view BackendName() const noexcept { return io_ ? io_->Name() : "none"; }

   /** @brief Read the clock this poller measures deadlines with. */
   std::chrono::steady_clock::time_point Now() const noexcept { return registry_.Now(); }
   /**
    * @brief Start the poller with shared state retained until its thread exits.
    *
    * @throws std::system_error if the poller thread cannot be started.
    */
   void Start() noexcept(false) {
      thread_ = std::thread([self = shared_from_this()] {
         NamePollerThread();

         self->registry_.MarkReactor();
         self->Run();
         self->registry_.MarkExited();
      });
   }

   /**
    * @brief Register a readiness wait.
    *
    * @param socket Socket to monitor.
    * @param event Read or write readiness to monitor.
    *
    * @return A promise for the wait result.
    *
    * @throws std::bad_alloc if the wait or its promise cannot be allocated.
    */
   Promise<void> Wait(
     NativeSocket                          socket,
     Event                                 event,
     std::chrono::steady_clock::time_point deadline
   ) noexcept(false) {
      auto [promise, resolve, reject] = Promise<void>::Create();
      if (registry_.Register(socket, event, std::move(resolve), std::move(reject), deadline)) {
         io_->Wake();
      }

      return std::move(promise);
   }

   /**
    * @brief Remove waits and wait for the corresponding poll snapshot to retire.
    *
    * Cancellation is called from destructors and other `noexcept` shutdown paths, so allocation
    * failures are contained here: they are reported and the caller still returns safely. If the
    * registry cannot allocate the removal list the waits simply stay pending (a later poll or
    * `Stop()` resolves them); if dispatching a rejection fails the waiter is rejected directly on
    * the calling thread so it cannot be left pending forever.
    *
    * @param socket Socket whose waits should be cancelled.
    */
   void Cancel(NativeSocket socket) noexcept {
      try {
         std::uint64_t       revision{};
         bool                wake{};
         std::vector<Waiter> cancelled = registry_.TakeCancelled(socket, revision, wake);

         if (wake) {
            io_->Wake();
         }

         registry_.WaitForRevision(revision);

         for (auto& waiter : cancelled) {
            auto const reject = waiter.reject_;
            try {
               completions_.Complete(std::move(waiter), Cancelled());
            } catch (...) {
               ReportDiagnostic(LogLevel::ERR, "Socket readiness cancellation dispatch failed");
               (*reject)(Cancelled());
            }
         }
      } catch (...) {
         ReportDiagnostic(LogLevel::ERR, "Socket readiness cancellation failed");
      }
   }

   /** @brief Stop and join the poller, scheduling rejection of remaining waits. */
   void Stop() noexcept {
      if (RequestStop()) {
         return;
      }

      AwaitExit();
      ReportStoredFailure();
   }

private:
   /**
    * @brief Ask the poller to stop, detaching its thread when called from that thread.
    *
    * @return Whether the caller runs on the poller thread, which then cannot be joined.
    */
   bool RequestStop() noexcept {
      registry_.MarkStopped();
      io_->Wake();

      if (!registry_.OnReactor()) {
         return false;
      }

      std::scoped_lock lock{stop_mutex_};
      // A reactor cannot join itself: the owner reports the failure on its next Stop().
      if (thread_.joinable()) {
         thread_.detach();
      }

      return true;
   }

   /** @brief Join the poller thread, or wait for it to exit when it was detached. */
   void AwaitExit() noexcept {
      std::thread joiner{};
      {
         std::scoped_lock lock{stop_mutex_};
         if (thread_.joinable()) {
            joiner = std::move(thread_);
         }
      }

      if (joiner.joinable()) {
         joiner.join();
         return;
      }

      registry_.WaitExited();
   }

   /**
    * @brief Poll once and report a fatal error, if any.
    *
    * @param cycle Descriptors to poll.
    * @param failure Receives the failure to report on shutdown.
    *
    * @return The cycle outcome.
    *
    * @throws std::bad_alloc if the failure cannot be stored.
    */
   CycleOutcome PollOnce(Cycle& cycle, std::exception_ptr& failure) noexcept(false) {
      int const result = io_->Wait(cycle.descriptors_, cycle.timeout_);

      // The poller is running again, so registrations no longer need to wake it.
      registry_.MarkAwake();

      if (result < 0) {
         return PollFailure(failure);
      }

      return DrainWake(*io_, cycle, failure);
   }

   /**
    * @brief Complete every waiter whose deadline has passed, rejecting it with `TIMEOUT`.
    *
    * @throws std::bad_alloc if the expired waits cannot be collected.
    */
   void CompleteExpired() noexcept(false) {
      auto expired = registry_.TakeExpired();
      if (metrics_ && !expired.empty()) {
         metrics_->Add(Metric::WAITS_EXPIRED, expired.size());
      }

      completions_.CompleteBatch(std::move(expired));
   }

   /**
    * @brief Remove and complete every waiter the poll reported as ready.
    *
    * @param cycle Polled descriptors.
    *
    * @throws std::bad_alloc if the ready waits cannot be collected.
    */
   void CompleteReady(Cycle const& cycle) noexcept(false) {
      auto ready = registry_.TakeReady(cycle);
      if (metrics_ && !ready.empty()) {
         metrics_->Add(Metric::WAITS_COMPLETED, ready.size());
      }

      completions_.CompleteBatch(std::move(ready));
   }

   /**
    * @brief Mark the reactor stopped and fail whatever was still pending.
    *
    * @param failure Failure to report to the remaining waiters and on the console.
    *
    * @throws std::bad_alloc if the pending waits or their rejection cannot be allocated.
    */
   void Shutdown(std::exception_ptr const& failure) noexcept(false) {
      auto pending = registry_.TakePending();
      for (auto& [id, waiter] : pending) {
         completions_.Complete(std::move(waiter), failure ? failure : Cancelled());
      }

      // Reported by Stop() once this thread has been joined, see Stop().
   }

   /** @brief Report the failure that stopped the reactor, if any, exactly once. */
   void ReportStoredFailure() noexcept {
      std::exception_ptr failure{};
      {
         std::scoped_lock lock{failure_mutex_};
         failure  = failure_;
         failure_ = {};
      }

      ReportFailure(failure);
   }

   /**
    * @brief Poll registered sockets until stopped or a fatal polling error occurs.
    *
    * @note Runs on the poller thread. A `noexcept(false)` signature is required because poll
    *       bookkeeping allocates, but an exception escaping a `std::thread` entry point terminates
    *       the process, so every failure is funnelled into `Shutdown()` instead.
    *
    * @throws std::bad_alloc if poll bookkeeping cannot be allocated.
    * @brief Poll registered sockets until stopped or a fatal polling error occurs.
    *
    * @note Runs on the poller thread. A `noexcept(false)` signature is required because poll
    *       bookkeeping allocates, but an exception escaping a `std::thread` entry point terminates
    *       the process, so every failure is funnelled into `Shutdown()` instead.
    *
    * @throws std::bad_alloc if poll bookkeeping cannot be allocated.
    */
   void Run() noexcept(false) {
      std::exception_ptr failure{};

      for (;;) {
         auto cycle = registry_.Snapshot(io_->WakeSocket());
         if (cycle.stop_) {
            break;
         }

         // Prepare the backend and publish the revision before waiting: once published, a
         // cancelling thread may close a descriptor this snapshot no longer watched, so every
         // backend call that could still name it must already have happened.
         io_->Prepare(cycle.descriptors_);
         registry_.PublishRevision(cycle.revision_);

         auto const outcome = PollOnce(cycle, failure);
         if (outcome == CycleOutcome::STOP) {
            break;
         }

         if (outcome == CycleOutcome::RETRY) {
            continue;
         }

         // Expire first: a waiter whose deadline passed must not be won by a razor-thin race with
         // the readiness it was waiting for.
         CompleteExpired();
         CompleteReady(cycle);
      }

      Shutdown(failure);
   }

   std::shared_ptr<IIoBackend> io_{};
   std::shared_ptr<Metrics>    metrics_{};
   Completions                 completions_;
   WaitRegistry                registry_{};
   std::mutex                  stop_mutex_{};
   std::mutex                  failure_mutex_{};
   // clang-tidy's throw-keyword-missing check rejects a braced `std::exception_ptr` initializer;
   // default construction already yields an empty exception pointer.
   std::exception_ptr failure_;
   std::thread        thread_{};
};

SocketReadiness::SocketReadiness(CompletionDispatcher dispatcher) noexcept(false)
   : SocketReadiness(std::move(dispatcher), nullptr) {}

SocketReadiness::SocketReadiness(
  CompletionDispatcher     dispatcher,
  std::shared_ptr<Metrics> metrics
) noexcept(false)
   : SocketReadiness(std::move(dispatcher), std::move(metrics), MakeDefaultIoBackend()) {}

SocketReadiness::SocketReadiness(
  CompletionDispatcher        dispatcher,
  std::shared_ptr<Metrics>    metrics,
  std::shared_ptr<IIoBackend> backend,
  std::shared_ptr<Clock>      clock
) noexcept(false)
   : impl_(
       std::make_shared<Impl>(
         std::move(dispatcher),
         std::move(metrics),
         std::move(backend),
         std::move(clock)
       )
     ) {
   impl_->Start();
}
std::string_view
SocketReadiness::BackendName() const noexcept {
   auto const impl = impl_;
   return impl->BackendName();
}

std::chrono::steady_clock::time_point
SocketReadiness::Now() const noexcept {
   auto const impl = impl_;
   return impl->Now();
}

SocketReadiness::~SocketReadiness() noexcept { impl_->Stop(); }

Promise<void>
SocketReadiness::Wait(NativeSocket socket, Event event) noexcept(false) {
   auto impl = impl_;
   return impl->Wait(socket, event, {});
}

Promise<void>
SocketReadiness::Wait(
  NativeSocket                          socket,
  Event                                 event,
  std::chrono::steady_clock::time_point deadline
) noexcept(false) {
   auto impl = impl_;
   return impl->Wait(socket, event, deadline);
}

void
SocketReadiness::Cancel(NativeSocket socket) noexcept {
   auto impl = impl_;
   impl->Cancel(socket);
}

void
SocketReadiness::Stop() noexcept {
   auto impl = impl_;
   impl->Stop();
}

SocketReadiness::Retained::Retained(std::shared_ptr<Impl> impl) noexcept
   : impl_{std::move(impl)} {}

std::string_view
SocketReadiness::Retained::BackendName() const noexcept {
   if (!impl_) {
      return "none";
   }

   return impl_->BackendName();
}

std::chrono::steady_clock::time_point
SocketReadiness::Retained::Now() const noexcept {
   if (!impl_) {
      return {};
   }

   return impl_->Now();
}

Promise<void>
SocketReadiness::Retained::Wait(NativeSocket socket, Event event) noexcept(false) {
   if (!impl_) {
      return Promise<void>::template Reject<std::runtime_error>(
        "Socket readiness poller is not available"
      );
   }

   return impl_->Wait(socket, event, {});
}

Promise<void>
SocketReadiness::Retained::Wait(
  NativeSocket                          socket,
  Event                                 event,
  std::chrono::steady_clock::time_point deadline
) noexcept(false) {
   if (!impl_) {
      return Promise<void>::template Reject<std::runtime_error>(
        "Socket readiness poller is not available"
      );
   }

   return impl_->Wait(socket, event, deadline);
}

void
SocketReadiness::Retained::Cancel(NativeSocket socket) noexcept {
   if (impl_) {
      impl_->Cancel(socket);
   }
}

void
SocketReadiness::Retained::Stop() noexcept {
   if (impl_) {
      impl_->Stop();
   }
}

}  // namespace transport
