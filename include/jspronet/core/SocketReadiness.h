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

#pragma once

#include <jspronet/core/NativeSocket.h>
#include <jspronet/core/IoBackend.h>
#include <jspronet/core/Observability.h>

#include <promise/promise.h>
#include <utils/Pool.h>

#include <chrono>
#include <functional>
#include <memory>
#include <utility>

namespace transport {

/**
 * @brief Shared poller that completes socket reads and writes through a promise pool.
 */
class SocketReadiness {
   /** @brief Shared poller state; owned through `std::shared_ptr` by this class and its leases. */
   class Impl;

public:
   /** @brief Direction a socket is being waited on for. */
   enum class Event {
      /** @brief The socket can be read without blocking. */
      READ,
      /** @brief The socket can be written without blocking. */
      WRITE,
   };

   /** @brief Schedules a completion on the pool. */
   using CompletionDispatcher = std::function<void(std::function<void()>)>;

   /**
    * @brief Shared lease on a poller's state, usable even after the SocketReadiness object is gone.
    *
    * A SocketReadiness facade destroys its poller in its destructor but transfers and async
    * operations can still be running on worker threads for a short time afterwards. Objects that
    * keep such references (transports, handshakes) store a lease fetched with `Retain()` instead:
    * the state stays alive until they release it, teardown still stops the poller, and operations
    * started after the owner is gone are rejected like on any stopped poller.
    */
   class Retained {
   public:
      Retained() noexcept = default;

      /** @brief Backend this poller waits with. */
      [[nodiscard]] std::string_view BackendName() const noexcept;

      /** @brief Read the clock this poller measures deadlines with. */
      [[nodiscard]] std::chrono::steady_clock::time_point Now() const noexcept;

      /** @brief Wait for a socket to become readable or writable. */
      [[nodiscard]] Promise<void> Wait(NativeSocket socket, Event event) noexcept(false);

      /** @brief Wait for readiness, rejecting if it does not arrive before a deadline. */
      [[nodiscard]] Promise<void> Wait(
        NativeSocket                          socket,
        Event                                 event,
        std::chrono::steady_clock::time_point deadline
      ) noexcept(false);

      /** @brief Cancel pending waits and retire the poll snapshot containing the socket. */
      void Cancel(NativeSocket socket) noexcept;

      /** @brief Stop the poller. */
      void Stop() noexcept;

   private:
      friend class SocketReadiness;
      explicit Retained(std::shared_ptr<Impl> impl) noexcept;

      std::shared_ptr<Impl> impl_{};
   };

   /**
    * @brief Obtain a keep-alive lease on the poller state.
    *
    * @return A lease that keeps the poller state alive after this facade is destroyed.
    */
   [[nodiscard]] Retained Retain() const noexcept { return Retained{impl_}; }

   /**
    * @brief Start the shared readiness poller.
    *
    * @tparam SIZE Number of worker threads in the completion pool.
    *
    * @param pool Pool used to dispatch completions; it must outlive this object and remain running.
    *
    * @throws std::bad_alloc if the poller state or its thread cannot be allocated.
    * @throws std::system_error if the poller thread cannot be started.
    */
   template <std::size_t SIZE>
   explicit SocketReadiness(Pool<true, SIZE>& pool) noexcept(false)
      : SocketReadiness([&pool](std::function<void()> completion) {
         pool.Dispatch(std::move(completion));
      }) {}

   /**
    * @brief Start the poller and report readiness counters.
    *
    * @tparam SIZE Number of worker threads in the completion pool.
    *
    * @param pool Pool used to dispatch completions; it must outlive this object.
    * @param metrics Counters receiving completed and expired waits; may be null.
    *
    * @throws std::bad_alloc if the poller state or its thread cannot be allocated.
    * @throws std::system_error if the poller thread cannot be started.
    */
   template <std::size_t SIZE>
   SocketReadiness(Pool<true, SIZE>& pool, std::shared_ptr<Metrics> metrics) noexcept(false)
      : SocketReadiness(
          [&pool](std::function<void()> completion) {
             pool.Dispatch(std::move(completion));
          },
          std::move(metrics)
        ) {}
   /** @brief Stop and join the poller. Pending continuations must also finish before pool teardown.
    */
   ~SocketReadiness() noexcept;

   /** @brief Readiness services cannot be copied. */
   SocketReadiness(SocketReadiness const&) = delete;
   /** @brief Readiness services cannot be copy-assigned. */
   SocketReadiness& operator=(SocketReadiness const&) = delete;
   SocketReadiness(SocketReadiness&&)                 = delete;
   SocketReadiness& operator=(SocketReadiness&&)      = delete;

   /**
    * @brief Wait for a socket to become readable or writable without blocking a pool worker.
    *
    * @param socket Native socket that must remain valid until cancellation or completion.
    * @param event Read or write readiness to observe.
    *
    * @return A promise resolved on readiness or rejected on cancellation or error.
    *
    * @throws std::bad_alloc if the wait cannot be registered.
    *
    * @note Readiness is a hint; the subsequent I/O operation can still return would-block.
    */
   [[nodiscard]] Promise<void> Wait(NativeSocket socket, Event event) noexcept(false);

   /**
    * @brief Wait for readiness, rejecting if it does not arrive before a deadline.
    *
    * This is what makes a slow or hostile peer harmless: a client that sends one byte per second
    * still holds a poll registration, but the wait itself is bounded.
    *
    * @param socket Native socket that must remain valid until cancellation or completion.
    * @param event Read or write readiness to observe.
    * @param deadline Absolute point after which the wait is rejected with `ErrorCode::TIMEOUT`.
    *
    * @return A promise resolved on readiness, or rejected on cancellation, error or timeout.
    *
    * @throws std::bad_alloc if the wait cannot be registered.
    */
   [[nodiscard]] Promise<void> Wait(
     NativeSocket                          socket,
     Event                                 event,
     std::chrono::steady_clock::time_point deadline
   ) noexcept(false);
   /**
    * @brief Cancel pending waits and retire the poll snapshot containing the socket.
    *
    * Allocation failures during cancellation are contained and reported: a wait whose removal
    * list could not be built stays pending for a later poll or `Stop()`, and a wait whose
    * dispatch could not be queued is rejected directly on the calling thread.
    *
    * @param socket Socket whose pending waits should be rejected.
    *
    * @note Already-completed waits cannot be undone. Coordinate their continuations before close.
    */
   void Cancel(NativeSocket socket) noexcept;
   /**
    * @brief Stop the poller and dispatch rejection of pending waits.
    *
    * @note Callers must await pending continuations before destroying their dependencies.
    */
   void Stop() noexcept;

   /**
    * @brief Backend this poller waits with.
    *
    * @return Its name, for logs and tests.
    */
   [[nodiscard]] std::string_view BackendName() const noexcept;

   /**
    * @brief Read the clock this poller measures deadlines with.
    *
    * @return A monotonic instant from the injected clock.
    *
    * @note Exposed so the transports attached to this poller derive their deadlines from the same
    *       clock: a test that advances a fake clock must move the transport deadlines with it, not
    *       leave them on the real one.
    */
   [[nodiscard]] std::chrono::steady_clock::time_point Now() const noexcept;

   /**
    * @brief Construct the poller with an explicit I/O backend and clock.
    *
    * The injection point for phase 5: the reactor is identical whichever backend it waits with,
    * and deadlines are measured with whatever clock is supplied.
    *
    * @param dispatcher Schedules completion work on the pool.
    * @param metrics Counters that receive completed and expired waits; may be null.
    * @param backend How to wait for readiness, for example `MakeEpollBackend()`.
    * @param clock Time source for deadlines; null uses `MakeSystemClock()`.
    *
    * @throws std::bad_alloc if the poller state or its thread cannot be allocated.
    * @throws std::system_error if the poller thread or the backend cannot start.
    */
   SocketReadiness(
     CompletionDispatcher        dispatcher,
     std::shared_ptr<Metrics>    metrics,
     std::shared_ptr<IIoBackend> backend,
     std::shared_ptr<Clock>      clock = {}
   ) noexcept(false);

private:
   /**
    * @brief Construct the poller with a completion dispatcher.
    *
    * @param dispatcher Schedules completion work on the pool.
    *
    * @throws std::bad_alloc if the poller state or its thread cannot be allocated.
    * @throws std::system_error if the poller thread cannot be started.
    */
   explicit SocketReadiness(CompletionDispatcher dispatcher) noexcept(false);
   /**
    * @brief Construct the poller with a completion dispatcher and metrics.
    *
    * @param dispatcher Schedules completion work on the pool.
    * @param metrics Counters that receive completed and expired waits; may be null.
    *
    * @throws std::bad_alloc if the poller state or its thread cannot be allocated.
    * @throws std::system_error if the poller thread cannot be started.
    */
   SocketReadiness(CompletionDispatcher dispatcher, std::shared_ptr<Metrics> metrics) noexcept(
     false
   );
   std::shared_ptr<Impl> impl_;
};

}  // namespace transport
