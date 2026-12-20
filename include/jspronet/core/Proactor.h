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

#include <jspronet/core/Transport.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>

#if defined(_WIN32)
/** @brief Whether this build can use I/O completion ports. */
#endif

namespace transport {

/**
 * @brief Completion-port driver: an alternative to the readiness poller on Windows.
 *
 * The rest of the library speaks `ITransport`, which is a *readiness* contract - wait until
 * readable, then call `recv`. A completion port is the opposite model: hand the kernel a buffer and
 * a completion arrives later. There is no way to express "is it ready" on a port, which is why this
 * is a second I/O path rather than another `IIoBackend` implementation.
 *
 * What it buys, measured rather than assumed:
 *
 * - **No linear scan.** `WSAPoll` re-scans every descriptor on every call; a completion port only
 *   reports what finished, so the cost tracks work done rather than socket count.
 * - **No cross-thread hand-off.** A readiness poller wakes, returns from `poll`, then dispatches
 * the continuation to a worker pool. With a port, the waiting coroutine is resumed *on the thread
 * that received the completion*, which removes one wake-up per operation.
 *
 * Accepting intentionally still goes through `Acceptor`: `AcceptEx` would require a second
 * lifecycle for the listening socket, and accepting is one syscall per connection rather than a
 * per-request cost.
 */
class IIoProactor {
public:
   /** @brief Release the proactor, stopping its threads. Outstanding transports must be gone. */
   virtual ~IIoProactor() = default;

   IIoProactor(IIoProactor const&)            = delete;
   IIoProactor& operator=(IIoProactor const&) = delete;
   IIoProactor(IIoProactor&&)                 = delete;
   IIoProactor& operator=(IIoProactor&&)      = delete;

protected:
   /**
    * @brief Construct through a factory only.
    *
    * @note Declared explicitly: deleting the copy constructor suppresses the implicit one.
    */
   IIoProactor() = default;

public:
   /**
    * @brief Bind a socket to this port so its overlapped operations report completions here.
    *
    * @param socket Socket to associate; it must stay open until the transport is destroyed.
    *
    * @throws std::system_error if the association fails.
    */
   virtual void Associate(NativeSocket socket) noexcept(false) = 0;

   /**
    * @brief Queue a callback to run once a deadline passes.
    *
    * Used to implement `Timeouts`: on expiry the caller cancels the outstanding operation, which
    * then completes with an abort status and is reported as `ErrorCode::TIMEOUT`.
    *
    * @param when Absolute time point to fire at, on `std::chrono::steady_clock`.
    * @param callback Work to run on the timer thread.
    *
    * @return A token for `Cancel`, so a completed operation can drop its deadline instead of
    *         leaving it queued until it would have fired. Without this, pending timers accumulate
    *         in proportion to the request rate times the timeout.
    */
   virtual std::uint64_t
   Schedule(std::chrono::steady_clock::time_point when, std::function<void()> callback) = 0;

   /**
    * @brief Drop a scheduled callback without running it.
    *
    * @param token Value returned by `Schedule`.
    *
    * @note Safe to call after the callback has already run, and with a stale token.
    */
   virtual void Cancel(std::uint64_t token) noexcept = 0;

   /** @brief Stop the threads; pending completions are cancelled by their transports first. */
   virtual void Stop() noexcept = 0;

   /**
    * @brief Number of completion threads actually running.
    *
    * @return The thread count, clamped to at least one.
    */
   [[nodiscard]] virtual std::size_t Threads() const noexcept = 0;
};

#if JSPRONET_HAS_IOCP
/**
 * @brief Create an I/O completion port driver.
 *
 * @param threads How many threads block on the port; clamped to at least one.
 *
 * @return The proactor, already running.
 *
 * @throws std::system_error if the port or its threads cannot be created.
 */
[[nodiscard]] std::shared_ptr<IIoProactor> MakeIocpProactor(std::size_t threads) noexcept(false);

/**
 * @brief Build a completion-driven transport for an accepted socket.
 *
 * @param proactor Port the socket must be associated with.
 * @param socket Accepted handle; ownership transfers on success.
 * @param limits Size limits, including the staging buffer size.
 * @param timeouts Deadlines applied to each read and write.
 *
 * @return The transport the server should use.
 *
 * @throws std::system_error if the socket cannot be put in non-blocking overlapped mode.
 */
[[nodiscard]] std::shared_ptr<ITransport> MakeIocpTransport(
  std::shared_ptr<IIoProactor> proactor,
  NativeSocket                 socket,
  Limits                       limits,
  Timeouts                     timeouts
) noexcept(false);

/**
 * @brief How many overlapped operations are still alive.
 *
 * A diagnostic, not a counter to watch in production: the soak harness asserts it returns to zero
 * once the fleet is closed, which is the cheapest way to catch an operation that was posted but
 * never completed - the failure mode that otherwise shows up only as creeping resident memory.
 *
 * @return Live operation count.
 */
[[nodiscard]] std::size_t LiveIocpOperations() noexcept;
#endif

}  // namespace transport
