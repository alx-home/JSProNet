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

#include <jspronet/core/SocketPlatform.h>

#include <chrono>
#include <memory>
#include <span>

namespace transport {

/**
 * @brief How the poller waits for readiness.
 *
 * The poller's contract is one call: hand it the descriptors it cares about and a timeout, and get
 * back how many are ready, with their `revents` filled in. That keeps the reactor itself identical
 * across backends, and lets a backend do whatever is fastest:
 *
 * - `PollBackend` passes the array to `poll`/`WSAPoll`. O(n) per call, available everywhere.
 * - `EpollBackend` keeps a registration set, diffs it against the array it is handed, and calls
 *   `epoll_wait`. The kernel then costs O(ready) instead of O(n), which is what matters past a few
 *   thousand connections.
 *
 * A backend is not required to be a reactor internally; it only has to answer that one question.
 */
class IIoBackend {
public:
   /** @brief Release the backend and its wake socket. */
   virtual ~IIoBackend() = default;

   IIoBackend(IIoBackend const&)            = delete;
   IIoBackend& operator=(IIoBackend const&) = delete;
   IIoBackend(IIoBackend&&)                 = delete;
   IIoBackend& operator=(IIoBackend&&)      = delete;

protected:
   /**
    * @brief Construct through a derived backend only.
    *
    * @note Declared explicitly: deleting the copy constructor suppresses the implicit
    *       default one, and `std::make_shared<PollBackend>` needs it.
    */
   IIoBackend() = default;

public:
   /**
    * @brief Apply the kernel-side registration changes for one poll cycle.
    *
    * The reactor calls this before publishing the cycle's revision, so a caller waiting for that
    * revision can rely on no backend syscall touching a removed descriptor's number afterwards.
    * The following `Wait` call uses the same descriptor set without repeating the sync.
    *
    * @param descriptors Descriptors the next `Wait` will watch, `descriptors[0]` being the wake
    *        socket.
    *
    * @note The default implementation does nothing: backends that hand the descriptor array to the
    *       kernel on every `Wait` have no registration set to synchronise.
    */
   virtual void Prepare(std::span<SocketPlatform::PollDescriptor> descriptors) {
      static_cast<void>(descriptors);
   }

   /**
    * @brief Wait until at least one descriptor is ready or the timeout expires.
    *
    * @param descriptors Descriptors to watch, `descriptors[0]` being the wake socket. Their
    *        `revents` are filled in place for the ready ones, and any previous value is cleared.
    * @param timeout Blocking budget; `0` polls without blocking.
    *
    * @return The number of ready descriptors, or a negative value on failure.
    */
   [[nodiscard]] virtual int Wait(
     std::span<SocketPlatform::PollDescriptor> descriptors,
     std::chrono::milliseconds                 timeout
   ) = 0;

   /** @brief Wake a blocked `Wait` so it can pick up a new descriptor set. */
   virtual void Wake() const = 0;

   /**
    * @brief Drain the wake socket after `WakeSocket()` reported it readable.
    *
    * @throws std::system_error if the drain fails for an unexpected reason.
    */
   virtual void Drain() const noexcept(false) = 0;

   /**
    * @brief Socket a waiter watches to be woken.
    *
    * @return The wake socket, always `descriptors[0]` in a `Wait` call.
    */
   [[nodiscard]] virtual NativeSocket WakeSocket() const = 0;

   /**
    * @brief Name of the backend, for logs and tests.
    *
    * @return `poll`, `epoll`, or whatever an implementation calls itself.
    */
   [[nodiscard]] virtual std::string_view Name() const noexcept = 0;
};

/**
 * @brief Backend backed by `poll`/`WSAPoll`: portable, O(n) per call.
 *
 * @return A new backend owning its wake socket.
 *
 * @throws std::system_error if the wake socket cannot be created.
 */
[[nodiscard]] std::shared_ptr<IIoBackend> MakePollBackend() noexcept(false);

#if defined(__linux__)
/**
 * @brief Backend backed by `epoll`: O(ready) per call.
 *
 * Only declared where `epoll` exists, so asking for it elsewhere is a **compile error** rather than
 * a runtime throw: a portability mistake should not survive to deployment.
 *
 * @return A new backend owning its epoll fd and wake socket.
 *
 * @throws std::system_error if `epoll_create1`, `epoll_ctl` or the wake socket fails.
 */
[[nodiscard]] std::shared_ptr<IIoBackend> MakeEpollBackend() noexcept(false);
#endif

/**
 * @brief The best backend this platform offers.
 *
 * @return `epoll` where `JSPRONET_HAS_EPOLL` is 1, `poll` otherwise.
 */
[[nodiscard]] std::shared_ptr<IIoBackend> MakeDefaultIoBackend() noexcept(false);

}  // namespace transport
