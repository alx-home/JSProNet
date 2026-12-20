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

/**
 * @file IocpDetail.h
 * @brief Layout shared between the completion port and the transports that post to it.
 *
 * Private to the library: only `IocpProactor.cpp` and `TransportIocp.cpp` include it, because it
 * names `OVERLAPPED` directly.
 */

#if defined(_WIN32)

#   include <jspronet/core/SocketPlatform.h>

#   include <winsock2.h>
#   include <windows.h>

#   include <atomic>
#   include <cstddef>
#   include <cstdint>
#   include <functional>
#   include <memory>
#   include <mutex>
#   include <vector>

namespace transport::detail {

/**
 * @brief Operations currently alive.
 *
 * A function-local static, so it needs no out-of-line definition and no naming exception: the
 * count exists purely so the soak harness can assert that no operation was posted and never
 * completed - the failure mode that otherwise only shows up as creeping resident memory.
 *
 * @return The live operation counter.
 */
inline std::atomic<std::size_t>&
LiveOperations() noexcept {
   static std::shared_ptr<std::atomic<std::size_t>> const COUNTER =
     std::make_shared<std::atomic<std::size_t>>(0);
   return *COUNTER;
}

/**
 * @brief One overlapped request, owned by the transport that posted it.
 *
 * `OVERLAPPED` is the first member so its address and the structure's address are the same: the
 * completion arrives as an `LPOVERLAPPED` and recovering the request is then a plain cast.
 *
 * Exactly one completion is posted per submitted operation - including when the socket is closed or
 * the operation is cancelled - so `complete` runs exactly once. The timer never settles anything
 * itself: it marks the request and cancels it, and the resulting completion reports `TIMEOUT`. That
 * keeps a single settlement path, which is what makes double-resolution impossible.
 *
 * Lifetime: `complete` captures the operation, so the operation owns itself. `IocpProactor::Run`
 * moves the callable out before invoking it, which is what releases that self-reference - the
 * operation is therefore destroyed exactly once, after the kernel is done with it.
 */
struct IocpOperation {
   OVERLAPPED   base_{};  //!< Must stay first; the kernel writes into it.
   NativeSocket socket_{INVALID_SOCKET};

   /** @brief Set by the deadline timer before it cancels, read by the completion handler. */
   std::atomic<bool> timed_out_{false};

   /** @brief Token for the deadline, so a completion can drop it instead of leaving it queued. */
   std::uint64_t timer_{0};

   /**
    * @brief Serializes settlement for one connection.
    *
    * The layers above assume a connection is entered once at a time: `AsyncSocket` keeps one read
    * and one write in flight, and their completions can land on two port threads simultaneously.
    * Resuming both concurrently re-enters that state, which corrupts it - measured as heap
    * corruption at load with more than one completion thread, and gone with exactly one. Taking
    * this lock around settlement restores the guarantee at the cost of one uncontended mutex per
    * completion, which is a fraction of the cross-thread dispatch this transport exists to remove.
    *
    * Held by the operation, not by the transport: settling may drop the last reference to the
    * transport, so the mutex has to outlive it.
    */
   std::shared_ptr<std::recursive_mutex> settle_lock_{};

   /**
    * @brief Settles the operation: called once, on a completion thread.
    *
    * @param bytes Bytes transferred, or zero on failure.
    * @param error Win32 error code, or zero on success.
    *
    * @note The callback may destroy this operation, so it is moved out before being invoked.
    */
   std::function<void(std::uint32_t bytes, int error)> complete_{};

   /** @brief Buffer descriptors for a gathered send; the kernel uses them until it completes. */
   std::vector<WSABUF> buffers_{};

   IocpOperation() noexcept { LiveOperations().fetch_add(1, std::memory_order_relaxed); }
   ~IocpOperation() { LiveOperations().fetch_sub(1, std::memory_order_relaxed); }

   IocpOperation(IocpOperation const&)            = delete;
   IocpOperation& operator=(IocpOperation const&) = delete;
   IocpOperation(IocpOperation&&)                 = delete;
   IocpOperation& operator=(IocpOperation&&)      = delete;
};

}  // namespace transport::detail

#endif
