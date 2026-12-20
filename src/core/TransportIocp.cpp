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

#   include <jspronet/core/Error.h>
#   include <jspronet/core/SocketPlatform.h>

#   include <algorithm>
#   include <atomic>
#   include <bit>
#   include <chrono>
#   include <climits>
#   include <cstddef>
#   include <cstdint>
#   include <exception>
#   include <memory>
#   include <mutex>
#   include <optional>
#   include <span>
#   include <stdexcept>
#   include <string>
#   include <system_error>
#   include <utility>
#   include <vector>

namespace transport {
namespace {

/** @brief View a Winsock handle as the Win32 `HANDLE` the cancel API takes. */
[[nodiscard]] HANDLE
Win32Handle(NativeSocket socket) noexcept {
   return std::bit_cast<HANDLE>(static_cast<std::uintptr_t>(socket));
}

/** @brief Mutable byte pointer for a buffer the caller owns but `WSABUF` cannot declare const. */
[[nodiscard]] char*
MutableBytes(std::span<char const> data) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(data.data());
   return std::bit_cast<char*>(raw);
}

/**
 * @brief Completion-driven transport over `WSARecv`/`WSASend`.
 *
 * The contract is `ITransport`'s: one read and one write in flight, safe from any thread, and every
 * outstanding operation rejected once `Stop()` is called. What differs from `PlainTransport` is
 * that nothing waits here. Each call posts an operation against the socket and returns a handle
 * that settles when the kernel reports it finished - on the completion thread itself, with no
 * intermediate dispatch.
 *
 * Lifetime: a posted operation owns itself through its own completion callback, which the port
 * moves out before invoking (see `IocpProactor::Run`). That move is what breaks the reference cycle
 * and lets the operation die exactly once, after the kernel is done with it.
 */
class IocpTransport final
   : public ITransport
   , public std::enable_shared_from_this<IocpTransport> {
public:
   IocpTransport(
     std::shared_ptr<IIoProactor> proactor,
     NativeSocket                 socket,
     Limits                       limits,
     Timeouts                     timeouts
   )
      : proactor_{std::move(proactor)}
      , socket_{socket}
      , limits_{std::move(limits)}
      , timeouts_{std::move(timeouts)} {
      if (!SocketPlatform::Valid(socket_)) {
         throw std::invalid_argument("Invalid socket");
      }

      proactor_->Associate(socket_);

      // Allocated once per connection and reused by every `ReadString()`: a fixed array cannot
      // express a runtime limit, and allocating per read would put an allocation on the hottest
      // path in the library.
      read_buffer_.resize(limits_.read_buffer_bytes_);
   }

   ~IocpTransport() override {
      // Cancel before closing. An overlapped operation still posted when the handle goes away does
      // complete with `ERROR_OPERATION_ABORTED`, but relying on that ordering is how a coroutine
      // ends up waiting for ever.
      ::CancelIoEx(Win32Handle(socket_), nullptr);
      SocketPlatform::Close(socket_);
   }

   IocpTransport(IocpTransport const&)            = delete;
   IocpTransport& operator=(IocpTransport const&) = delete;
   IocpTransport(IocpTransport&&)                 = delete;
   IocpTransport& operator=(IocpTransport&&)      = delete;

   Promise<std::size_t> Read(std::span<char> buffer) noexcept(false) override {
      if (stopped_.load()) {
         throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
      }

      // The coroutine holds the transport for as long as the operation is in flight. That is not
      // bookkeeping: a posted read writes into `read_buffer_`, so destroying the transport while it
      // is pending hands the kernel freed memory.
      return Promise<std::size_t>{[self = shared_from_this(), buffer]() {
         return ReadImpl(self, buffer);
      }};
   }

   Promise<std::string> ReadString() noexcept(false) override {
      return Promise<std::string>{[self = shared_from_this()]() {
         return ReadStringImpl(self);
      }};
   }

   Promise<void> Write(std::span<char const> data) noexcept(false) override {
      return Promise<void>{[self = shared_from_this(), data]() {
         return WriteAllImpl(self, std::vector<std::span<char const>>{data});
      }};
   }

   Promise<void> WriteMany(std::span<std::span<char const> const> parts) noexcept(false) override {
      return Promise<void>{[self = shared_from_this(), parts]() {
         return WriteAllImpl(self, std::vector<std::span<char const>>{parts.begin(), parts.end()});
      }};
   }

   void Stop() noexcept override {
      if (stopped_.exchange(true)) {
         return;
      }

      // Outstanding operations complete with an abort status; their handlers report `CANCELLED`.
      ::CancelIoEx(Win32Handle(socket_), nullptr);
   }

   void SetReadDeadline(Duration budget) noexcept override {
      std::scoped_lock lock{deadline_mutex_};
      if (budget <= Duration::zero()) {
         read_deadline_.reset();
         return;
      }

      read_deadline_ = std::chrono::steady_clock::now() + budget;
   }

   [[nodiscard]] bool Stopped() const noexcept override { return stopped_.load(); }

private:
   /** @brief Direction of a posted operation. */
   enum class IoKind {
      READ,
      WRITE,
   };

   /**
    * @brief Post one operation and return the handle that settles when it completes.
    *
    * @param kind Read or write.
    * @param buffer Destination for a read; must outlive the operation.
    * @param buffers Source descriptors for a write; copied into the operation.
    * @param budget Deadline; zero or negative means unbounded.
    *
    * @return A handle resolved with the number of bytes transferred.
    */
   Promise<std::size_t> Post(
     IoKind                                    kind,
     std::span<char>                           buffer,
     std::vector<std::span<char const>> const& buffers,
     Duration                                  budget
   ) {
      auto [handle, resolve, reject] = Promise<std::size_t>::Create();

      auto operation          = std::make_shared<detail::IocpOperation>();
      operation->socket_      = socket_;
      operation->timed_out_   = false;
      operation->settle_lock_ = settle_lock_;

      if (kind == IoKind::READ) {
         // The descriptor must outlive the operation: a stack copy would dangle the moment this
         // function returned, before the kernel had looked at it.
         operation->buffers_.push_back(
           WSABUF{
             .len = static_cast<ULONG>(std::min<std::size_t>(buffer.size(), ULONG_MAX)),
             .buf = buffer.data(),
           }
         );
      } else {
         operation->buffers_.reserve(buffers.size());
         for (auto const& part : buffers) {
            operation->buffers_.push_back(
              WSABUF{
                .len = static_cast<ULONG>(std::min<std::size_t>(part.size(), ULONG_MAX)),
                .buf = MutableBytes(part),
              }
            );
         }

         if (operation->buffers_.empty()) {
            // Nothing to send: settle inline rather than posting an operation the kernel would
            // never complete.
            (*resolve)(std::size_t{0});
            return std::move(handle);
         }
      }

      // The callback owns the operation: the port moves it out before invoking, which breaks the
      // cycle, so the operation dies once the kernel is finished with it. It also drops the
      // deadline, which is what keeps pending timers proportional to in-flight operations rather
      // than to the request rate.
      auto const proactor = proactor_;
      operation->complete_ =
        [operation, proactor, resolve, reject](std::uint32_t bytes, int error) {
           if (operation->timer_ != 0) {
              proactor->Cancel(operation->timer_);
              operation->timer_ = 0;
           }

           // One settlement at a time per connection: a read and a write can complete on two port
           // threads at once, and the layers above are not written for that.
           auto const       lock = operation->settle_lock_;
           std::scoped_lock guard{*lock};

           Settle(operation->timed_out_.load(), resolve, reject, bytes, error);
        };

      // The deadline is registered *before* the operation is posted. The other order loses the
      // race: an operation that completes immediately (the common case on loopback) settles with
      // `timer == 0`, so the callback cannot cancel a deadline that has not been registered yet,
      // and that entry then sits in the timer map for its whole duration. At 100k requests per
      // second and a 10 s deadline that is millions of live entries - a leak the soak harness
      // reports as steadily growing resident memory.
      if (budget.count() > 0) {
         auto const weak   = std::weak_ptr<detail::IocpOperation>{operation};
         operation->timer_ = proactor_->Schedule(std::chrono::steady_clock::now() + budget, [weak] {
            auto operation = weak.lock();
            if (!operation) {
               return;
            }

            operation->timed_out_.store(true);
            ::CancelIoEx(Win32Handle(operation->socket_), &operation->base_);
         });
      }

      auto const posted = kind == IoKind::READ ? PostRead(*operation) : PostWrite(*operation);
      if (!posted) {
         // No completion will arrive, so settle here - through the same move-out the port performs,
         // or the callback's own reference would keep the operation alive for ever.
         auto settle = std::move(operation->complete_);
         settle(0, static_cast<int>(::WSAGetLastError()));
         return std::move(handle);
      }

      // The deadline can expire between registering it and posting the request. Re-check so the
      // operation is cancelled rather than left waiting for a peer that may never answer.
      if (operation->timed_out_.load()) {
         ::CancelIoEx(Win32Handle(socket_), &operation->base_);
      }

      return std::move(handle);
   }

   /**
    * @brief Map a completion status onto a settlement.
    *
    * @param timed_out Whether the deadline fired for this operation.
    * @param resolve Resolver for the waiting handle.
    * @param reject Rejector for the waiting handle.
    * @param bytes Bytes transferred, zero on failure.
    * @param error Win32 status, zero on success.
    */
   static void Settle(
     bool                                                  timed_out,
     std::shared_ptr<promise::Resolve<std::size_t>> const& resolve,
     std::shared_ptr<promise::Reject> const&               reject,
     std::uint32_t                                         bytes,
     int                                                   error
   ) noexcept {
      try {
         if (error == 0) {
            (*resolve)(static_cast<std::size_t>(bytes));
            return;
         }

         if (error == ERROR_OPERATION_ABORTED) {
            // Aborted by the deadline or by `Stop()`; the timer marks the operation first, so the
            // distinction is reliable.
            if (reject) {
               (*reject)(std::make_exception_ptr(
                 timed_out
                   ? TransportError{ErrorCode::TIMEOUT, "Socket operation exceeded its deadline"}
                   : TransportError{ErrorCode::CANCELLED, "Socket operation was cancelled"}
               ));
            }
            return;
         }

         if (error == ERROR_HANDLE_EOF) {
            // A clean shutdown can surface as EOF rather than as a zero-byte completion.
            (*resolve)(std::size_t{0});
            return;
         }

         if (reject) {
            (*reject)(std::make_exception_ptr(
              std::system_error{error, std::system_category(), "socket completion"}
            ));
         }
      } catch (...) {
         // Settlement runs on a completion thread that has no caller to report to; an allocation
         // failure while building the rejection must not terminate the process.
         static_cast<void>(0);
      }
   }

   /** @brief Post an overlapped receive. */
   bool PostRead(detail::IocpOperation& operation) {
      DWORD flags = 0;

      // `lpNumberOfBytesRecvd` is deliberately null: on an overlapped socket the byte count arrives
      // with the completion. Passing a stack local here is the classic overlapped-socket bug - the
      // kernel writes to it when the operation finishes, long after the frame is gone, and the
      // damage shows up later as heap corruption.
      auto const result = ::WSARecv(
        socket_, operation.buffers_.data(), 1, nullptr, &flags, &operation.base_, nullptr
      );

      return result == 0 || ::WSAGetLastError() == WSA_IO_PENDING;
   }

   /** @brief Post an overlapped gathered send. */
   bool PostWrite(detail::IocpOperation& operation) {
      // Same reasoning as `PostRead`: no stack-local byte count for an overlapped operation.
      auto const result = ::WSASend(
        socket_,
        operation.buffers_.data(),
        static_cast<DWORD>(operation.buffers_.size()),
        nullptr,
        0,
        &operation.base_,
        nullptr
      );

      return result == 0 || ::WSAGetLastError() == WSA_IO_PENDING;
   }

   /**
    * @brief Deadline budget for the next read: the remaining overall deadline, or the stall budget.
    *
    * @return Duration the read may wait, always at least one millisecond.
    *
    * @throws TransportError with `ErrorCode::TIMEOUT` when the armed deadline has already passed.
    */
   Duration ReadBudget() {
      std::scoped_lock lock{deadline_mutex_};
      if (!read_deadline_) {
         return timeouts_.header_;
      }

      auto const now = std::chrono::steady_clock::now();
      if (*read_deadline_ <= now) {
         throw TransportError{ErrorCode::TIMEOUT, "Read exceeded its deadline"};
      }

      auto const remaining = std::chrono::duration_cast<Duration>(*read_deadline_ - now);
      return remaining > Duration::zero() ? remaining : Duration{1};
   }

   /** @brief Post a read while keeping the transport alive for the whole operation. */
   static Promise<std::size_t>
   ReadImpl(std::shared_ptr<IocpTransport> self, std::span<char> buffer) {
      auto const budget = self->ReadBudget();
      co_return co_await self->Post(IoKind::READ, buffer, {}, budget);
   }

   /** @brief Read into the shared staging buffer, then produce owned text. */
   static Promise<std::string> ReadStringImpl(std::shared_ptr<IocpTransport> self) {
      auto const count =
        co_await self->Read(std::span<char>{self->read_buffer_.data(), self->read_buffer_.size()});

      co_return std::string{self->read_buffer_.data(), count};
   }

   /** @brief Send every part, resuming exactly where the previous send stopped. */
   static Promise<void>
   WriteAllImpl(std::shared_ptr<IocpTransport> self, std::vector<std::span<char const>> parts) {
      std::size_t index  = 0;
      std::size_t offset = 0;

      while (index < parts.size()) {
         if (self->stopped_.load()) {
            throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
         }

         // Gather the pending parts: one gathered send is a single kernel transition for many
         // buffers, which is the reason `WriteMany` exists at all.
         std::vector<std::span<char const>> pending{};
         pending.reserve(SocketPlatform::MAX_VECTORED_PARTS);

         std::size_t cursor = index;
         std::size_t skip   = offset;
         while (cursor < parts.size() && pending.size() < SocketPlatform::MAX_VECTORED_PARTS) {
            auto const current = parts.at(cursor);
            auto const part    = current.subspan(std::min(skip, current.size()));
            skip               = 0;

            if (!part.empty()) {
               pending.push_back(part);
            }

            ++cursor;
         }

         if (pending.empty()) {
            break;
         }

         auto const sent =
           co_await self->Post(IoKind::WRITE, {}, pending, self->timeouts_.write_stall_);

         if (sent == 0) {
            throw TransportError{ErrorCode::WRITE_STALLED, "Socket send made no progress"};
         }

         // A send may stop anywhere, so progress is tracked per part rather than as a byte total:
         // the resume point is inside a part, not at a boundary.
         auto remaining = sent;
         while (remaining > 0 && index < parts.size()) {
            auto const left = parts.at(index).size() - offset;

            if (remaining < left) {
               offset += remaining;
               remaining = 0;
            } else {
               remaining -= left;
               offset = 0;
               ++index;
            }
         }
      }
   }

   std::shared_ptr<IIoProactor>                         proactor_;
   NativeSocket                                         socket_;
   Limits                                               limits_{};
   Timeouts                                             timeouts_;
   std::atomic<bool>                                    stopped_{false};
   std::mutex                                           deadline_mutex_{};
   std::optional<std::chrono::steady_clock::time_point> read_deadline_{};

   /** @brief Serializes settlement across this connection's completions; held by each operation. */
   std::shared_ptr<std::recursive_mutex> settle_lock_{std::make_shared<std::recursive_mutex>()};

   std::vector<char> read_buffer_{};
};

}  // namespace

std::shared_ptr<ITransport>
MakeIocpTransport(
  std::shared_ptr<IIoProactor> proactor,
  NativeSocket                 socket,
  Limits                       limits,
  Timeouts                     timeouts
) noexcept(false) {
   return std::make_shared<IocpTransport>(
     std::move(proactor), socket, std::move(limits), std::move(timeouts)
   );
}

std::size_t
LiveIocpOperations() noexcept {
   return transport::detail::LiveOperations().load(std::memory_order_relaxed);
}

}  // namespace transport

#endif
