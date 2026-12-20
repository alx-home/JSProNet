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

#include <jspronet/core/Observability.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/Transport.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace transport {

std::shared_ptr<PlainTransport>
PlainTransport::Adopt(SocketReadiness& readiness, NativeSocket socket) noexcept(false) {
   return std::make_shared<PlainTransport>(readiness, socket);
}

std::shared_ptr<PlainTransport>
PlainTransport::Adopt(
  SocketReadiness& readiness,
  NativeSocket     socket,
  Limits           limits,
  Timeouts         timeouts
) noexcept(false) {
   return std::make_shared<PlainTransport>(
     readiness, socket, std::move(limits), std::move(timeouts)
   );
}

std::shared_ptr<PlainTransport>
PlainTransport::Adopt(
  SocketReadiness::Retained readiness,
  NativeSocket              socket,
  Limits                    limits,
  Timeouts                  timeouts
) noexcept(false) {
   return std::make_shared<PlainTransport>(
     std::move(readiness), socket, std::move(limits), std::move(timeouts)
   );
}

PlainTransport::PlainTransport(
  SocketReadiness& readiness,
  NativeSocket     socket,
  Limits           limits,
  Timeouts         timeouts
)
   : PlainTransport(readiness.Retain(), socket, std::move(limits), std::move(timeouts)) {
   readiness_owner_ = &readiness;
}

PlainTransport::PlainTransport(
  SocketReadiness::Retained readiness,
  NativeSocket              socket,
  Limits                    limits,
  Timeouts                  timeouts
)
   : readiness_{std::move(readiness)}
   , socket_{socket}
   , limits_{std::move(limits)}
   , timeouts_{std::move(timeouts)} {
   if (!SocketPlatform::Valid(socket)) {
      throw std::invalid_argument("Invalid socket");
   }

   SocketPlatform::Nonblocking(socket);

   // Allocated once per connection and reused by every `ReadString()`. A fixed `std::array` cannot
   // be used because the size comes from configuration at runtime, and allocating per read would
   // cost an allocation on the hottest path in the library.
   read_buffer_.resize(limits_.read_buffer_bytes_);
}

PlainTransport::~PlainTransport() {
   if (!owns_socket_) {
      return;
   }

   // Cancel before closing. The poller still holds this descriptor in its registration set, and it
   // calls `epoll_ctl` on it from another thread, so closing first is a use-after-close that a
   // sanitizer reports as a race on the descriptor - and that a real run reports as the poller
   // acting on whatever socket the kernel handed the same number to next. `Cancel` waits for the
   // poller to publish a revision that no longer contains the socket, which is what makes the
   // `Close` below safe. A `Stop()` before the destructor already did this; the repeat is harmless.
   try {
      readiness_.Cancel(socket_);
   } catch (std::exception const& error) {
      // Nothing useful can be done from a destructor, but a silent no-op would hide a leak.
      ReportDiagnostic(
        LogLevel::ERR, std::string{"Socket cancellation on destruction failed: "} + error.what()
      );
   }

   SocketPlatform::Close(socket_);
}

NativeSocket
PlainTransport::Release() noexcept {
   owns_socket_ = false;
   return socket_;
}

void
PlainTransport::Stop() noexcept {
   if (stopped_.exchange(true)) {
      return;
   }

   // Cancelled under the same lock `ReadImpl`/`WriteImpl` hold around their stop check *and* their
   // poll registration. Without it there is a window between the two: the reader observes
   // `stopped_` false, this cancel runs before its waiter exists, and the read then registers and
   // waits out its whole deadline on a socket that was supposed to close at once. Holding the lock
   // makes the pair atomic - either the reader sees the stop and rejects, or its waiter is already
   // registered when the cancel lands.
   std::scoped_lock lock{mutex_};
   readiness_.Cancel(socket_);
}

Promise<std::size_t>
PlainTransport::Read(std::span<char> buffer) noexcept(false) {
   return Promise<std::size_t>{[self = shared_from_this(), buffer]() {
      return ReadImpl(std::move(self), buffer);
   }};
}

Promise<std::string>
PlainTransport::ReadString() noexcept(false) {
   auto task = [self = shared_from_this()] {
      return ReadStringImpl(self);
   };
   return Promise<std::string>{std::move(task)};
}

Promise<std::string>
PlainTransport::ReadStringImpl(std::shared_ptr<PlainTransport> self) {
   // The transport owns the staging buffer - it decides the read size from
   // `Limits::read_buffer_bytes_` - which is what lets a TLS transport hand back decrypted
   // plaintext instead of raw records, without this layer knowing about records.
   //
   // The buffer is a member, not a local: it is allocated once per connection in the constructor,
   // so a read costs one allocation (the returned string) instead of two.
   auto const count =
     co_await self->Read(std::span<char>{self->read_buffer_.data(), self->read_buffer_.size()});

   co_return std::string{self->read_buffer_.data(), count};
}

void
PlainTransport::SetReadDeadline(Duration budget) noexcept {
   std::scoped_lock lock{mutex_};
   if (budget <= Duration::zero()) {
      read_deadline_.reset();
      return;
   }

   read_deadline_ =
     readiness_.Now() + std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
}

Promise<std::size_t>
PlainTransport::ReadImpl(std::shared_ptr<PlainTransport> self, std::span<char> buffer) {
   for (;;) {
      std::optional<Promise<void>> ready;
      {
         std::scoped_lock lock{self->mutex_};
         if (self->stopped_.load()) {
            throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
         }

         // Checked before the receive, not only when the socket would block: a peer trickling one
         // byte per second keeps `recv` succeeding, and a deadline consulted only on the waiting
         // path would never fire for it.
         if (
           auto const deadline = self->read_deadline_;
           deadline.has_value() && self->readiness_.Now() >= deadline.value()
         ) {
            throw TransportError{ErrorCode::TIMEOUT, "Read exceeded its deadline"};
         }

         auto const count = SocketPlatform::Receive(self->socket_, buffer);
         if (count >= 0) {
            co_return static_cast<std::size_t>(count);
         }

         int const error = SocketPlatform::LastError();
         if (SocketPlatform::Interrupted(error)) {
            continue;
         }

         if (!SocketPlatform::WouldBlock(error)) {
            throw std::system_error(error, std::system_category(), "socket receive");
         }

         auto const deadline =
           self->read_deadline_.value_or(self->Deadline(self->timeouts_.header_));
         ready.emplace(
           self->readiness_.Wait(self->socket_, SocketReadiness::Event::READ, deadline)
         );
      }
      co_await *ready;
   }
}

Promise<void>
ITransport::WriteMany(std::span<std::span<char const> const> parts) noexcept(false) {
   return Promise<void>{[this, parts]() -> Promise<void> {
      for (auto const& part : parts) {
         co_await Write(part);
      }
   }};
}

Promise<void>
PlainTransport::Write(std::span<char const> data) noexcept(false) {
   return Promise<void>{[self = shared_from_this(), data]() {
      return WriteImpl(std::move(self), data);
   }};
}

Promise<void>
PlainTransport::WriteMany(std::span<std::span<char const> const> parts) noexcept(false) {
   return Promise<void>{[self = shared_from_this(), parts]() {
      return WriteManyImpl(std::move(self), parts);
   }};
}

namespace {

/** @brief Parts one gathered write may carry, matching what the socket layer accepts. */
using PendingSpans = std::array<std::span<char const>, SocketPlatform::MAX_VECTORED_PARTS>;

/**
 * @brief Collect the parts still to send into a contiguous span array.
 *
 * @param parts All parts of the write.
 * @param index Part the cursor sits in.
 * @param offset Bytes of that part already sent.
 * @param pending Receives the spans to send, in order.
 *
 * @return How many entries of @p pending were filled, zero when nothing is left.
 */
std::size_t
GatherPending(
  std::span<std::span<char const> const> parts,
  std::size_t                            index,
  std::size_t                            offset,
  PendingSpans&                          pending
) noexcept {
   std::size_t count  = 0;
   std::size_t cursor = index;
   std::size_t skip   = offset;

   while (cursor < parts.size() && count < pending.size()) {
      auto const current = parts.subspan(cursor).front();
      auto const part    = current.subspan(std::min(skip, current.size()));
      skip               = 0;

      if (!part.empty()) {
         pending.at(count) = part;
         ++count;
      }

      ++cursor;
   }

   return count;
}

/**
 * @brief Move a `(part, offset)` cursor forward past the bytes a send accepted.
 *
 * A gathered send can stop anywhere, so progress has to be recorded per part rather than as a
 * byte total: the resume point is inside a part, not at a boundary.
 *
 * @param parts All parts of the write.
 * @param index Part the cursor sits in, advanced in place.
 * @param offset Bytes of that part already sent, advanced in place.
 * @param sent Bytes the kernel accepted.
 */
void
AdvanceCursor(
  std::span<std::span<char const> const> parts,
  std::size_t&                           index,
  std::size_t&                           offset,
  std::size_t                            sent
) noexcept {
   auto remaining = sent;

   while (remaining > 0 && index < parts.size()) {
      auto const left = parts.subspan(index).front().size() - offset;

      if (remaining < left) {
         offset += remaining;
         return;
      }

      remaining -= left;
      offset = 0;
      ++index;
   }
}

}  // namespace

Promise<void>
PlainTransport::WriteManyImpl(
  std::shared_ptr<PlainTransport>        self,
  std::span<std::span<char const> const> parts
) {
   // Track progress as (part index, offset into that part) rather than as a byte total: a gathered
   // send may stop anywhere, and the next call has to resume exactly there.
   std::size_t index  = 0;
   std::size_t offset = 0;

   while (index < parts.size()) {
      std::optional<Promise<void>> ready;
      {
         std::scoped_lock lock{self->mutex_};
         if (self->stopped_.load()) {
            throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
         }

         PendingSpans pending{};
         auto const   count = GatherPending(parts, index, offset, pending);
         if (count == 0) {
            break;
         }

         auto const sent = SocketPlatform::SendVectored(
           self->socket_, std::span<std::span<char const> const>{pending.data(), count}
         );

         if (sent > 0) {
            AdvanceCursor(parts, index, offset, static_cast<std::size_t>(sent));
            continue;
         }

         if (sent == 0) {
            throw TransportError{ErrorCode::WRITE_STALLED, "Socket send made no progress"};
         }

         int const error = SocketPlatform::LastError();
         if (SocketPlatform::Interrupted(error)) {
            continue;
         }

         if (!SocketPlatform::WouldBlock(error)) {
            throw std::system_error(error, std::system_category(), "socket send");
         }

         ready.emplace(self->readiness_.Wait(
           self->socket_,
           SocketReadiness::Event::WRITE,
           self->Deadline(self->timeouts_.write_stall_)
         ));
      }
      co_await *ready;
   }
}

Promise<void>
PlainTransport::WriteImpl(std::shared_ptr<PlainTransport> self, std::span<char const> data) {
   std::size_t offset = 0;
   while (offset < data.size()) {
      std::optional<Promise<void>> ready;
      {
         std::scoped_lock lock{self->mutex_};
         if (self->stopped_.load()) {
            throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
         }

         auto const count = SocketPlatform::Send(self->socket_, data.subspan(offset));
         if (count > 0) {
            offset += static_cast<std::size_t>(count);
            continue;
         }

         if (count == 0) {
            throw TransportError{ErrorCode::WRITE_STALLED, "Socket send made no progress"};
         }

         int const error = SocketPlatform::LastError();
         if (SocketPlatform::Interrupted(error)) {
            continue;
         }

         if (!SocketPlatform::WouldBlock(error)) {
            throw std::system_error(error, std::system_category(), "socket send");
         }

         // The write deadline is per stall, not per write: a large transfer that keeps making
         // progress must not be killed by a total budget.
         ready.emplace(self->readiness_.Wait(
           self->socket_,
           SocketReadiness::Event::WRITE,
           self->Deadline(self->timeouts_.write_stall_)
         ));
      }
      co_await *ready;
   }
}

}  // namespace transport
