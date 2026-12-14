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

#include <jspronet/Error.h>
#include <jspronet/SocketPlatform.h>
#include <jspronet/Transport.h>

#include <cstdio>
#include <cstdlib>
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

PlainTransport::PlainTransport(
  SocketReadiness& readiness,
  NativeSocket     socket,
  Limits           limits,
  Timeouts         timeouts
)
   : readiness_{readiness}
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

PlainTransport::~PlainTransport() { SocketPlatform::Close(socket_); }

void
PlainTransport::Stop() noexcept {
   if (stopped_.exchange(true)) {
      return;
   }

   readiness_.Cancel(socket_);
}

WPromise<std::size_t>
PlainTransport::Read(std::span<char> buffer) noexcept(false) {
   return WPromise<std::size_t>{[self = shared_from_this(), buffer]() {
      return ReadImpl(std::move(self), buffer);
   }};
}

WPromise<std::string>
PlainTransport::ReadString() noexcept(false) {
   auto task = [self = shared_from_this()] { return ReadStringImpl(self); };
   return WPromise<std::string>{std::move(task)};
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

Promise<std::size_t>
PlainTransport::ReadImpl(std::shared_ptr<PlainTransport> self, std::span<char> buffer) {
   for (;;) {
      std::optional<WPromise<void>> ready;
      {
         std::scoped_lock lock{self->mutex_};
         if (self->stopped_.load()) {
            throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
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

         ready.emplace(self->readiness_.Wait(
           self->socket_, SocketReadiness::Event::READ, self->Deadline(self->timeouts_.header_)
         ));
      }
      co_await *ready;
   }
}

WPromise<void>
PlainTransport::Write(std::span<char const> data) noexcept(false) {
   return WPromise<void>{[self = shared_from_this(), data]() {
      return WriteImpl(std::move(self), data);
   }};
}

Promise<void>
PlainTransport::WriteImpl(std::shared_ptr<PlainTransport> self, std::span<char const> data) {
   std::size_t offset = 0;
   while (offset < data.size()) {
      std::optional<WPromise<void>> ready;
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
