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
   // The transport sizes its own staging buffer, so a TLS transport can return decrypted plaintext
   // and the layer above never sees a record.
   std::size_t const       capacity = self->limits_.read_buffer_bytes_;
   std::unique_ptr<char[]> buffer{new char[capacity]};
   auto const              count = co_await self->Read(std::span<char>{buffer.get(), capacity});

   co_return std::string{buffer.get(), count};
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
