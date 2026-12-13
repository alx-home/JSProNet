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
#include <jspronet/AsyncSocket.h>

#include <algorithm>
#include <array>
#include <climits>
#include <optional>
#include <stdexcept>
#include <system_error>

namespace transport {

class AsyncSocket::Operation {
public:
   /**
    * @brief Reserve the read or write slot until this guard is destroyed.
    *
    * @param socket Socket whose operation is starting.
    * @param active Flag for the requested operation.
    */
   Operation(AsyncSocket& socket, bool& active)
      : socket_(socket)
      , active_(active) {
      std::scoped_lock lock{socket_.mutex_};

      if (socket_.stopped_) {
         throw std::runtime_error("Socket is stopped");
      }

      if (active_) {
         throw std::logic_error("A socket operation is already in progress");
      }

      active_ = true;
   }
   /** @brief Release the reserved operation slot. */
   ~Operation() {
      std::scoped_lock lock{socket_.mutex_};
      active_ = false;
   }

private:
   AsyncSocket& socket_;
   bool&        active_;
};

std::shared_ptr<AsyncSocket>
AsyncSocket::Adopt(SocketReadiness& readiness, NativeSocket socket) {
   return std::make_shared<AsyncSocket>(readiness, socket);
}

AsyncSocket::AsyncSocket(SocketReadiness& readiness, NativeSocket socket)
   : readiness_(readiness)
   , socket_(socket) {
   if (!SocketPlatform::Valid(socket)) {
      throw std::invalid_argument("Invalid socket");
   }

   SocketPlatform::Nonblocking(socket);
}

AsyncSocket::~AsyncSocket() { SocketPlatform::Close(socket_); }

WPromise<std::string>
AsyncSocket::Read() {
   auto task = [self = shared_from_this()] { return ReadImpl(self); };
   return WPromise<std::string>{std::move(task)};
}

WPromise<void>
AsyncSocket::Write(std::string data) {
   return WPromise<void>{[self = shared_from_this(), data = std::move(data)]() mutable {
      return WriteImpl(self, std::move(data));
   }};
}

void
AsyncSocket::Stop() {
   {
      std::scoped_lock lock{mutex_};

      if (stopped_) {
         return;
      }

      stopped_ = true;
   }

   readiness_.Cancel(socket_);
}

Promise<std::string>
AsyncSocket::ReadImpl(std::shared_ptr<AsyncSocket> self) {
   // Deliberately not zero-initialised: `recv` fills the first `count` bytes and nothing else is
   // ever read, so clearing 16 KiB on every read would be pure overhead on the hot path.
   std::array<char, 16384> buffer;
   int                     count = 0;
   {
      Operation operation{*self, self->reading_};

      for (;;) {
         std::optional<WPromise<void>> ready;
         {
            std::scoped_lock lock{self->mutex_};
            if (self->stopped_) {
               throw std::runtime_error("Socket is stopped");
            }

            count = SocketPlatform::Receive(self->socket_, buffer);
            if (count >= 0) {
               break;
            }

            int const error = SocketPlatform::LastError();
            if (SocketPlatform::Interrupted(error)) {
               continue;
            }

            if (!SocketPlatform::WouldBlock(error)) {
               throw std::system_error(error, std::system_category(), "socket receive");
            }

            ready.emplace(self->readiness_.Wait(self->socket_, SocketReadiness::Event::READ));
         }
         co_await *ready;
      }
   }
   co_return std::string{buffer.begin(), buffer.begin() + count};
}

Promise<void>
AsyncSocket::WriteImpl(std::shared_ptr<AsyncSocket> self, std::string data) {
   {
      Operation   operation{*self, self->writing_};
      std::size_t offset = 0;
      while (offset < data.size()) {
         std::optional<WPromise<void>> ready;
         {
            std::scoped_lock lock{self->mutex_};
            if (self->stopped_) {
               throw std::runtime_error("Socket is stopped");
            }

            int const length =
              static_cast<int>(std::min(data.size() - offset, std::size_t{INT_MAX}));
            int const count = SocketPlatform::Send(
              self->socket_, std::span<char const>{data}.subspan(offset, length)
            );

            if (count > 0) {
               offset += static_cast<std::size_t>(count);
               continue;
            }

            if (count == 0) {
               throw std::runtime_error("Socket send made no progress");
            }

            int const error = SocketPlatform::LastError();
            if (SocketPlatform::Interrupted(error)) {
               continue;
            }

            if (!SocketPlatform::WouldBlock(error)) {
               throw std::system_error(error, std::system_category(), "socket send");
            }

            ready.emplace(self->readiness_.Wait(self->socket_, SocketReadiness::Event::WRITE));
         }
         co_await *ready;
      }
   }
}

}  // namespace transport
