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

#include <jspronet/core/AsyncSocket.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>

#include <stdexcept>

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
      : socket_(&socket)
      , active_(&active) {
      std::scoped_lock lock{socket_->mutex_};

      if (socket_->stopped_) {
         throw std::runtime_error("Socket is stopped");
      }

      if (*active_) {
         throw std::logic_error("A socket operation is already in progress");
      }

      *active_ = true;
   }
   /** @brief Release the reserved operation slot. */
   ~Operation() {
      std::scoped_lock lock{socket_->mutex_};
      *active_ = false;
   }

   Operation(Operation const&)            = delete;
   Operation& operator=(Operation const&) = delete;
   Operation(Operation&&)                 = delete;
   Operation& operator=(Operation&&)      = delete;

private:
   AsyncSocket* socket_;
   bool*        active_;
};

std::shared_ptr<AsyncSocket>
AsyncSocket::Adopt(SocketReadiness& readiness, NativeSocket socket) {
   return Wrap(PlainTransport::Adopt(readiness, socket), socket);
}

std::shared_ptr<AsyncSocket>
AsyncSocket::Wrap(std::shared_ptr<ITransport> transport, NativeSocket handle) {
   struct AsyncSocketEnabler : public AsyncSocket {
      AsyncSocketEnabler(NativeSocket handle, std::shared_ptr<ITransport> transport)
         : AsyncSocket(handle, std::move(transport)) {}
   };

   return std::make_shared<AsyncSocketEnabler>(handle, std::move(transport));
}

AsyncSocket::AsyncSocket(SocketReadiness& readiness, NativeSocket socket)
   : transport_{PlainTransport::Adopt(readiness, socket)} {}

AsyncSocket::AsyncSocket(NativeSocket, std::shared_ptr<ITransport> transport)
   : transport_{std::move(transport)} {}

AsyncSocket::~AsyncSocket() = default;

Promise<std::string>
AsyncSocket::Read() {
   auto task = [self = shared_from_this()] {
      return ReadImpl(self);
   };
   return Promise<std::string>{std::move(task)};
}

Promise<void>
AsyncSocket::Write(std::string data) {
   return Promise<void>{[self = shared_from_this(), data = std::move(data)]() mutable {
      return WriteImpl(self, std::move(data));
   }};
}

Promise<void>
AsyncSocket::WriteMany(std::vector<std::string> parts) {
   return Promise<void>{[self = shared_from_this(), parts = std::move(parts)]() mutable {
      return WriteManyImpl(self, std::move(parts));
   }};
}

void
AsyncSocket::SetReadDeadline(Duration budget) noexcept {
   if (transport_) {
      transport_->SetReadDeadline(budget);
   }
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

   if (transport_) {
      transport_->Stop();
   }
}

std::string_view
AsyncSocket::NegotiatedProtocol() const noexcept {
   return transport_ ? transport_->NegotiatedProtocol() : std::string_view{};
}

Promise<std::string>
AsyncSocket::ReadImpl(std::shared_ptr<AsyncSocket> self) {
   Operation operation{*self, self->reading_};
   auto      transport = self->transport_;
   if (!transport) {
      throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
   }

   // The transport owns the staging buffer - it decides the read size from
   // `Limits::read_buffer_bytes_` - which is what lets a TLS transport hand back decrypted
   // plaintext instead of raw records, without this layer knowing about records.
   auto text = co_await transport->ReadString();
   co_return text;
}

Promise<void>
AsyncSocket::WriteImpl(std::shared_ptr<AsyncSocket> self, std::string data) {
   Operation operation{*self, self->writing_};
   auto      transport = self->transport_;
   if (!transport) {
      throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
   }

   co_await transport->Write(std::span<char const>{data});
}

Promise<void>
AsyncSocket::WriteManyImpl(std::shared_ptr<AsyncSocket> self, std::vector<std::string> parts) {
   Operation operation{*self, self->writing_};
   auto      transport = self->transport_;
   if (!transport) {
      throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
   }

   std::vector<std::span<char const>> views{};
   views.reserve(parts.size());
   for (auto const& part : parts) {
      views.emplace_back(part);
   }

   co_await transport->WriteMany(views);
}

}  // namespace transport
