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

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS

#   include "OpenSslTransport.h"

#   include <jspronet/core/Error.h>
#   include <jspronet/core/Observability.h>
#   include <jspronet/core/SocketPlatform.h>

#   include <openssl/err.h>

#   include <algorithm>
#   include <array>
#   include <cerrno>
#   include <chrono>
#   include <climits>
#   include <cstdio>
#   include <cstring>
#   include <system_error>
#   include <utility>

namespace transport::detail {
namespace {

[[noreturn]] void
ThrowSslError(int ssl_error, char const* action) {
   auto const message = std::string{action} + ": " + OpenSslError();
   throw TransportError{
     ErrorCode::TLS, message + " (SSL_get_error=" + std::to_string(ssl_error) + ")"
   };
}

std::chrono::steady_clock::time_point
WaitDeadline(
  SocketReadiness::Retained const&                     readiness,
  std::optional<std::chrono::steady_clock::time_point> read_deadline,
  Duration                                             fallback_budget
) {
   if (read_deadline) {
      return *read_deadline;
   }

   if (fallback_budget <= Duration::zero()) {
      return {};
   }

   return readiness.Now()
          + std::chrono::duration_cast<std::chrono::steady_clock::duration>(fallback_budget);
}

}  // namespace

std::string
OpenSslError() {
   auto const code = ERR_get_error();
   if (code == 0) {
      return "no OpenSSL error detail";
   }

   std::array<char, 256> buffer{};
   ERR_error_string_n(code, buffer.data(), buffer.size());
   return buffer.data();
}

Promise<void>
HandshakeImpl(
  SSL*                      ssl,
  SocketReadiness::Retained readiness,
  NativeSocket              socket,
  Timeouts                  timeouts
) {
   auto const budget = timeouts.header_ > Duration::zero() ? timeouts.header_ : Duration{30'000};
   auto const deadline =
     readiness.Now() + std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);

   for (;;) {
      ERR_clear_error();
      int const result = SSL_do_handshake(ssl);
      if (result == 1) {
         co_return;
      }

      int const error = SSL_get_error(ssl, result);
      if (error == SSL_ERROR_WANT_READ) {
         co_await readiness.Wait(socket, SocketReadiness::Event::READ, deadline);
         continue;
      }

      if (error == SSL_ERROR_WANT_WRITE) {
         co_await readiness.Wait(socket, SocketReadiness::Event::WRITE, deadline);
         continue;
      }

      ThrowSslError(error, "TLS handshake failed");
   }
}

Promise<void>
Handshake(SSL* ssl, SocketReadiness::Retained readiness, NativeSocket socket, Timeouts timeouts) {
   return Promise<void>{[ssl, readiness = std::move(readiness), socket, timeouts]() mutable {
      return HandshakeImpl(ssl, std::move(readiness), socket, timeouts);
   }};
}

OpenSslTransport::OpenSslTransport(
  SSL*                        ssl,
  SocketReadiness::Retained   readiness,
  NativeSocket                socket,
  std::shared_ptr<ITransport> inner,
  Limits                      limits,
  Timeouts                    timeouts
)
   : ssl_{ssl}
   , readiness_{std::move(readiness)}
   , socket_{socket}
   , inner_{std::move(inner)}
   , limits_{std::move(limits)}
   , timeouts_{timeouts} {
   read_buffer_.resize(limits_.read_buffer_bytes_);
}

OpenSslTransport::~OpenSslTransport() {
   try {
      readiness_.Cancel(socket_);
   } catch (std::exception const& error) {
      ReportDiagnostic(
        LogLevel::ERR, std::string{"TLS socket cancellation on destruction failed: "} + error.what()
      );
   }

   if (ssl_ != nullptr) {
      SSL_free(ssl_);
      ssl_ = nullptr;
   }

   // With an inner transport the descriptor belongs to it and is closed when `inner_` is released;
   // otherwise this transport owns the accepted socket.
   if (!inner_) {
      SocketPlatform::Close(socket_);
   }
}

std::string_view
OpenSslTransport::NegotiatedProtocol() const noexcept {
   if (ssl_ == nullptr) {
      return {};
   }

   unsigned char const* data   = nullptr;
   unsigned int         length = 0;
   SSL_get0_alpn_selected(ssl_, &data, &length);
   if (data == nullptr || length == 0) {
      return {};
   }

   return std::string_view{reinterpret_cast<char const*>(data), length};
}

void
OpenSslTransport::Stop() noexcept {
   if (stopped_.exchange(true)) {
      return;
   }

   readiness_.Cancel(socket_);
}

void
OpenSslTransport::SetReadDeadline(Duration budget) noexcept {
   std::scoped_lock lock{mutex_};
   if (budget <= Duration::zero()) {
      read_deadline_.reset();
      return;
   }

   read_deadline_ =
     readiness_.Now() + std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
}

Promise<std::size_t>
OpenSslTransport::Read(std::span<char> buffer) noexcept(false) {
   return Promise<std::size_t>{[self = shared_from_this(), buffer]() {
      return ReadImpl(std::move(self), buffer);
   }};
}

Promise<std::string>
OpenSslTransport::ReadString() noexcept(false) {
   return Promise<std::string>{[self = shared_from_this()]() {
      return ReadStringImpl(std::move(self));
   }};
}

Promise<void>
OpenSslTransport::Write(std::span<char const> data) noexcept(false) {
   std::string copy{data.begin(), data.end()};
   return Promise<void>{[self = shared_from_this(), copy = std::move(copy)]() mutable {
      return WriteImpl(std::move(self), std::move(copy));
   }};
}

Promise<std::size_t>
OpenSslTransport::ReadImpl(std::shared_ptr<OpenSslTransport> self, std::span<char> buffer) {
   if (buffer.empty()) {
      co_return 0;
   }

   for (;;) {
      int                                   result     = 0;
      bool                                  want_read  = false;
      bool                                  want_write = false;
      bool                                  eof        = false;
      std::chrono::steady_clock::time_point deadline{};

      {
         std::scoped_lock lock{self->mutex_};
         if (self->stopped_.load()) {
            throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
         }

         if (self->read_deadline_ && self->readiness_.Now() >= *self->read_deadline_) {
            throw TransportError{ErrorCode::TIMEOUT, "Read exceeded its deadline"};
         }

         deadline = WaitDeadline(self->readiness_, self->read_deadline_, self->timeouts_.header_);

         ERR_clear_error();

         auto const length = static_cast<int>(
           std::min<std::size_t>(buffer.size(), static_cast<std::size_t>(INT_MAX))
         );
         result = SSL_read(self->ssl_, buffer.data(), length);

         if (result > 0) {
            co_return static_cast<std::size_t>(result);
         }

         int const error = SSL_get_error(self->ssl_, result);
         if (error == SSL_ERROR_WANT_READ) {
            want_read = true;
         } else if (error == SSL_ERROR_WANT_WRITE) {
            want_write = true;
         } else if (error == SSL_ERROR_ZERO_RETURN) {
            eof = true;
         } else if (error == SSL_ERROR_SYSCALL && result == 0) {
            eof = true;  // peer closed the transport without close_notify
         } else {
            ThrowSslError(error, "TLS read failed");
         }
      }

      if (eof) {
         co_return 0;
      }

      auto const event = want_write ? SocketReadiness::Event::WRITE : SocketReadiness::Event::READ;
      static_cast<void>(want_read);
      co_await self->readiness_.Wait(self->socket_, event, deadline);
   }
}

Promise<std::string>
OpenSslTransport::ReadStringImpl(std::shared_ptr<OpenSslTransport> self) {
   auto const count =
     co_await self->Read(std::span<char>{self->read_buffer_.data(), self->read_buffer_.size()});
   co_return std::string{self->read_buffer_.data(), count};
}

Promise<void>
OpenSslTransport::WriteImpl(std::shared_ptr<OpenSslTransport> self, std::string data) {
   std::size_t offset = 0;
   while (offset < data.size()) {
      bool                                  want_read  = false;
      bool                                  want_write = false;
      std::chrono::steady_clock::time_point deadline{};

      {
         std::scoped_lock lock{self->mutex_};
         if (self->stopped_.load()) {
            throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
         }

         deadline = WaitDeadline(self->readiness_, std::nullopt, self->timeouts_.write_stall_);

         ERR_clear_error();
         auto const remaining = static_cast<int>(
           std::min<std::size_t>(data.size() - offset, static_cast<std::size_t>(INT_MAX))
         );

         int const result = SSL_write(self->ssl_, data.data() + offset, remaining);
         if (result > 0) {
            offset += static_cast<std::size_t>(result);
            continue;
         }

         int const error = SSL_get_error(self->ssl_, result);
         if (error == SSL_ERROR_WANT_READ) {
            want_read = true;
         } else if (error == SSL_ERROR_WANT_WRITE) {
            want_write = true;
         } else {
            ThrowSslError(error, "TLS write failed");
         }
      }

      auto const event = want_write ? SocketReadiness::Event::WRITE : SocketReadiness::Event::READ;
      static_cast<void>(want_read);
      co_await self->readiness_.Wait(self->socket_, event, deadline);
   }
}

}  // namespace transport::detail

#endif
