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

#include <jspronet/server/OpenSslTls.h>

#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS

#   include "../tls/OpenSslTransport.h"

#   include <openssl/err.h>
#   include <openssl/ssl.h>

#   include <memory>
#   include <stdexcept>
#   include <string>
#   include <utility>

namespace transport {

struct OpenSslTlsEngine::Impl {
   SSL_CTX* ctx_{nullptr};
   ~Impl() {
      if (ctx_ != nullptr) {
         SSL_CTX_free(ctx_);
      }
   }
};

#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
namespace {

[[noreturn]] void
Fail(SSL_CTX* ctx, std::string const& action) {
   auto const message = action + ": " + detail::OpenSslError();
   if (ctx != nullptr) {
      SSL_CTX_free(ctx);
   }

   throw TransportError{ErrorCode::TLS, message};
}

}  // namespace
#   endif

OpenSslTlsEngine::OpenSslTlsEngine(OpenSslServerConfig config) {
#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
   if (config.certificate_chain_file_.empty() || config.private_key_file_.empty()) {
      throw TransportError{
        ErrorCode::TLS, "OpenSSL server TLS requires a certificate chain and private key file"
      };
   }

   SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
   if (ctx == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "Unable to create TLS server context: " + detail::OpenSslError()
      };
   }

   if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
      Fail(ctx, "Unable to require TLS 1.2");
   }

   SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
   SSL_CTX_set_mode(
     ctx,
     SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS
   );

   if (SSL_CTX_use_certificate_chain_file(ctx, config.certificate_chain_file_.c_str()) != 1) {
      Fail(ctx, "Unable to load certificate chain '" + config.certificate_chain_file_ + "'");
   }

   if (SSL_CTX_use_PrivateKey_file(ctx, config.private_key_file_.c_str(), SSL_FILETYPE_PEM) != 1) {
      Fail(ctx, "Unable to load private key '" + config.private_key_file_ + "'");
   }

   if (SSL_CTX_check_private_key(ctx) != 1) {
      Fail(ctx, "Private key does not match the certificate");
   }

   impl_       = std::make_shared<Impl>();
   impl_->ctx_ = ctx;
#   else
   static_cast<void>(config);
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
#   endif
}

OpenSslTlsEngine::~OpenSslTlsEngine() = default;

Promise<std::shared_ptr<ITransport>>
OpenSslTlsEngine::Wrap(
  SocketReadiness& readiness,
  NativeSocket     socket,
  Limits           limits,
  Timeouts         timeouts
) noexcept(false) {
#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
   if (!impl_ || impl_->ctx_ == nullptr) {
      return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
        ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
      );
   }

   auto impl     = impl_;
   auto retained = readiness.Retain();
   return Promise<std::shared_ptr<ITransport>>{
     [impl, readiness = std::move(retained), socket, limits, timeouts]() mutable
       -> Promise<std::shared_ptr<ITransport>> {
        SocketPlatform::Nonblocking(socket);

        SSL* ssl = SSL_new(impl->ctx_);
        if (ssl == nullptr) {
           throw TransportError{
             ErrorCode::TLS, "Unable to create TLS server session: " + detail::OpenSslError()
           };
        }

        BIO* bio = BIO_new_socket(static_cast<int>(socket), BIO_NOCLOSE);
        if (bio == nullptr) {
           SSL_free(ssl);
           throw TransportError{
             ErrorCode::TLS, "Unable to create TLS BIO: " + detail::OpenSslError()
           };
        }

        SSL_set_bio(ssl, bio, bio);
        SSL_set_accept_state(ssl);

        try {
           co_await detail::Handshake(ssl, readiness, socket, timeouts);
        } catch (...) {
           SSL_free(ssl);
           // Retire the poller's view of the socket before the caller closes the raw handle: a
           // readiness wait may have completed while the poller still has to drop its kernel
           // registration for that descriptor.
           readiness.Cancel(socket);
           throw;
        }

        co_return std::make_shared<detail::OpenSslTransport>(
          ssl,
          std::move(readiness),
          socket,
          std::shared_ptr<ITransport>{},
          std::move(limits),
          timeouts
        );
     }
   };
#   else
   static_cast<void>(readiness);
   static_cast<void>(socket);
   static_cast<void>(limits);
   static_cast<void>(timeouts);
   return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   );
#   endif
}

std::shared_ptr<ITlsEngine>
MakeOpenSslTlsEngine(OpenSslServerConfig config) noexcept(false) {
   return std::make_shared<OpenSslTlsEngine>(std::move(config));
}

}  // namespace transport

#else

namespace transport {

struct OpenSslTlsEngine::Impl {};

OpenSslTlsEngine::OpenSslTlsEngine(OpenSslServerConfig) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
}

OpenSslTlsEngine::~OpenSslTlsEngine() = default;

Promise<std::shared_ptr<ITransport>>
OpenSslTlsEngine::Wrap(SocketReadiness&, NativeSocket, Limits, Timeouts) noexcept(false) {
   return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   );
}

std::shared_ptr<ITlsEngine>
MakeOpenSslTlsEngine(OpenSslServerConfig) noexcept(false) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
}

}  // namespace transport

#endif
