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

#   include "../tls/AlpnPolicy.h"
#   include "../tls/OpenSslTransport.h"

#   include <openssl/err.h>
#   include <openssl/ssl.h>

#   include <memory>
#   include <mutex>
#   include <stdexcept>
#   include <string>
#   include <utility>
#   include <vector>

namespace transport {

struct OpenSslTlsEngine::Impl {
   Impl()                       = default;
   Impl(Impl const&)            = delete;
   Impl& operator=(Impl const&) = delete;
   Impl(Impl&&)                 = delete;
   Impl& operator=(Impl&&)      = delete;

   OpenSslServerConfig        config_{};
   std::vector<unsigned char> alpn_wire_{};
   mutable std::mutex         mutex_{};
   SSL_CTX*                   ctx_{nullptr};
   ~Impl() {
      if (ctx_ != nullptr) {
         SSL_CTX_free(ctx_);
      }
   }
};

#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
namespace {

constexpr std::size_t MAX_ALPN_NAME_LENGTH = 255;

[[noreturn]] void
Fail(SSL_CTX* ctx, std::string const& action) {
   auto const message = action + ": " + detail::OpenSslError();
   if (ctx != nullptr) {
      SSL_CTX_free(ctx);
   }

   throw TransportError{ErrorCode::TLS, message};
}

int
ParseTlsVersion(std::string const& version) {
   if (version == "1.0") {
      return TLS1_VERSION;
   }

   if (version == "1.1") {
      return TLS1_1_VERSION;
   }

   if (version == "1.2") {
      return TLS1_2_VERSION;
   }

   if (version == "1.3") {
      return TLS1_3_VERSION;
   }

   throw TransportError{ErrorCode::TLS, "Unsupported TLS version '" + version + "'"};
}

std::vector<unsigned char>
BuildAlpnWire(std::vector<std::string> const& protocols) {
   std::vector<unsigned char> wire{};
   for (auto const& protocol : protocols) {
      if (protocol.empty() || protocol.size() > MAX_ALPN_NAME_LENGTH) {
         throw TransportError{ErrorCode::TLS, "Invalid ALPN protocol name"};
      }

      wire.push_back(static_cast<unsigned char>(protocol.size()));
      wire.insert(wire.end(), protocol.begin(), protocol.end());
   }

   return wire;
}

int
AlpnSelect(
  SSL* /*ssl*/,
  unsigned char const** out,
  unsigned char*        outlen,
  unsigned char const*  in,
  unsigned int          inlen,
  void*                 arg
) {
   auto const* wire = static_cast<std::vector<unsigned char> const*>(arg);
   if (wire == nullptr || wire->empty()) {
      return SSL_TLSEXT_ERR_NOACK;
   }

   if (
     SSL_select_next_proto(
       const_cast<unsigned char**>(out),  // NOLINT(cppcoreguidelines-pro-type-const-cast)
       outlen,
       wire->data(),
       static_cast<unsigned int>(wire->size()),
       in,
       inlen
     )
     == OPENSSL_NPN_NEGOTIATED
   ) {
      return SSL_TLSEXT_ERR_OK;
   }

   return SSL_TLSEXT_ERR_NOACK;
}

SSL_CTX*
BuildContext(OpenSslServerConfig const& config, std::vector<unsigned char>& alpn_wire) {
   if (config.certificate_chain_file_.empty() || config.private_key_file_.empty()) {
      throw TransportError{
        ErrorCode::TLS, "OpenSSL server TLS requires a certificate chain and private key file"
      };
   }

   auto const min_version =
     ParseTlsVersion(config.min_version_.empty() ? std::string{"1.2"} : config.min_version_);
   int const max_version = config.max_version_.empty() ? 0 : ParseTlsVersion(config.max_version_);

   SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
   if (ctx == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "Unable to create TLS server context: " + detail::OpenSslError()
      };
   }

   if (SSL_CTX_set_min_proto_version(ctx, min_version) != 1) {
      Fail(ctx, "Unable to set the minimum TLS version");
   }

   if (max_version != 0 && SSL_CTX_set_max_proto_version(ctx, max_version) != 1) {
      Fail(ctx, "Unable to set the maximum TLS version");
   }

   SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
   SSL_CTX_set_mode(
     ctx,
     SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS
   );

   if (
     !config.cipher_list_.empty() && SSL_CTX_set_cipher_list(ctx, config.cipher_list_.c_str()) != 1
   ) {
      Fail(ctx, "Unable to apply the configured cipher list");
   }

   if (
     !config.ciphersuites_.empty()
     && SSL_CTX_set_ciphersuites(ctx, config.ciphersuites_.c_str()) != 1
   ) {
      Fail(ctx, "Unable to apply the configured TLS 1.3 cipher suites");
   }

   if (SSL_CTX_use_certificate_chain_file(ctx, config.certificate_chain_file_.c_str()) != 1) {
      Fail(ctx, "Unable to load certificate chain '" + config.certificate_chain_file_ + "'");
   }

   if (SSL_CTX_use_PrivateKey_file(ctx, config.private_key_file_.c_str(), SSL_FILETYPE_PEM) != 1) {
      Fail(ctx, "Unable to load private key '" + config.private_key_file_ + "'");
   }

   if (SSL_CTX_check_private_key(ctx) != 1) {
      Fail(ctx, "Private key does not match the certificate");
   }

   if (!config.client_ca_file_.empty()) {
      if (SSL_CTX_load_verify_locations(ctx, config.client_ca_file_.c_str(), nullptr) != 1) {
         Fail(ctx, "Unable to load client CA bundle '" + config.client_ca_file_ + "'");
      }

      int const mode =
        SSL_VERIFY_PEER | (config.require_client_cert_ ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0);
      SSL_CTX_set_verify(ctx, mode, nullptr);
   }

   if (!alpn_wire.empty()) {
      SSL_CTX_set_alpn_select_cb(ctx, AlpnSelect, &alpn_wire);
   }

   return ctx;
}

/** @brief Accept a TLS connection, run the handshake and return the encrypting transport. */
Promise<std::shared_ptr<ITransport>>
AcceptOpenSslConnection(
  SSL_CTX*                  ctx,
  SocketReadiness::Retained readiness,
  NativeSocket              socket,
  Limits                    limits,
  Timeouts                  timeouts
) {
   SocketPlatform::Nonblocking(socket);

   SSL* ssl = SSL_new(ctx);
   SSL_CTX_free(ctx);
   if (ssl == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "Unable to create TLS server session: " + detail::OpenSslError()
      };
   }

   BIO* bio = jspronet_openssl_socket_bio(socket);
   if (bio == nullptr) {
      SSL_free(ssl);
      throw TransportError{ErrorCode::TLS, "Unable to create TLS BIO: " + detail::OpenSslError()};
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
     ssl, std::move(readiness), socket, std::shared_ptr<ITransport>{}, limits, timeouts
   );
}

}  // namespace
#   endif

OpenSslTlsEngine::OpenSslTlsEngine(OpenSslServerConfig config) {
#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
   impl_             = std::make_shared<Impl>();
   impl_->config_    = std::move(config);
   impl_->alpn_wire_ = BuildAlpnWire(impl_->config_.alpn_protocols_);
   detail::ValidateServerAlpn(impl_->config_.alpn_protocols_);
   impl_->ctx_       = BuildContext(impl_->config_, impl_->alpn_wire_);
#   else
   static_cast<void>(config);
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
#   endif
}

OpenSslTlsEngine::~OpenSslTlsEngine() = default;

bool
OpenSslTlsEngine::Reload() noexcept(false) {
#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
   if (!impl_) {
      throw TransportError{
        ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
      };
   }

   // Build the new context outside the lock: a failure throws and the active context is kept.
   SSL_CTX*         fresh = BuildContext(impl_->config_, impl_->alpn_wire_);
   std::scoped_lock lock{impl_->mutex_};
   std::swap(impl_->ctx_, fresh);
   if (fresh != nullptr) {
      SSL_CTX_free(fresh);
   }

   return true;
#   else
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
#   endif
}

Promise<std::shared_ptr<ITransport>>
OpenSslTlsEngine::Wrap(
  SocketReadiness& readiness,
  NativeSocket     socket,
  Limits           limits,
  Timeouts         timeouts
) noexcept(false) {
#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
   SSL_CTX* ctx = nullptr;
   if (impl_) {
      std::scoped_lock lock{impl_->mutex_};
      ctx = impl_->ctx_;
      if (ctx != nullptr) {
         SSL_CTX_up_ref(ctx);
      }
   }

   if (ctx == nullptr) {
      return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
        ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
      );
   }

   auto retained = readiness.Retain();
   return Promise<std::shared_ptr<ITransport>>{
     [ctx, readiness = std::move(retained), socket, limits, timeouts]() mutable {
        return AcceptOpenSslConnection(ctx, std::move(readiness), socket, limits, timeouts);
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

bool
OpenSslTlsEngine::Reload() noexcept(false) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
}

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
