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

#include <jspronet/client/OpenSslClientTls.h>

#include <jspronet/core/Error.h>
#include <jspronet/core/Transport.h>

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS

#   include "../tls/OpenSslTransport.h"

#   include <openssl/err.h>
#   include <openssl/ssl.h>

#   include <bit>
#   include <cstdint>
#   include <memory>
#   include <string>
#   include <utility>
#   include <vector>

namespace transport {

struct OpenSslClientTlsEngine::Impl {
   Impl()                       = default;
   Impl(Impl const&)            = delete;
   Impl& operator=(Impl const&) = delete;
   Impl(Impl&&)                 = delete;
   Impl& operator=(Impl&&)      = delete;

   SSL_CTX* ctx_{nullptr};
   bool     verify_peer_{true};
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

/** @brief Run the client handshake over a plain transport and return the TLS transport. */
Promise<ClientTlsResult>
ConnectOpenSslClient(
  SSL_CTX*                    ctx,
  bool                        verify_peer,
  std::shared_ptr<void>       keep_alive,
  ClientTlsParams             params,
  std::shared_ptr<ITransport> inner,
  Limits                      limits,
  Timeouts                    timeouts
) {
   static_cast<void>(keep_alive);

   auto plain = std::dynamic_pointer_cast<PlainTransport>(inner);
   if (!plain) {
      if (inner) {
         inner->Stop();
      }

      throw TransportError{
        ErrorCode::TLS, "OpenSslClientTlsEngine requires a PlainTransport inner transport"
      };
   }

   auto         readiness = plain->RetainReadiness();
   NativeSocket socket    = plain->Handle();

   SSL* ssl = SSL_new(ctx);
   if (ssl == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "Unable to create TLS client session: " + detail::OpenSslError()
      };
   }

   BIO* bio = jspronet_openssl_socket_bio(socket);
   if (bio == nullptr) {
      SSL_free(ssl);
      throw TransportError{ErrorCode::TLS, "Unable to create TLS BIO: " + detail::OpenSslError()};
   }

   SSL_set_bio(ssl, bio, bio);
   SSL_set_connect_state(ssl);

   if (!params.server_name_.empty()) {
      static_cast<void>(SSL_set_tlsext_host_name(ssl, params.server_name_.c_str()));

      if (verify_peer && SSL_set1_host(ssl, params.server_name_.c_str()) != 1) {
         SSL_free(ssl);

         throw TransportError{
           ErrorCode::TLS, "Unable to configure certificate hostname verification"
         };
      }
   }

   if (!params.alpn_protocols_.empty()) {
      std::vector<unsigned char> wire{};
      for (auto const& protocol : params.alpn_protocols_) {
         if (protocol.empty() || protocol.size() > MAX_ALPN_NAME_LENGTH) {
            SSL_free(ssl);
            throw TransportError{ErrorCode::TLS, "Invalid ALPN protocol name"};
         }

         wire.push_back(static_cast<unsigned char>(protocol.size()));
         wire.insert(wire.end(), protocol.begin(), protocol.end());
      }

      if (SSL_set_alpn_protos(ssl, wire.data(), static_cast<unsigned int>(wire.size())) != 0) {
         SSL_free(ssl);
         throw TransportError{ErrorCode::TLS, "Unable to configure ALPN"};
      }
   }

   try {
      co_await detail::Handshake(ssl, readiness, socket, timeouts);
   } catch (...) {
      SSL_free(ssl);
      readiness.Cancel(socket);

      if (inner) {
         inner->Stop();
      }

      throw;
   }

   unsigned char const* alpn_data = nullptr;
   unsigned int         alpn_len  = 0;
   SSL_get0_alpn_selected(ssl, &alpn_data, &alpn_len);

   ClientTlsResult result{};
   if (alpn_data != nullptr && alpn_len > 0) {
      auto const address = std::bit_cast<std::uintptr_t>(alpn_data);
      result.negotiated_alpn_.assign(std::bit_cast<char const*>(address), alpn_len);
   }

   result.transport_ = std::make_shared<detail::OpenSslTransport>(
     ssl, std::move(readiness), socket, std::move(inner), limits, timeouts
   );

   co_return result;
}

}  // namespace
#   endif

OpenSslClientTlsEngine::OpenSslClientTlsEngine(OpenSslClientConfig config) {
#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
   SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
   if (ctx == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "Unable to create TLS client context: " + detail::OpenSslError()
      };
   }

   if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
      Fail(ctx, "Unable to require TLS 1.2");
   }

   SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
   SSL_CTX_set_mode(
     ctx,
     SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS
   );

   if (config.verify_peer_) {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
      if (!config.ca_file_.empty() || !config.ca_path_.empty()) {
         auto const loaded = SSL_CTX_load_verify_locations(
           ctx,
           config.ca_file_.empty() ? nullptr : config.ca_file_.c_str(),
           config.ca_path_.empty() ? nullptr : config.ca_path_.c_str()
         );

         if (loaded != 1) {
            Fail(ctx, "Unable to load CA trust store");
         }
      } else if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
         Fail(ctx, "Unable to load the system CA trust store");
      }
   } else {
      SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
   }

   if (!config.client_certificate_file_.empty()) {
      if (SSL_CTX_use_certificate_chain_file(ctx, config.client_certificate_file_.c_str()) != 1) {
         Fail(ctx, "Unable to load client certificate '" + config.client_certificate_file_ + "'");
      }

      if (!config.client_key_file_.empty()) {
         if (
           SSL_CTX_use_PrivateKey_file(ctx, config.client_key_file_.c_str(), SSL_FILETYPE_PEM) != 1
         ) {
            Fail(ctx, "Unable to load client private key '" + config.client_key_file_ + "'");
         }

         if (SSL_CTX_check_private_key(ctx) != 1) {
            Fail(ctx, "Client private key does not match the client certificate");
         }
      }
   }

   impl_               = std::make_shared<Impl>();
   impl_->ctx_         = ctx;
   impl_->verify_peer_ = config.verify_peer_;
#   else
   static_cast<void>(config);
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
#   endif
}

OpenSslClientTlsEngine::~OpenSslClientTlsEngine() = default;

Promise<ClientTlsResult>
OpenSslClientTlsEngine::Wrap(
  ClientTlsParams             params,
  std::shared_ptr<ITransport> inner,
  Limits                      limits,
  Timeouts                    timeouts
) noexcept(false) {
#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
   if (!impl_ || impl_->ctx_ == nullptr) {
      return Promise<ClientTlsResult>::template Reject<TransportError>(
        ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
      );
   }

   auto impl = impl_;
   return Promise<ClientTlsResult>{
     [impl, params = std::move(params), inner = std::move(inner), limits, timeouts]() mutable {
        return ConnectOpenSslClient(
          impl->ctx_,
          impl->verify_peer_,
          std::static_pointer_cast<void>(impl),
          std::move(params),
          std::move(inner),
          limits,
          timeouts
        );
     }
   };
#   else
   static_cast<void>(params);
   static_cast<void>(inner);
   static_cast<void>(limits);
   static_cast<void>(timeouts);
   return Promise<ClientTlsResult>::template Reject<TransportError>(
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   );
#   endif
}

std::shared_ptr<IClientTlsEngine>
MakeOpenSslClientTlsEngine(OpenSslClientConfig config) noexcept(false) {
   return std::make_shared<OpenSslClientTlsEngine>(std::move(config));
}

}  // namespace transport

#else

namespace transport {

struct OpenSslClientTlsEngine::Impl {};

OpenSslClientTlsEngine::OpenSslClientTlsEngine(OpenSslClientConfig) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
}

OpenSslClientTlsEngine::~OpenSslClientTlsEngine() = default;

Promise<ClientTlsResult>
OpenSslClientTlsEngine::Wrap(
  ClientTlsParams,
  std::shared_ptr<ITransport>,
  Limits,
  Timeouts
) noexcept(false) {
   return Promise<ClientTlsResult>::template Reject<TransportError>(
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   );
}

std::shared_ptr<IClientTlsEngine>
MakeOpenSslClientTlsEngine(OpenSslClientConfig) noexcept(false) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "OpenSSL TLS backend is not built in this configuration"
   };
}

}  // namespace transport

#endif
