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

#include <jspronet/client/SchannelClientTls.h>

#include <jspronet/core/Error.h>

#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL

#   include <jspronet/core/Transport.h>

#   include "../tls/SchannelTransport.h"

#   include <memory>
#   include <string>
#   include <utility>

namespace transport {

struct SchannelClientTlsEngine::Impl {
   Impl()                                                         = default;
   Impl(Impl const&)                                              = delete;
   Impl& operator=(Impl const&)                                   = delete;
   Impl(Impl&&)                                                   = delete;
   Impl&                                        operator=(Impl&&) = delete;
   std::shared_ptr<detail::SchannelCredentials> credentials_{};
   HCERTSTORE                                   trusted_roots_{nullptr};
   bool                                         verify_peer_{true};

   ~Impl() {
      credentials_.reset();
      if (trusted_roots_ != nullptr) {
         CertCloseStore(trusted_roots_, 0);
      }
   }
};

SchannelClientTlsEngine::SchannelClientTlsEngine(SchannelClientConfig config) {
   impl_ = std::make_shared<Impl>();

   if (!config.ca_file_.empty()) {
      impl_->trusted_roots_ = detail::LoadPemTrustStore(config.ca_file_);
   }

   impl_->verify_peer_ = config.verify_peer_;

   if (config.client_pfx_file_.empty()) {
      impl_->credentials_ = detail::SchannelCredentials::Acquire(false, nullptr, nullptr, true);
   } else {
      auto client_certificate =
        detail::LoadPfxCertificate(config.client_pfx_file_, config.client_pfx_password_);
      impl_->credentials_ = detail::SchannelCredentials::Acquire(
        false, client_certificate.ReleaseCertificate(), client_certificate.ReleaseStore(), true
      );
   }
}

SchannelClientTlsEngine::~SchannelClientTlsEngine() = default;

Promise<ClientTlsResult>
SchannelClientTlsEngine::Wrap(
  ClientTlsParams             params,
  std::shared_ptr<ITransport> inner,
  Limits                      limits,
  Timeouts                    timeouts
) noexcept(false) {
   if (!impl_ || !impl_->credentials_) {
      return Promise<ClientTlsResult>::template Reject<TransportError>(
        ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
      );
   }

   auto impl = impl_;
   return Promise<ClientTlsResult>{
     [impl, params = std::move(params), inner = std::move(inner), limits, timeouts]() mutable
       -> Promise<ClientTlsResult> {
        if (!inner) {
           throw TransportError{
             ErrorCode::TLS, "SchannelClientTlsEngine requires an inner transport"
           };
        }

        auto handshake = co_await detail::ConnectSchannel(
          impl->credentials_,
          inner,
          timeouts,
          params.server_name_,
          std::move(params.alpn_protocols_),
          impl->verify_peer_,
          impl->trusted_roots_
        );

        ClientTlsResult result{};
        result.negotiated_alpn_ = std::move(handshake.negotiated_alpn_);
        result.transport_       = std::make_shared<detail::SchannelTransport>(
          impl->credentials_, std::move(handshake), inner, limits, timeouts
        );

        co_return result;
     }
   };
}

std::shared_ptr<IClientTlsEngine>
MakeSchannelClientTlsEngine(SchannelClientConfig config) noexcept(false) {
   return std::make_shared<SchannelClientTlsEngine>(std::move(config));
}

}  // namespace transport

#else

namespace transport {

struct SchannelClientTlsEngine::Impl {};

SchannelClientTlsEngine::SchannelClientTlsEngine(SchannelClientConfig) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
   };
}

SchannelClientTlsEngine::~SchannelClientTlsEngine() = default;

Promise<ClientTlsResult>
SchannelClientTlsEngine::Wrap(
  ClientTlsParams,
  std::shared_ptr<ITransport>,
  Limits,
  Timeouts
) noexcept(false) {
   return Promise<ClientTlsResult>::template Reject<TransportError>(
     ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
   );
}

std::shared_ptr<IClientTlsEngine>
MakeSchannelClientTlsEngine(SchannelClientConfig) noexcept(false) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
   };
}

}  // namespace transport

#endif
