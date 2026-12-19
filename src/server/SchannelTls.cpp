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

#include <jspronet/server/SchannelTls.h>

#include <jspronet/core/Error.h>

#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL

#   include <jspronet/core/Transport.h>

#   include "../tls/SchannelTransport.h"

#   include <memory>
#   include <string>
#   include <utility>

namespace transport {

struct SchannelTlsEngine::Impl {
   std::shared_ptr<detail::SchannelCredentials> credentials_{};
};

SchannelTlsEngine::SchannelTlsEngine(SchannelServerConfig config) {
   if (config.pfx_file_.empty()) {
      throw TransportError{
        ErrorCode::TLS, "Schannel server TLS requires a PKCS#12 (.pfx) certificate file"
      };
   }

   auto loaded         = detail::LoadPfxCertificate(config.pfx_file_, config.pfx_password_);
   impl_               = std::make_shared<Impl>();
   impl_->credentials_ = detail::SchannelCredentials::Acquire(
     true, loaded.ReleaseCertificate(), loaded.ReleaseStore(), false
   );
}

SchannelTlsEngine::~SchannelTlsEngine() = default;

Promise<std::shared_ptr<ITransport>>
SchannelTlsEngine::Wrap(
  SocketReadiness& readiness,
  NativeSocket     socket,
  Limits           limits,
  Timeouts         timeouts
) noexcept(false) {
   if (!impl_ || !impl_->credentials_) {
      return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
        ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
      );
   }

   auto impl     = impl_;
   auto retained = readiness.Retain();
   return Promise<std::shared_ptr<ITransport>>{
     [impl, readiness = std::move(retained), socket, limits, timeouts]() mutable
       -> Promise<std::shared_ptr<ITransport>> {
        auto inner = PlainTransport::Adopt(std::move(readiness), socket, limits, timeouts);

        try {
           auto handshake = co_await detail::AcceptSchannel(impl->credentials_, inner, timeouts);
           co_return std::make_shared<detail::SchannelTransport>(
             impl->credentials_, std::move(handshake), inner, limits, timeouts
           );
        } catch (...) {
           inner->Stop();
           static_cast<void>(inner->Release());
           throw;
        }
     }
   };
}

std::shared_ptr<ITlsEngine>
MakeSchannelTlsEngine(SchannelServerConfig config) noexcept(false) {
   return std::make_shared<SchannelTlsEngine>(std::move(config));
}

}  // namespace transport

#else

namespace transport {

struct SchannelTlsEngine::Impl {};

SchannelTlsEngine::SchannelTlsEngine(SchannelServerConfig) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
   };
}

SchannelTlsEngine::~SchannelTlsEngine() = default;

Promise<std::shared_ptr<ITransport>>
SchannelTlsEngine::Wrap(SocketReadiness&, NativeSocket, Limits, Timeouts) noexcept(false) {
   return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
     ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
   );
}

std::shared_ptr<ITlsEngine>
MakeSchannelTlsEngine(SchannelServerConfig) noexcept(false) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
   };
}

}  // namespace transport

#endif
