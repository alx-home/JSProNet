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

#   include "../tls/AlpnPolicy.h"
#   include "../tls/SchannelTransport.h"

#   include <memory>
#   include <mutex>
#   include <string>
#   include <utility>
#   include <vector>

namespace transport {
namespace {

/** @brief Build the Schannel protocol mask for an inclusive [min, max] range. */
DWORD
ProtocolFlags(SchannelServerConfig const& config) {
   constexpr DWORD ALL = SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER;
   auto const      min = config.min_protocol_;
   auto const      max = config.max_protocol_;

   if (min == "1.2" && max == "1.3") {
      return ALL;
   }

   if (min == "1.2" && max == "1.2") {
      return SP_PROT_TLS1_2_SERVER;
   }

   if (min == "1.3" && max == "1.3") {
      return SP_PROT_TLS1_3_SERVER;
   }

   throw TransportError{
     ErrorCode::TLS,
     "Unsupported TLS version range '" + min + "'..'" + max
       + "' (expected 1.2..1.3, 1.2..1.2 "
         "or 1.3..1.3)"
   };
}

std::shared_ptr<detail::SchannelCredentials>
LoadCredentials(SchannelServerConfig const& config, DWORD flags) {
   if (config.pfx_file_.empty()) {
      throw TransportError{
        ErrorCode::TLS, "Schannel server TLS requires a PKCS#12 (.pfx) certificate file"
      };
   }

   auto loaded = detail::LoadPfxCertificate(config.pfx_file_, config.pfx_password_);
   return detail::SchannelCredentials::Acquire(
     true, loaded.ReleaseCertificate(), loaded.ReleaseStore(), false, flags
   );
}

}  // namespace

struct SchannelTlsEngine::Impl {
   SchannelServerConfig                         config_{};
   DWORD                                        protocol_flags_{0};
   mutable std::mutex                           mutex_;
   std::shared_ptr<detail::SchannelCredentials> credentials_{};
};

SchannelTlsEngine::SchannelTlsEngine(SchannelServerConfig config) {
   static_cast<void>(detail::BuildAlpnProtocols(config.alpn_protocols_));
   detail::ValidateServerAlpn(config.alpn_protocols_);
   auto const flags = ProtocolFlags(config);

   impl_                  = std::make_shared<Impl>();
   impl_->config_         = std::move(config);
   impl_->protocol_flags_ = flags;
   impl_->credentials_    = LoadCredentials(impl_->config_, flags);
}

SchannelTlsEngine::~SchannelTlsEngine() = default;

bool
SchannelTlsEngine::Reload() noexcept(false) {
   if (!impl_) {
      throw TransportError{
        ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
      };
   }

   // Load the new material outside the lock: a failure throws here and the active credentials
   // stay untouched.
   auto             fresh = LoadCredentials(impl_->config_, impl_->protocol_flags_);
   std::scoped_lock lock{impl_->mutex_};
   impl_->credentials_ = std::move(fresh);
   return true;
}

Promise<std::shared_ptr<ITransport>>
SchannelTlsEngine::Wrap(
  SocketReadiness& readiness,
  NativeSocket     socket,
  Limits           limits,
  Timeouts         timeouts
) noexcept(false) {
   std::shared_ptr<detail::SchannelCredentials> credentials{};
   std::vector<std::string>                     alpn{};
   if (impl_) {
      std::scoped_lock lock{impl_->mutex_};
      credentials = impl_->credentials_;
      alpn        = impl_->config_.alpn_protocols_;
   }

   if (!credentials) {
      return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
        ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
      );
   }

   auto retained = readiness.Retain();
   return Promise<std::shared_ptr<ITransport>>{
     [credentials,
      alpn      = std::move(alpn),
      readiness = std::move(retained),
      socket,
      limits,
      timeouts]() mutable -> Promise<std::shared_ptr<ITransport>> {
        auto inner = PlainTransport::Adopt(std::move(readiness), socket, limits, timeouts);

        try {
           auto handshake = co_await detail::AcceptSchannel(credentials, inner, timeouts, alpn);
           co_return std::make_shared<detail::SchannelTransport>(
             credentials, std::move(handshake), inner, limits, timeouts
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

bool
SchannelTlsEngine::Reload() noexcept(false) {
   throw TransportError{
     ErrorCode::UNSUPPORTED, "Schannel TLS backend is not built in this configuration"
   };
}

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
