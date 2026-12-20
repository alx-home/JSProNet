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

#pragma once

#include <jspronet/client/ClientTls.h>

#include <memory>
#include <string>

namespace transport {

/** @brief Trust and optional client-certificate settings of `SchannelClientTlsEngine`. */
struct SchannelClientConfig {
   /** @brief PEM or DER file with trusted root certificates; empty uses the Windows system roots.
    */
   std::string ca_file_{};
   /** @brief Verify the server certificate chain and hostname; disable only for tests. */
   bool verify_peer_{true};
   /** @brief Optional PKCS#12 (`.pfx`) client certificate for mutual TLS. */
   std::string client_pfx_file_{};
   /** @brief Password protecting @ref client_pfx_file_; empty for an unprotected file. */
   std::string client_pfx_password_{};
};

/**
 * @brief Windows Schannel-backed client TLS engine for `https://` and `wss://`.
 *
 * Built on Windows when JSProNet was configured with `JSPRONET_SCHANNEL` (the default). It uses
 * Schannel's own certificate chain and SSL policy verification against the configured root store
 * (or the Windows system store when @ref SchannelClientConfig::ca_file_ is empty), sends SNI from
 * the URL hostname, offers ALPN in the caller's order and reports the negotiated protocol back so
 * `HttpClient` can select HTTP/2 or HTTP/1.1. Requires an inner `PlainTransport` created by the
 * library.
 */
class SchannelClientTlsEngine final : public IClientTlsEngine {
public:
   /**
    * @brief Prepare Schannel client credentials and load the trust store.
    *
    * @param config Trust store, verification flag and optional client certificate.
    *
    * @throws TransportError with `ErrorCode::TLS` or `ErrorCode::UNSUPPORTED` when the
    * configuration cannot be loaded or the backend is not built.
    */
   explicit SchannelClientTlsEngine(SchannelClientConfig config = {}) noexcept(false);
   ~SchannelClientTlsEngine() override;
   SchannelClientTlsEngine(SchannelClientTlsEngine const&)            = delete;
   SchannelClientTlsEngine& operator=(SchannelClientTlsEngine const&) = delete;
   SchannelClientTlsEngine(SchannelClientTlsEngine&&)                 = delete;
   SchannelClientTlsEngine& operator=(SchannelClientTlsEngine&&)      = delete;

   /** @brief Perform the Schannel client handshake over an established plain transport. */
   [[nodiscard]] Promise<ClientTlsResult> Wrap(
     ClientTlsParams             params,
     std::shared_ptr<ITransport> inner,
     Limits                      limits,
     Timeouts                    timeouts
   ) noexcept(false) override;

   /** @brief Whether the backend is compiled in; false for the stub build. */
   [[nodiscard]] bool Secured() const noexcept override { return true; }

private:
   struct Impl;
   std::shared_ptr<Impl> impl_;
};

/** @brief Create a Schannel client TLS engine. */
[[nodiscard]] std::shared_ptr<IClientTlsEngine> MakeSchannelClientTlsEngine(
  SchannelClientConfig config = {}
) noexcept(false);

}  // namespace transport
