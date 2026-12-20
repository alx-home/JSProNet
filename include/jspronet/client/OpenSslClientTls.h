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

/** @brief Trust and optional client-certificate settings of `OpenSslClientTlsEngine`. */
struct OpenSslClientConfig {
   /** @brief PEM file with trusted CA certificates; empty uses the system trust store. */
   std::string ca_file_{};
   /** @brief Directory of hashed CA certificates; empty omits it. */
   std::string ca_path_{};
   /** @brief Verify the server certificate chain and hostname; disable only for tests. */
   bool verify_peer_{true};
   /** @brief Optional PEM client certificate for mutual TLS. */
   std::string client_certificate_file_{};
   /** @brief Optional PEM client private key for mutual TLS. */
   std::string client_key_file_{};
};

/**
 * @brief OpenSSL-backed client TLS engine for `https://` and `wss://`.
 *
 * Built only when JSProNet was configured with `JSPRONET_TLS` and OpenSSL was found. The engine
 * verifies the server certificate against the configured (or system) trust store and the requested
 * hostname, sends SNI, offers ALPN in the caller's order and reports the negotiated protocol back
 * so `HttpClient` can select HTTP/2 or HTTP/1.1. Requires an inner `PlainTransport` created by the
 * library.
 */
class OpenSslClientTlsEngine final : public IClientTlsEngine {
public:
   /**
    * @brief Build a client context from trust settings.
    *
    * @param config CA location, verification flag and optional client certificate.
    *
    * @throws TransportError with `ErrorCode::TLS` or `ErrorCode::UNSUPPORTED` when the
    * configuration cannot be loaded or the backend is not built.
    */
   explicit OpenSslClientTlsEngine(OpenSslClientConfig config = {}) noexcept(false);
   ~OpenSslClientTlsEngine() override;
   OpenSslClientTlsEngine(OpenSslClientTlsEngine const&)            = delete;
   OpenSslClientTlsEngine& operator=(OpenSslClientTlsEngine const&) = delete;
   OpenSslClientTlsEngine(OpenSslClientTlsEngine&&)                 = delete;
   OpenSslClientTlsEngine& operator=(OpenSslClientTlsEngine&&)      = delete;

   /** @brief Perform the TLS client handshake over an established plain transport. */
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

/** @brief Create an OpenSSL client TLS engine. */
[[nodiscard]] std::shared_ptr<IClientTlsEngine> MakeOpenSslClientTlsEngine(
  OpenSslClientConfig config = {}
) noexcept(false);

}  // namespace transport
