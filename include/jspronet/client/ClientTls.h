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

#include <jspronet/core/Config.h>
#include <jspronet/core/Transport.h>

#include <promise/promise.h>

#include <memory>
#include <string>
#include <vector>

namespace transport {

/** @brief Parameters a client TLS engine needs before it can secure an outbound connection. */
struct ClientTlsParams {
   /** @brief Hostname from the URL, for SNI and certificate hostname verification. */
   std::string server_name_{};
   /** @brief ALPN protocol names in preference order, for example `h2`, `http/1.1`. */
   std::vector<std::string> alpn_protocols_{};
};

/** @brief Secured transport and the ALPN protocol selected by the peer. */
struct ClientTlsResult {
   /** @brief Transport the HTTP/WebSocket client should read and write through. */
   std::shared_ptr<ITransport> transport_{};
   /** @brief Selected ALPN protocol, empty when ALPN was not negotiated. */
   std::string negotiated_alpn_{};
};

/**
 * @brief Outbound TLS seam.
 *
 * The library ships no TLS backend. An application that needs `https://` or `wss://` implements
 * this interface over its chosen TLS library: it receives the already-connected plain transport,
 * negotiates TLS with the supplied SNI hostname and ALPN list, and returns the transport that
 * encrypts writes and decrypts reads.
 */
class IClientTlsEngine {
public:
   virtual ~IClientTlsEngine() = default;

   IClientTlsEngine(IClientTlsEngine const&)            = delete;
   IClientTlsEngine& operator=(IClientTlsEngine const&) = delete;
   IClientTlsEngine(IClientTlsEngine&&)                 = delete;
   IClientTlsEngine& operator=(IClientTlsEngine&&)      = delete;

   /**
    * @brief Secure an established plain TCP transport.
    *
    * @param params Server name and ALPN offer.
    * @param inner Connected transport; ownership transfers to the returned transport on success.
    * @param limits Size limits for the connection.
    * @param timeouts Deadlines, including the handshake budget.
    *
    * @return Promise resolved with the secured transport and negotiated ALPN protocol.
    */
   [[nodiscard]] virtual Promise<ClientTlsResult> Wrap(
     ClientTlsParams             params,
     std::shared_ptr<ITransport> inner,
     Limits                      limits,
     Timeouts                    timeouts
   ) noexcept(false) = 0;

   /** @brief Whether this engine can actually secure connections. */
   [[nodiscard]] virtual bool Secured() const noexcept = 0;

protected:
   IClientTlsEngine() = default;
};

/**
 * @brief Default client TLS engine: refuses `https://` and `wss://` instead of using plaintext.
 */
class NullClientTlsEngine final : public IClientTlsEngine {
public:
   [[nodiscard]] Promise<ClientTlsResult> Wrap(
     ClientTlsParams             params,
     std::shared_ptr<ITransport> inner,
     Limits                      limits,
     Timeouts                    timeouts
   ) noexcept(false) override;

   [[nodiscard]] bool Secured() const noexcept override { return false; }
};

/** @brief Construct the default refusing client TLS engine. */
[[nodiscard]] std::shared_ptr<IClientTlsEngine> MakeNullClientTlsEngine();

}  // namespace transport
