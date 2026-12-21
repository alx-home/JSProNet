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

#include <jspronet/server/Tls.h>

#include <memory>
#include <string>
#include <vector>

namespace transport {

/** @brief PKCS#12 file and password a `SchannelTlsEngine` server needs. */
struct SchannelServerConfig {
   /** @brief Path to a PKCS#12 (`.pfx`) file with the certificate chain and its private key. */
   std::string pfx_file_{};
   /** @brief Password protecting @ref pfx_file_; empty for an unprotected file. */
   std::string pfx_password_{};
   /** @brief Lowest TLS version accepted: `"1.2"` (default) or `"1.3"`. */
   std::string min_protocol_{"1.2"};
   /** @brief Highest TLS version accepted: `"1.2"` or `"1.3"` (default). */
   std::string max_protocol_{"1.3"};
   /**
    * @brief ALPN protocols advertised in order of preference (default `{"http/1.1"}`).
    *
    * The server picks the first entry a client also offers. Use `{"h2", "http/1.1"}` to serve
    * HTTP/2 over TLS next to HTTP/1.1: a connection whose handshake selects `h2` is handed to the
    * HTTP/2 driver, and every other connection stays HTTP/1.1. Advertising `"h2"` requires a build
    * with `JSPRONET_HTTP2=ON`; `"h2c"` is cleartext-only and rejected. An empty list disables
    * ALPN advertisement.
    */
   std::vector<std::string> alpn_protocols_{"http/1.1"};
};

/**
 * @brief Windows Schannel-backed server TLS engine (`AcquireCredentialsHandle` + stream context).
 *
 * Built on Windows when JSProNet was configured with `JSPRONET_SCHANNEL` (the default); on other
 * platforms, or when the option is disabled, `MakeSchannelTlsEngine` rejects with
 * `ErrorCode::UNSUPPORTED`. The engine uses the operating system's Schannel provider, so it links
 * no third-party TLS library. It requires TLS 1.2 or newer, imports the configured PKCS#12
 * certificate with a non-persisted private key, and exposes the encrypted stream through the same
 * `ITransport` seam as plain connections, so HTTP/1.1 and WebSocket work over TLS unchanged. With
 * `JSPRONET_HTTP2=ON`, advertising `"h2"` in `alpn_protocols_` negotiates HTTP/2 over TLS through
 * ALPN (RFC 9113 3.2); `Server` routes connections whose handshake selected `h2` to its HTTP/2
 * driver and keeps every other connection on HTTP/1.1. Without nghttp2 the engine refuses to
 * advertise `"h2"` instead of negotiating a protocol the server cannot speak.
 *
 * The transport is driven by the `SocketReadiness` poller passed to `Wrap`; completion-port
 * transport decoration is not supported by this engine.
 */
class SchannelTlsEngine final : public ITlsEngine {
public:
   /**
    * @brief Import the PKCS#12 certificate and prepare Schannel server credentials.
    *
    * @param config PKCS#12 file and password to load.
    *
    * @throws TransportError with `ErrorCode::TLS` or `ErrorCode::UNSUPPORTED` when the certificate
    *         cannot be loaded or the backend is not built. The ALPN list is validated eagerly:
    *         empty names, names longer than 255 bytes, `"h2c"`, and `"h2"` without
    *         `JSPRONET_HTTP2=ON` are rejected with `ErrorCode::TLS`.
    */
   explicit SchannelTlsEngine(SchannelServerConfig config) noexcept(false);
   ~SchannelTlsEngine() override;

   SchannelTlsEngine(SchannelTlsEngine const&)            = delete;
   SchannelTlsEngine& operator=(SchannelTlsEngine const&) = delete;
   SchannelTlsEngine(SchannelTlsEngine&&)                 = delete;
   SchannelTlsEngine& operator=(SchannelTlsEngine&&)      = delete;

   /** @brief Perform the Schannel server handshake and return the encrypting transport. */
   Promise<std::shared_ptr<ITransport>> Wrap(
     SocketReadiness& readiness,
     NativeSocket     socket,
     Limits           limits,
     Timeouts         timeouts
   ) noexcept(false) override;

   /** @brief Whether the backend is compiled in; false for the stub build. */
   [[nodiscard]] bool Secured() const noexcept override { return true; }

   /**
    * @brief Re-import the PKCS#12 file and swap the credentials used for new connections.
    *
    * @throws TransportError when the file is missing or invalid; the previous credentials remain
    *         active in that case.
    */
   bool Reload() noexcept(false) override;

private:
   struct Impl;
   std::shared_ptr<Impl> impl_;
};

/** @brief Create a Schannel server TLS engine from a PKCS#12 file. */
[[nodiscard]] std::shared_ptr<ITlsEngine> MakeSchannelTlsEngine(
  SchannelServerConfig config
) noexcept(false);

}  // namespace transport
