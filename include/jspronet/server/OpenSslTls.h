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

/** @brief PEM files an `OpenSslTlsEngine` server needs. */
struct OpenSslServerConfig {
   /** @brief PEM file with the server certificate followed by any intermediates. */
   std::string certificate_chain_file_{};
   /** @brief PEM file with the certificate's private key. */
   std::string private_key_file_{};
   /** @brief Lowest TLS version accepted: `"1.0"`, `"1.1"`, `"1.2"` (default) or `"1.3"`. */
   std::string min_version_{"1.2"};
   /** @brief Highest TLS version accepted; empty keeps the library default (normally TLS 1.3). */
   std::string max_version_{};
   /** @brief OpenSSL cipher list for TLS 1.2 and below; empty keeps the library default. */
   std::string cipher_list_{};
   /** @brief OpenSSL cipher suites for TLS 1.3; empty keeps the library default. */
   std::string ciphersuites_{};
   /** @brief PEM CA bundle for client certificates; non-empty enables client-certificate checks. */
   std::string client_ca_file_{};
   /** @brief Whether a client certificate is mandatory when @ref client_ca_file_ is set. */
   bool require_client_cert_{false};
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
 * @brief OpenSSL-backed server TLS engine (`SSL_CTX` + `SSL` transport).
 *
 * Built only when JSProNet was configured with `JSPRONET_TLS` and OpenSSL (`libssl`) was found;
 * otherwise `MakeOpenSslTlsEngine` rejects with `ErrorCode::UNSUPPORTED`. The engine requires
 * TLS 1.2 or newer, loads the configured PEM certificate chain and key, and exposes the TLS layer
 * through the same `ITransport` seam as plain connections, so HTTP/1.1 and WebSocket work over TLS
 * unchanged. With `JSPRONET_HTTP2=ON`, advertising `"h2"` in `alpn_protocols_` negotiates HTTP/2
 * over TLS through ALPN (RFC 9113 3.2); `Server` routes connections whose handshake selected `h2`
 * to its HTTP/2 driver and keeps every other connection on HTTP/1.1. Without nghttp2 the engine
 * refuses to advertise `"h2"` instead of negotiating a protocol the server cannot speak.
 *
 * The transport is driven by the `SocketReadiness` poller passed to `Wrap`; completion-port
 * transport decoration is not supported by this engine.
 */
class OpenSslTlsEngine final : public ITlsEngine {
public:
   /**
    * @brief Load the certificate and private key and prepare a server context.
    *
    * @param config PEM files to load.
    *
    * @throws TransportError with `ErrorCode::TLS` or `ErrorCode::UNSUPPORTED` when the
    * configuration cannot be loaded or the backend is not built. The ALPN list is validated
    * eagerly: empty names, names longer than 255 bytes, `"h2c"`, and `"h2"` without
    * `JSPRONET_HTTP2=ON` are rejected with `ErrorCode::TLS`.
    */
   explicit OpenSslTlsEngine(OpenSslServerConfig config) noexcept(false);
   ~OpenSslTlsEngine() override;

   OpenSslTlsEngine(OpenSslTlsEngine const&)            = delete;
   OpenSslTlsEngine& operator=(OpenSslTlsEngine const&) = delete;
   OpenSslTlsEngine(OpenSslTlsEngine&&)                 = delete;
   OpenSslTlsEngine& operator=(OpenSslTlsEngine&&)      = delete;

   /** @brief Perform the TLS server handshake and return the encrypting transport. */
   Promise<std::shared_ptr<ITransport>> Wrap(
     SocketReadiness& readiness,
     NativeSocket     socket,
     Limits           limits,
     Timeouts         timeouts
   ) noexcept(false) override;

   /** @brief Whether the backend is compiled in; false for the stub build. */
   [[nodiscard]] bool Secured() const noexcept override { return true; }

   /**
    * @brief Reload the certificate chain and key from the configured PEM files.
    *
    * Builds a new context and swaps it in for connections accepted afterwards; established
    * connections keep the context they handshook with.
    *
    * @throws TransportError when the files are unreadable or invalid; the previous context stays
    *         active in that case.
    */
   bool Reload() noexcept(false) override;

private:
   struct Impl;
   std::shared_ptr<Impl> impl_;
};

/** @brief Create an OpenSSL server TLS engine from PEM files. */
[[nodiscard]] std::shared_ptr<ITlsEngine> MakeOpenSslTlsEngine(OpenSslServerConfig config) noexcept(
  false
);

}  // namespace transport
