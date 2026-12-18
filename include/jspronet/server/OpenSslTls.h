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

namespace transport {

/** @brief PEM files an `OpenSslTlsEngine` server needs. */
struct OpenSslServerConfig {
   /** @brief PEM file with the server certificate followed by any intermediates. */
   std::string certificate_chain_file_{};
   /** @brief PEM file with the certificate's private key. */
   std::string private_key_file_{};
};

/**
 * @brief OpenSSL-backed server TLS engine (`SSL_CTX` + `SSL` transport).
 *
 * Built only when JSProNet was configured with `JSPRONET_TLS` and OpenSSL (`libssl`) was found;
 * otherwise `MakeOpenSslTlsEngine` rejects with `ErrorCode::UNSUPPORTED`. The engine requires
 * TLS 1.2 or newer, loads the configured PEM certificate chain and key, and exposes the TLS layer
 * through the same `ITransport` seam as plain connections, so HTTP/1.1 and WebSocket work over TLS
 * unchanged. HTTP/2 over TLS is not negotiated by this engine; the server-side h2c path remains
 * cleartext only.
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
    * @throws TransportError with `ErrorCode::TLS` or `ErrorCode::UNSUPPORTED` when the configuration
    *         cannot be loaded or the backend is not built.
    */
   explicit OpenSslTlsEngine(OpenSslServerConfig config) noexcept(false);
   ~OpenSslTlsEngine() override;

   /** @brief Perform the TLS server handshake and return the encrypting transport. */
   WPromise<std::shared_ptr<ITransport>> Wrap(
     SocketReadiness& readiness,
     NativeSocket     socket,
     Limits           limits,
     Timeouts         timeouts
   ) noexcept(false) override;

   /** @brief Whether the backend is compiled in; false for the stub build. */
   [[nodiscard]] bool Secured() const noexcept override { return true; }

private:
   struct Impl;
   std::shared_ptr<Impl> impl_;
};

/** @brief Create an OpenSSL server TLS engine from PEM files. */
[[nodiscard]] std::shared_ptr<ITlsEngine> MakeOpenSslTlsEngine(OpenSslServerConfig config) noexcept(false);

}  // namespace transport
