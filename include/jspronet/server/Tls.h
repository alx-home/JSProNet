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

#include <jspronet/core/SocketReadiness.h>
#include <jspronet/core/Transport.h>

#include <promise/promise.h>

#include <memory>

namespace transport {

/**
 * @brief Turns an accepted connection into a transport, optionally negotiating TLS.
 *
 * This is the whole TLS contract: an engine receives the accepted socket plus its poller, and
 * returns an `ITransport` the rest of the library reads and writes through. Because the HTTP layer,
 * the WebSocket layer and `Server` all depend on `ITransport` and never on TLS, an engine can be:
 *
 * - **absent** - `NullTlsEngine` returns plain TCP, and no crypto code is linked at all;
 * - **yours** - implement `Wrap` around OpenSSL, Schannel, mbedTLS, wolfSSL or a test double;
 * - **layered** - return a transport that itself wraps another transport (compression, recording).
 *
 * The library ships `NullTlsEngine` plus the opt-in OpenSSL and Schannel engines
 * (`OpenSslTls.h`, `SchannelTls.h`). A TLS backend is a deliberate choice by the application,
 * which is why nothing here depends on a particular crypto library.
 */
class ITlsEngine {
public:
   /** @brief Release the engine; connections already wrapped stay valid. */
   virtual ~ITlsEngine() = default;

   ITlsEngine(ITlsEngine const&)            = delete;
   ITlsEngine& operator=(ITlsEngine const&) = delete;
   ITlsEngine(ITlsEngine&&)                 = delete;
   ITlsEngine& operator=(ITlsEngine&&)      = delete;

protected:
   /**
    * @brief Construct through a derived engine only.
    *
    * @note Declared explicitly: deleting the copy constructor suppresses the implicit one,
    *       and `std::make_shared<NullTlsEngine>` needs a default constructor.
    */
   ITlsEngine() = default;

public:
   /**
    * @brief Wrap an accepted connection.
    *
    * @param readiness Poller used for readiness waits; must outlive the returned transport.
    * @param socket Accepted handle; ownership transfers to the returned transport on success.
    * @param limits Size limits to apply to the connection.
    * @param timeouts Deadlines to apply, including a TLS handshake budget.
    *
    * @return A handle for the transport the library should use. A handle, not a bare `Promise`:
    * an\n    *         interface cannot let the caller `co_await` a coroutine body, which is
    * undefined behaviour.
    *
    * @throws std::system_error if the handshake fails; the caller must close `socket` in that case.
    */
   [[nodiscard]] virtual Promise<std::shared_ptr<ITransport>> Wrap(
     SocketReadiness& readiness,
     NativeSocket     socket,
     Limits           limits,
     Timeouts         timeouts
   ) noexcept(false) = 0;

   /**
    * @brief Wrap a transport the server already built, instead of an accepted socket.
    *
    * This is the seam that lets TLS compose with any I/O model. `Wrap(readiness, socket, ...)`
    * assumes the transport it builds is readiness-driven, which is true for the poller and false
    * for a completion port: there is nothing to wait on, so a handshake cannot be driven that way.
    * Given an already-built transport, an engine just decorates it - decrypt on read, encrypt on
    * write - and the I/O model underneath is irrelevant.
    *
    * The default implementation reports that the engine cannot do this, so engines written against
    * the readiness overload keep compiling and keep working on the poller; only a server configured
    * with both TLS and a completion port needs the override.
    *
    * @param inner Transport to decorate; ownership transfers on success.
    * @param limits Size limits to apply.
    * @param timeouts Deadlines to apply, including a TLS handshake budget.
    *
    * @return A handle for the secured transport.
    *
    * @throws TransportError with `ErrorCode::TLS` when the engine does not support it, and
    *         `std::system_error` if the handshake fails.
    */
   [[nodiscard]] virtual Promise<std::shared_ptr<ITransport>>
   Wrap(std::shared_ptr<ITransport> inner, Limits limits, Timeouts timeouts) noexcept(false);

   /**
    * @brief Whether this engine secures connections.
    *
    * @return True for a real TLS engine; false for `NullTlsEngine`. Lets a server log which mode it
    *         runs in, and lets a test assert the seam is wired.
    */
   [[nodiscard]] virtual bool Secured() const noexcept = 0;

   /**
    * @brief Reload the certificate and key material from the configured files.
    *
    * Connections accepted after a successful reload use the new material; established connections
    * keep the context they handshook with. The default implementation reports that the engine does
    * not support reloading.
    *
    * @return True when new material was loaded and swapped in.
    *
    * @throws std::exception (TransportError on the built-in engines) when the new material is
    *         unreadable or invalid; the previous material then stays active.
    */
   virtual bool Reload() noexcept(false) { return false; }
};

/**
 * @brief Engine that does no TLS: the default.
 *
 * Guarantees that a build without TLS links no crypto library: this class depends on
 * `PlainTransport` only.
 */
class NullTlsEngine final : public ITlsEngine {
public:
   /** @brief Wrap nothing: hand back a plain TCP transport. */
   Promise<std::shared_ptr<ITransport>> Wrap(
     SocketReadiness& readiness,
     NativeSocket     socket,
     Limits           limits,
     Timeouts         timeouts
   ) noexcept(false) override;

   /**
    * @brief Report that connections are not secured.
    *
    * @return Always false.
    */
   [[nodiscard]] bool Secured() const noexcept override { return false; }

   /**
    * @brief Hand the transport back unchanged.
    *
    * Nothing to negotiate, so the server's own transport is already the answer. This is what makes
    * a completion port usable without a TLS engine.
    *
    * @param inner Transport to hand back; ownership transfers.
    *
    * @return A handle resolving to @p inner.
    */
   Promise<std::shared_ptr<ITransport>>
   Wrap(std::shared_ptr<ITransport> inner, Limits, Timeouts) noexcept(false) override;
};

/**
 * @brief Shared `NullTlsEngine`, for a `ServerConfig` default.
 *
 * @return A process-wide inert engine.
 */
[[nodiscard]] std::shared_ptr<ITlsEngine> MakeNullTlsEngine();

}  // namespace transport
