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

#if !defined(JSPRONET_HAS_HTTP2)
/** @brief Whether this build can serve HTTP/2. Defined by the build system; absent means off. */
#   define JSPRONET_HAS_HTTP2 0
#endif

#if JSPRONET_HAS_HTTP2

#   include <jspronet/core/AsyncSocket.h>
#   include <jspronet/http/Compression.h>
#   include <jspronet/core/Config.h>
#   include <jspronet/http/HttpRequestParser.h>
#   include <jspronet/http/HttpResponse.h>

#   include <functional>
#   include <memory>
#   include <string>
#   include <string_view>

namespace transport {

/**
 * @brief The HTTP/2 connection preface a client sends before any frame (RFC 9113 3.4).
 *
 * Present as a constant because the server has to decide *before* parsing whether a connection is
 * HTTP/1.1 or HTTP/2, and there is no other way to tell them apart without TLS ALPN.
 */
inline constexpr std::string_view HTTP2_PREFACE{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"};

/**
 * @brief Whether a buffer starts with the HTTP/2 preface.
 *
 * @param prefix Bytes received so far; may be shorter than the preface.
 *
 * @return True when the buffer matches the preface up to its length, false when it already
 * diverges.
 *
 * @note A short buffer that matches returns true: the caller keeps reading until it has the full
 *       preface or a mismatch, which is exactly what a partial TCP segment needs.
 */
[[nodiscard]] bool StartsWithHttp2Preface(std::string_view prefix) noexcept;

/** @brief Answer one HTTP/2 request. Same contract as the HTTP/1.1 handler. */
using Http2RequestHandler = std::function<HttpResponse(HttpRequest const&)>;

/**
 * @brief Answer one HTTP/2 request asynchronously, so streams of one connection can run in
 *        parallel.
 *
 * Each invocation is awaited independently: the connection reads and writes while handlers are
 * still running, answers are submitted as they arrive, and a handler that rejects is answered with
 * `500 Internal Server Error` without disturbing the other streams.
 */
using Http2AsyncRequestHandler = std::function<Promise<HttpResponse>(HttpRequest const&)>;

/**
 * @brief Serve one HTTP/2 connection until it closes: cleartext with prior knowledge, or over TLS
 *        after ALPN selected `h2`.
 *
 * Multiplexed streams arrive over one socket; nghttp2 owns HPACK, stream state, flow control and
 * the settings handshake, and this drives it: feed bytes, dispatch completed requests to the
 * handler, submit responses. Every request on the connection goes through the one handler, which
 * is called on this coroutine; use the async overload to run handlers on other threads. For a TLS
 * connection the transport reports the ALPN selection through `NegotiatedProtocol()`, which is
 * what `Server` uses to route `h2` connections here.
 *
 * @param socket Connection to serve.
 * @param handler Answer for each request.
 * @param limits Body and header bounds applied to every stream.
 * @param compression Content-coding policy, the same one the HTTP/1.1 path uses.
 * @param pending Bytes already read from the socket - typically the preface and maybe the first
 *        frames - fed before anything else is read.
 * @param on_exchange Optional per-request report, for the access log.
 *
 * @return A promise resolved when the connection is finished.
 */
[[nodiscard]] Promise<void> ServeHttp2(
  std::shared_ptr<AsyncSocket>                                 socket,
  Http2RequestHandler                                          handler,
  Limits                                                       limits,
  CompressionPolicy                                            compression,
  std::string                                                  pending,
  std::function<void(HttpRequest const&, HttpResponse const&)> on_exchange = {}
);

/**
 * @brief Serve one HTTP/2 connection (cleartext `h2c` or TLS with ALPN `h2`), awaiting each
 *        handler asynchronously.
 *
 * A completed request's handler starts immediately and runs concurrently with other streams on the
 * connection and with I/O. A response is submitted as soon as its handler resolves, so a slow
 * stream no longer delays the others on the same connection. The returned promise resolves only
 * once the connection closed, every started handler answered and all queued frames were written.
 *
 * @param socket Connection to serve.
 * @param handler Asynchronous answer for each request.
 * @param limits Body and header bounds applied to every stream.
 * @param compression Content-coding policy, the same one the HTTP/1.1 path uses.
 * @param pending Bytes already read from the socket, fed before anything else is read.
 * @param on_exchange Optional per-request report, for the access log.
 *
 * @return A promise resolved when the connection is finished.
 */
[[nodiscard]] Promise<void> ServeHttp2(
  std::shared_ptr<AsyncSocket>                                 socket,
  Http2AsyncRequestHandler                                     handler,
  Limits                                                       limits,
  CompressionPolicy                                            compression,
  std::string                                                  pending,
  std::function<void(HttpRequest const&, HttpResponse const&)> on_exchange = {}
);

}  // namespace transport

#endif  // JSPRONET_HAS_HTTP2
