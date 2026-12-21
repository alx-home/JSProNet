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

#include <jspronet/core/Acceptor.h>
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/http/Compression.h>
#include <jspronet/core/Config.h>
#include <jspronet/core/Error.h>
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/core/Observability.h>
#include <jspronet/core/Proactor.h>
#include <jspronet/server/Tls.h>
#include <jspronet/core/Types.h>

#include <promise/promise.h>

#include <array>
#include <cstdint>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <string_view>

namespace transport {

class RequestStream;

/** @brief How a request was answered, for logging and metrics hooks. */
struct ExchangeResult {
   /** @brief Status actually sent. */
   Status status_{Status::OK};
   /** @brief Bytes written for the response, header block included. */
   std::size_t bytes_{};
   /** @brief Whether the connection stayed open afterwards. */
   bool keep_alive_{};
   /** @brief Raw peer address text; empty when the exchange did not come from a socket. */
   std::string peer_{};
};

/**
 * @brief Called once per completed exchange, on the handler thread.
 *
 * This is the access log. A server that faces clients directly has nothing in front of it to record
 * what was served, so without this an incident leaves no trace beyond aggregate counters.
 *
 * @param result Status, size and keep-alive decision.
 * @param request Request that was answered.
 *
 * @note Runs before the response is written, so it measures a decision rather than a delivery. Keep
 *       it fast and non-blocking: it is on the request path.
 */
using AccessLog = std::function<void(ExchangeResult const&, HttpRequest const&)>;

/** @brief Layout padding that follows the 16-bit port field before the next 8-byte member. */
constexpr std::size_t SERVER_PORT_TRAILING_PADDING = 6;
/** @brief Layout padding that follows a lone `bool` before the next 8-byte member. */
constexpr std::size_t SERVER_BOOL_TRAILING_PADDING = 7;

/** @brief Everything the server needs to start. */
struct ServerConfig {
   /** @brief Default port used when `port_` is not set explicitly. */
   static constexpr std::uint16_t DEFAULT_PORT = 8080;
   /** @brief Port to listen on; `0` picks an ephemeral port. */
   std::uint16_t port_{DEFAULT_PORT};
   /** @brief Layout padding; reserved, not configuration. Keeps `listen_address_` 8-byte aligned.
    */
   std::array<std::uint8_t, SERVER_PORT_TRAILING_PADDING> port_padding_{};
   /**
    * @brief Address literal the listener binds to: an IPv4 dotted quad or an IPv6 literal.
    *
    * `127.0.0.1` (the default) restricts the server to loopback: a service that never asked to be
    * reachable from the network is not. `0.0.0.0` listens on every IPv4 interface, `::` on every
    * IPv6 interface and - because the listener clears `IPV6_V6ONLY` - also accepts IPv4-mapped
    * clients (dual-stack) where the operating system supports it. `::1` restricts to IPv6 loopback.
    *
    * `transport::Secure` sets the address for the chosen exposure profile (`REVERSE_PROXY` keeps it
    * on loopback behind the proxy; `DIRECT` opens `0.0.0.0` because TLS and the shared secret are
    * then mandatory).
    *
    * @throws std::invalid_argument from `Server::Create` if the value is not an IP literal.
    */
   std::string listen_address_{"127.0.0.1"};
   /** @brief Size limits applied per connection. */
   Limits limits_{Limits::Default()};
   /** @brief Deadlines applied to each connection phase. */
   Timeouts timeouts_{Timeouts::Default()};
   /** @brief Connection count, per-peer and keep-alive policy. */
   ConnectionPolicy policy_{ConnectionPolicy::Default()};
   /** @brief Number of threads used to run handlers. */
   std::size_t threads_{4};

   /**
    * @brief Number of poller threads, each owning its own `SocketReadiness`.
    *
    * Connections are handed to the pollers round-robin at accept, so readiness work and the
    * dispatch it causes spread over cores instead of queueing behind one thread. `1` keeps the
    * single-poller behaviour; values above the machine's core count gain nothing. The listener
    * itself stays on the first poller: accepting is one syscall per connection, and spreading it
    * would need `SO_REUSEPORT` and one listener per poller for no measured benefit.
    */
   std::size_t pollers_{1};

   /** @brief Whether to reuse connections for further requests when the peer allows it. */
   bool keep_alive_{true};
   /** @brief Layout padding; reserved, not configuration. Keeps `tls_` 8-byte aligned. */
   std::array<std::uint8_t, SERVER_BOOL_TRAILING_PADDING> keep_alive_padding_{};

#if JSPRONET_HAS_IOCP
   /**
    * @brief Number of I/O completion port threads; `0` keeps the readiness poller.
    *
    * Setting this switches connection I/O from the poller to a completion port, which removes the
    * `WSAPoll` scan and the per-completion hand-off to the handler pool: a waiting coroutine is
    * resumed on the thread that received the completion. Accepting still goes through `Acceptor`,
    * so `pollers_` is unused in this mode.
    *
    * It composes with TLS: the transport the port produces is handed to `ITlsEngine::Wrap`, so an
    * engine that supports decorating a transport keeps working. An engine that only implements the
    * readiness overload rejects the connection with `ErrorCode::TLS` rather than serving it
    * unsecured.
    *
    * Only declared where completion ports exist, so selecting it on another platform is a compile
    * error rather than a runtime surprise.
    */
   std::size_t proactor_threads_{0};
#endif

   /**
    * @brief TLS engine used for every accepted connection.
    *
    * Defaults to `NullTlsEngine`, so a build with no TLS library links no crypto code. Assign your
    * own engine to negotiate TLS: the HTTP and WebSocket layers never learn the difference.
    */
   std::shared_ptr<ITlsEngine> tls_{MakeNullTlsEngine()};

   /**
    * @brief Metrics counters, always maintained.
    *
    * Shared with the poller and every session, so an application can read them at any time. Attach
    * a `Metrics::Sink` to publish instead of scraping.
    */
   std::shared_ptr<Metrics> metrics_{std::make_shared<Metrics>()};

   /**
    * @brief Maximum number of requests executing concurrently; further requests get `503`.
    *
    * Zero means unlimited. The budget covers handler execution (HTTP/1.1 buffered and streaming,
    * upgrades and HTTP/2 streams), not idle keep-alive connections, and is released however the
    * exchange ends.
    */
   std::size_t max_in_flight_requests_{0};

   /**
    * @brief Accept a HAProxy PROXY protocol v1 header on every incoming connection.
    *
    * When enabled, the first bytes of each connection must be a single `PROXY ...\r\n` line (max
    * 107 bytes). The advertised source address becomes the request peer used by guards, access
    * logs and rate limiting; the connection's real address is ignored for identity. Only enable
    * this when every client reaching the listener is a trusted load balancer or proxy that strips
    * client-supplied headers; a direct client could otherwise choose its own address.
    */
   bool proxy_protocol_{false};
   /** @brief Layout padding; reserved, not configuration. Keeps `clock_` 8-byte aligned. */
   std::array<std::uint8_t, SERVER_BOOL_TRAILING_PADDING> proxy_protocol_padding_{};

   /**
    * @brief Time source for every deadline in this server.
    *
    * Defaults to `MakeSystemClock()`. Replacing it makes timeouts testable without sleeping: a fake
    * clock advanced by the test expires the poller waits and the transport deadlines together,
    * because the transports read time through the poller they are attached to.
    */
   std::shared_ptr<Clock> clock_{MakeSystemClock()};

   /** @brief Where the library reports its own diagnostics; null silences them. */
   std::shared_ptr<LogSink> log_{};

   /**
    * @brief Per-request access log.
    *
    * Called once for every exchange the server completes, with the status it sent, the bytes it
    * wrote and whether the connection stayed open. Direct-facing deployments need this: with no
    * reverse proxy there is nothing else recording what was served.
    */
   AccessLog access_log_{};

   /**
    * @brief Admission decision evaluated before any handler, for every request and upgrade.
    *
    * The guard receives the parsed request, the raw peer address text and whether the request is a
    * WebSocket upgrade. Returning a response refuses the request: the response is written as-is
    * (through `response_filter_` and the access log) and the application handler never runs. An
    * upgrade refusal closes the connection without entering the WebSocket layer.
    *
    * Running here rather than inside each handler is what makes authorization impossible to
    * forget: protocol errors and wrong `Host`/`Origin` are refused by the server first, then every
    * surviving request passes through this hook before routing. `transport::Secure` installs one
    * backed by `SecurityPolicy`.
    */
   using RequestGuard =
     std::function<std::optional<HttpResponse>(HttpRequest const&, std::string_view, bool)>;
   /** @brief Admission hook evaluated before any handler; see `RequestGuard`. */
   RequestGuard request_guard_{};

   /**
    * @brief Response filter applied to every handler and guard response before it is serialized.
    *
    * Receives the request, the response to amend in place and the raw peer address text. Installed
    * by `transport::Secure` to add security headers, a request identifier and the bootstrap session
    * cookie. Also runs before compression, keep-alive decisions, metrics and the access log, so
    * those observe the final bytes.
    */
   using ResponseFilter = std::function<void(HttpRequest const&, HttpResponse&, std::string_view)>;
   /** @brief Response hook applied before serialization; see `ResponseFilter`. */
   ResponseFilter response_filter_{};

   /**
    * @brief Response compression: threshold, levels and quality.
    *
    * Enabled by default when the build links a coder, because a server facing clients directly has
    * no proxy to do it. Set `threshold_bytes_` above any body you serve to turn it off without
    * rebuilding, or build with `JSPRONET_COMPRESSION=none`.
    */
   CompressionPolicy compression_{CompressionPolicy::Default()};

#if JSPRONET_HAS_HTTP2
   /**
    * @brief Accept cleartext HTTP/2 alongside HTTP/1.1 on the same port.
    *
    * A connection that opens with the HTTP/2 preface is served as `h2c` with prior knowledge; every
    * other connection stays HTTP/1.1. Direct-facing deployments want this: with no TLS there is no
    * ALPN, so prior knowledge is the only negotiation available, and browsers will not use `h2c`
    * without it being explicitly configured anyway.
    *
    * This flag only governs that cleartext sniffing. HTTP/2 over TLS is negotiated by ALPN: when
    * the TLS engine advertises `"h2"` in its `alpn_protocols_` and the handshake selects it, the
    * connection is served by the HTTP/2 driver regardless of `http2_`, and a TLS connection that
    * did not select `h2` is never sniffed for the cleartext preface. `Secure()` leaves this flag
    * `false` for every profile.
    *
    * Only declared where nghttp2 is linked, so selecting it on a build without HTTP/2 is a compile
    * error rather than a silent no-op.
    */
   bool http2_{true};
   /** @brief Layout padding; reserved, not configuration. Keeps `allowed_hosts_` 8-byte aligned. */
   std::array<std::uint8_t, SERVER_BOOL_TRAILING_PADDING> http2_padding_{};
#endif

   /**
    * @brief Authorities this server answers to; empty accepts any well-formed one.
    *
    * RFC 9110 7.2 asks a server to reject a request whose `Host` it does not recognise, and that is
    * what stops DNS rebinding: an attacker points `evil.example` at `127.0.0.1`, the browser then
    * sends `Host: evil.example`, and a server that only checks "a Host is present" serves the
    * request to the attacker's page. Listing the names this service is reachable under closes it.
    *
    * Entries are compared case-insensitively against the `Host` header, with the port ignored, so
    * `localhost` matches `localhost:8080` and `127.0.0.1:8080` matches an entry of `127.0.0.1`.
    *
    * @note Empty by default, because the correct set is deployment knowledge - a library cannot
    *       know whether it is reachable as `localhost`, a LAN name or a public host. A
    *       control-plane server should always set it; see also `require_same_origin_`.
    */
   std::vector<std::string> allowed_hosts_{};

   /**
    * @brief Refuse a WebSocket upgrade whose `Origin` is not one of `allowed_origins_`.
    *
    * `true` by default. This is the check that matters for a local control server: a page on any
    * site can open `ws://127.0.0.1:<port>`, and the WebSocket handshake is not subject to CORS, so
    * without an `Origin` check the browser is a confused deputy that lets a random website drive
    * whatever the socket controls.
    *
    * A request with no `Origin` is refused while this is on: a browser always sends one for a
    * WebSocket handshake, so its absence means a non-browser client, which is exactly the case a
    * relayed control socket should not accept by default. Set `allowed_origins_` to `{"*"}` to
    * accept any origin, or turn this off for a non-browser client.
    */
   bool require_same_origin_{true};
   /** @brief Layout padding; reserved, not configuration. Keeps `allowed_origins_` 8-byte aligned.
    */
   std::array<std::uint8_t, SERVER_BOOL_TRAILING_PADDING> require_same_origin_padding_{};

   /**
    * @brief Origins accepted by `require_same_origin_`; empty accepts the server's own authority.
    *
    * Matched exactly (case-insensitive) against the `Origin` header, which is a scheme, host and
    * port: `http://localhost:8080`, not `localhost`. The special value `*` accepts anything.
    *
    * When empty, an origin is accepted when its host is one of `allowed_hosts_` - so a server that
    * lists its authorities gets same-origin enforcement without repeating them. With neither set,
    * every upgrade is refused, which is the safe end of the scale: it fails closed and the message
    * says how to fix it.
    */
   std::vector<std::string> allowed_origins_{};
};

/**
 * @brief One-call HTTP/1.1 and WebSocket server.
 *
 * It owns the pool, the readiness poller and the listener, then runs an accept loop that applies
 * the configured limits, deadlines, connection caps and graceful shutdown. A handler only has to
 * return a response; everything a production server needs is already wired:
 *
 * ```cpp
 * auto server = transport::Server::Create(config);
 * server->OnRequest([](transport::Request const& request) {
 *    return transport::HttpResponse::Text(transport::Status::OK, "hello");
 * });
 * co_await server->Run();
 * server->Drain(5s);
 * ```
 *
 * `Pool`, `SocketReadiness`, `Acceptor` and `AsyncSocket` stay public for callers that need the
 * lower layers, but this is the documented entry point.
 */
class Server {
public:
   /**
    * @brief A parsed request plus the socket it arrived on.
    *
    * Exposes the raw `HttpRequest` and a coroutine-friendly body reader.
    */
   class Request {
   public:
      /**
       * @brief Wrap a parsed request and record its body size.
       *
       * @param request Parsed request, taken by value.
       * @param transport Transport that produced it; null when only metadata is handed over.
       * @param body_bytes Declared body length, or zero when the request has no body.
       * @param peer Raw peer address text (`FormatPeerAddress`), or empty for a synthetic request.
       */
      Request(
        HttpRequest                     request,
        std::shared_ptr<PlainTransport> transport,
        std::size_t                     body_bytes,
        std::string                     peer   = {},
        struct Limits                   limits = Limits::Default()
      );

      /** @brief Parsed request metadata and headers. */
      [[nodiscard]] HttpRequest const& Raw() const noexcept { return request_; }

      /** @brief Raw peer address text, e.g. `127.0.0.1`; empty for a synthetic request. */
      [[nodiscard]] std::string_view Peer() const noexcept { return peer_; }

      /**
       * @brief Size limits configured on the listener that accepted this request.
       *
       * Pass them to `WebSocketStream::Accept(socket, request.Raw(), request.ConfiguredLimits())`
       * so the upgraded stream enforces the same message and output caps as the listener.
       */
      [[nodiscard]] Limits const& ConfiguredLimits() const noexcept { return limits_; }

      /** @brief Request method. */
      [[nodiscard]] Method Method() const noexcept { return request_.method_; }

      /** @brief Request target, for example `/index.html`. */
      [[nodiscard]] std::string_view Target() const noexcept { return request_.target_; }

      /** @brief Case-insensitive header lookup. */
      [[nodiscard]] std::optional<std::string_view> Header(std::string_view name) const noexcept {
         return request_.Get(name);
      }

      /** @brief Typed header lookup. */
      [[nodiscard]] std::optional<std::string_view> Header(transport::Header name) const noexcept {
         return request_.Get(name);
      }

      /** @brief Path part of the request target, without the query string. */
      [[nodiscard]] std::string_view Path() const noexcept;

      /** @brief Raw query string of the request target, without the leading `?`. */
      [[nodiscard]] std::string_view QueryString() const noexcept;

      /**
       * @brief Look up the first value of a named query parameter.
       *
       * @param name Decoded parameter name.
       *
       * @return The decoded value, or `std::nullopt` when the parameter is absent.
       */
      [[nodiscard]] std::optional<std::string> Query(std::string_view name) const;

      /**
       * @brief Look up a cookie sent by the client.
       *
       * @param name Cookie name.
       *
       * @return The cookie value, or `std::nullopt` when absent.
       */
      [[nodiscard]] std::optional<std::string> Cookie(std::string_view name) const;

      /** @brief Declared body size, or zero when there is none. */
      [[nodiscard]] std::size_t BodySize() const noexcept { return body_bytes_; }

      /**
       * @brief Read the whole body.
       *
       * @return The body bytes, empty when the request has none.
       *
       * @note Bounded by `Limits::body_bytes_`; a larger body rejects with `ErrorCode::TOO_LARGE`.
       */
      [[nodiscard]] Promise<std::string> ReadBody() noexcept(false);

   private:
      HttpRequest                     request_;
      std::shared_ptr<PlainTransport> transport_;
      std::size_t                     body_bytes_{};
      std::string                     peer_{};
      Limits                          limits_{};
      bool                            body_consumed_{};
   };

   /** @brief Handler for a plain HTTP exchange. */
   using RequestHandler = std::function<HttpResponse(Request const&)>;

   /**
    * @brief Handler for a streaming HTTP exchange.
    *
    * The request headers are available in the `Request`, and the body is read incrementally from
    * the `RequestStream` instead of being buffered whole first. The handler owns the body reads:
    * if it answers without consuming the whole body, the connection is closed after the response.
    */
   using StreamingRequestHandler =
     std::function<Promise<HttpResponse>(Request const&, RequestStream&)>;

   /**
    * @brief Handler deciding whether an `Expect: 100-continue` upload is wanted.
    *
    * @param headers Request metadata; the body has not been read yet.
    *
    * @return `true` to send `100 Continue`; `false` to answer `417` and close without reading the
    * body.
    */
   using ExpectHandler = std::function<bool(HttpRequest const& headers)>;

   /**
    * @brief Handler for an upgrade; it owns the connection until its promise settles.
    *
    * The handler performs the handshake itself - usually with `WebSocketStream::Accept` - and
    * resolves once the session is over. The server keeps the connection tracked and accounted for
    * while the promise is pending, then closes the socket.
    *
    * Ownership is what makes this the right shape: `WebSocketStream` allows one reader, so a
    * handler that shared the stream with the server would lose messages to whichever side read
    * first. Rejecting an upgrade is the handler's own decision, and it can write whatever response
    * it wants before resolving.
    */
   using UpgradeHandler =
     std::function<Promise<void>(Request const&, std::shared_ptr<AsyncSocket>)>;

   /**
    * @brief Create a server and bind its listener.
    *
    * @param config Listener, limits, deadlines and policy.
    *
    * @return The server, ready for handlers and `Run`.
    *
    * @throws std::system_error if the listener cannot be created or bound.
    * @throws TransportError if the server state cannot be allocated.
    */
   [[nodiscard]] static std::shared_ptr<Server> Create(ServerConfig config = {}) noexcept(false);

   /** @brief Stop accepting, drain live connections and release everything. */
   ~Server();

   Server(Server const&)            = delete;
   Server& operator=(Server const&) = delete;
   Server(Server&&)                 = delete;
   Server& operator=(Server&&)      = delete;

   /**
    * @brief Install the HTTP handler.
    *
    * @param handler Called for every non-upgrade request. Defaults to `404 Not Found`.
    *
    * @return This server, for chaining.
    */
   Server& OnRequest(RequestHandler handler);

   /**
    * @brief Install a streaming HTTP handler.
    *
    * Selects the request body streaming path: only the request head is read before dispatch and
    * the handler reads the body through the `RequestStream`. Takes precedence over `OnRequest`
    * when both are installed. HTTP/2 requests keep the buffered handler path.
    *
    * @param handler Called for every non-upgrade HTTP/1.1 request.
    *
    * @return This server, for chaining.
    */
   Server& OnRequest(StreamingRequestHandler handler);

   /**
    * @brief Install the upgrade handler.
    *
    * @param handler Performs the handshake and owns the connection until its promise settles.
    *
    * @return This server, for chaining.
    */
   Server& OnUpgrade(UpgradeHandler handler);

   /**
    * @brief Install an `Expect: 100-continue` decision handler.
    *
    * @param handler Called once the headers arrived and before the body is read. Without one, the
    *        interim `100 Continue` is sent automatically.
    *
    * @return This server, for chaining.
    */
   Server& OnExpect(ExpectHandler handler);

   /**
    * @brief Accept and serve connections until `Drain()` or `Stop()`.
    *
    * @return A promise resolved once the accept loop has finished.
    *
    * @note The coroutine keeps itself alive with a shared reference, so it is safe to spawn and
    *       forget, but the returned handle must not be dropped undetached (see the promise rules).
    */
   [[nodiscard]] Promise<void> Run() noexcept(false);

   /**
    * @brief Graceful shutdown with a deadline.
    *
    * Stops accepting, asks live connections to close (`Connection: close`), waits for in-flight
    * exchanges up to the deadline, then force-closes whatever is left.
    *
    * @param deadline How long in-flight work may take; `0` closes immediately.
    *
    * @return The number of connections that were still open when it returned.
    */
   std::size_t Drain(Duration deadline) noexcept;

   /**
    * @brief Immediate shutdown: stop accepting and close every connection.
    */
   void Stop() noexcept;

   /**
    * @brief Bound port, useful when the configuration asked for an ephemeral one.
    *
    * @return The port the listener is bound to.
    */
   [[nodiscard]] std::uint16_t Port() const noexcept { return port_; }

   /**
    * @brief Number of connections currently being served.
    *
    * @return The live count.
    */
   [[nodiscard]] std::size_t Connections() const noexcept;

   /**
    * @brief Number of poller threads actually running.
    *
    * @return The poller count, clamped to at least one.
    */
   [[nodiscard]] std::size_t Pollers() const noexcept;

   /**
    * @brief Whether the server has stopped accepting.
    *
    * @return True after `Drain()` or `Stop()`.
    */
   [[nodiscard]] bool Stopped() const noexcept;

private:
   struct State;
   struct RefusalPermit;

   explicit Server(ServerConfig config) noexcept(false);

   /**
    * @brief Accept loop body: take connections until the server is asked to stop.
    *
    * @param state Server state.
    *
    * @return A promise resolved when accepting stops.
    */
   static Promise<void> RunLoop(std::shared_ptr<State> state) noexcept(false);

   /**
    * @brief Serve one accepted connection: build its transport, account for it, start the session.
    *
    * @param state Server state.
    * @param handle Accepted native socket; ownership transfers.
    * @param over_limit Whether the connection must be answered with 503.
    * @param slot One-shot accounting token for an admitted connection; null when `over_limit`.
    *
    * @return A promise handle resolved once the session has been started or refused.
    */
   static Promise<void> StartSession(
     std::shared_ptr<State>          state,
     NativeSocket                    handle,
     bool                            over_limit,
     std::shared_ptr<ConnectionSlot> slot,
     std::string                     peer
   ) noexcept(false);

   /** @brief Coroutine body of `StartSession`, split for the usual `Promise` reason. */
   static Promise<void> StartSessionBody(
     std::shared_ptr<State>          state,
     NativeSocket                    handle,
     bool                            over_limit,
     std::shared_ptr<ConnectionSlot> slot,
     std::string                     peer
   ) noexcept(false);

   /**
    * @brief Admit an over-limit connection into the refusal budget, or drop it.
    *
    * @param state Server state.
    * @param handle Accepted socket; closed when the connection is dropped.
    * @param refusal Receives the armed refusal permit when the connection may be answered.
    *
    * @return True when the connection may proceed; false when it was closed and counted as dropped.
    */
   static bool AdmitRefusal(
     std::shared_ptr<State> const&   state,
     NativeSocket                    handle,
     std::shared_ptr<RefusalPermit>& refusal
   ) noexcept(false);

   /**
    * @brief Open the transport for an accepted connection.
    *
    * @param state Server state.
    * @param handle Accepted socket; ownership transfers to the transport.
    * @param over_limit Whether the connection will be answered with a clear-text 503.
    *
    * @return The transport ready to serve the connection.
    */
   static Promise<std::shared_ptr<ITransport>> OpenTransport(
     std::shared_ptr<State> state,
     NativeSocket           handle,
     bool                   over_limit
   ) noexcept(false);

   /** @brief Result of one request/response exchange on a keep-alive connection. */
   struct ExchangeOutcome {
      /** @brief Whether the connection should serve another request. */
      bool keep_alive_{false};
      /**
       * @brief Bytes the peer already sent beyond this request.
       *
       * A pipelined peer sends several requests in one segment; the remainder belongs to the next
       * request and is handed back on the following read. Discarding it stalls the peer.
       */
      std::string leftover_{};
   };

   /**
    * @brief Session body, taking the state by value so a detached session cannot outlive it.
    *
    * @param state Server state, kept alive for the whole session.
    * @param socket Adopted connection.
    * @param over_limit Whether the connection must be answered with 503.
    * @param slot One-shot accounting token for an admitted connection; null when `over_limit`.
    *
    * @return A promise resolved when the connection is finished.
    */
   static Promise<void> ServeImpl(
     std::shared_ptr<State>          state,
     std::shared_ptr<AsyncSocket>    socket,
     bool                            over_limit,
     std::shared_ptr<ConnectionSlot> slot,
     std::shared_ptr<RefusalPermit>  refusal,
     std::string                     peer
   ) noexcept(false);

   /**
    * @brief Select the connection protocol and serve it until it finishes.
    *
    * @param state Server state.
    * @param socket Adopted connection.
    * @param over_limit Whether the connection must be answered with 503.
    *
    * @return A promise handle resolved when the connection is finished.
    */
   static Promise<void> ServeProtocol(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     bool                         over_limit,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Coroutine body of `ServeProtocol`.
    *
    * @param state Server state.
    * @param socket Adopted connection.
    * @param over_limit Whether the connection must be answered with 503.
    *
    * @return A promise resolved when the connection is finished.
    */
   static Promise<void> ServeProtocolBody(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     bool                         over_limit,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Serve a connection over HTTP/1.1 keep-alive exchanges.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param over_limit Whether the first exchange is a 503 refusal.
    * @param pending Bytes left over from protocol sniffing.
    *
    * @return A promise handle resolved when the connection closes.
    */
   static Promise<void> ServeHttp1(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     bool                         over_limit,
     std::string                  pending,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Coroutine body of `ServeHttp1`.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param over_limit Whether the first exchange is a 503 refusal.
    * @param pending Bytes left over from protocol sniffing.
    *
    * @return A promise resolved when the connection closes.
    */
   static Promise<void> ServeHttp1Loop(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     bool                         over_limit,
     std::string                  pending,
     std::string                  peer
   ) noexcept(false);

#if JSPRONET_HAS_HTTP2
   /**
    * @brief Serve a connection as HTTP/2: cleartext `h2c` with prior knowledge, or over TLS after
    *        ALPN selected `h2`.
    *
    * @param state Server state.
    * @param socket Adopted connection.
    * @param pending Bytes already read, starting with the preface.
    *
    * @return A promise handle resolved when the HTTP/2 session ends.
    */
   static Promise<void> ServeHttp2Connection(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     std::string                  pending,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Coroutine body of `ServeHttp2Connection`; each stream's handler runs on the handler
    *        pool, so multiplexed requests of one connection execute in parallel.
    *
    * @param state Server state.
    * @param socket Adopted connection.
    * @param pending Bytes already read, starting with the preface.
    *
    * @return A promise resolved when the HTTP/2 session ends.
    */
   static Promise<void> ServeHttp2ConnectionBody(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     std::string                  pending,
     std::string                  peer
   ) noexcept(false);
#endif

   /**
    * @brief Body of one exchange: read a request, dispatch it, write the response.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param over_limit Whether to answer 503 without reading further requests.
    * @param pending Bytes left over from the previous request.
    *
    * @return The outcome, including any bytes belonging to the next request.
    */
   static Promise<ExchangeOutcome> ExchangeBody(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     bool                         over_limit,
     std::string                  pending,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Awaitable form of `ExchangeBody`.
    *
    * A coroutine cannot return `Promise` directly, and `co_await` on a bare `Promise` is not
    * supported by the promise library, so the two are kept apart: the body is a `Promise` coroutine
    * and this is the handle callers await.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param over_limit Whether to answer 503 without reading further requests.
    * @param pending Bytes left over from the previous request.
    *
    * @return A promise handle resolved with the outcome of the exchange.
    */
   static Promise<ExchangeOutcome> ExchangeImpl(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     bool                         over_limit,
     std::string                  pending,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Answer a connection shed by the connection policy with 503 and close it cleanly.
    *
    * @param socket Connection to refuse.
    *
    * @return A promise handle resolved once the refusal has been written.
    */
   static Promise<void> RefuseOverload(std::shared_ptr<AsyncSocket> socket) noexcept(false);

   /**
    * @brief Body of `RefuseOverload`, split for the same reason as `ExchangeBody`.
    *
    * @param socket Connection to refuse.
    *
    * @return A promise resolved once the refusal has been written.
    */
   static Promise<void> RefuseOverloadBody(std::shared_ptr<AsyncSocket> socket) noexcept(false);

   /**
    * @brief Exchange one request whose body is streamed to the handler.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param pending Bytes left over from the previous request.
    *
    * @return A promise handle resolved with the outcome of the exchange.
    */
   static Promise<ExchangeOutcome> ExchangeStreaming(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     std::string                  pending,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Body of `ExchangeStreaming`, split for the same reason as `ExchangeBody`.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param pending Bytes left over from the previous request.
    *
    * @return The outcome of the exchange.
    */
   static Promise<ExchangeOutcome> ExchangeStreamingBody(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     std::string                  pending,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Run the upgrade handler when a streamed request asks for a WebSocket upgrade.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param stream Streamed request whose head has been parsed.
    *
    * @return A promise handle resolved with an outcome once the upgrade ran, or `std::nullopt`
    *         when the request is not an accepted upgrade and the normal flow must continue.
    */
   static Promise<std::optional<ExchangeOutcome>> TryUpgradeStreaming(
     std::shared_ptr<State>         state,
     std::shared_ptr<AsyncSocket>   socket,
     std::shared_ptr<RequestStream> stream,
     std::string                    peer
   ) noexcept(false);

   /**
    * @brief Body of `TryUpgradeStreaming`, split for the same reason as `ExchangeBody`.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param stream Streamed request whose head has been parsed.
    *
    * @return The upgrade outcome, or `std::nullopt` when the normal flow must continue.
    */
   static Promise<std::optional<ExchangeOutcome>> TryUpgradeStreamingBody(
     std::shared_ptr<State>         state,
     std::shared_ptr<AsyncSocket>   socket,
     std::shared_ptr<RequestStream> stream,
     std::string                    peer
   ) noexcept(false);

   /**
    * @brief Answer a buffered request that asks for a WebSocket upgrade.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param request Request to check; the caller keeps it alive until the promise settles.
    *
    * @return A promise handle resolved once the upgrade handler returned or the upgrade was
    *         refused.
    */
   static Promise<ExchangeOutcome> ExchangeUpgrade(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     HttpRequest const&           request,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Body of `ExchangeUpgrade`, split for the same reason as `ExchangeBody`.
    *
    * @param state Server state.
    * @param socket Connection to serve.
    * @param request Request to check.
    *
    * @return The outcome of the exchange.
    */
   static Promise<ExchangeOutcome> ExchangeUpgradeBody(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     HttpRequest const&           request,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Read one request, writing the failure response if the peer cannot be read.
    *
    * @param state Server state.
    * @param socket Connection to read from.
    * @param pending Bytes left over from the previous request.
    *
    * @return A promise handle resolved with the request, or `std::nullopt` once an error response
    *         has already been written and the connection must close.
    */
   static Promise<std::optional<HttpRequest>> ReadOrRefuse(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     std::string                  pending
   ) noexcept(false);

   /**
    * @brief Body of `ReadOrRefuse`, split for the same reason as `ExchangeBody`.
    *
    * @param state Server state.
    * @param socket Connection to read from.
    * @param pending Bytes left over from the previous request.
    *
    * @return The request, or `std::nullopt` after writing the failure response.
    */
   static Promise<std::optional<HttpRequest>> ReadOrRefuseBody(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     std::string                  pending
   ) noexcept(false);

   /**
    * @brief Answer a request that could not be read, then report that the connection must close.
    *
    * @param socket Connection to answer on.
    * @param error Failure that stopped the read.
    *
    * @return A promise handle resolving to `std::nullopt`; the error must outlive the await.
    */
   static Promise<std::optional<HttpRequest>>
   Refuse(std::shared_ptr<AsyncSocket> socket, TransportError const& error) noexcept(false);

   /**
    * @brief Body of `Refuse`, split for the same reason as `ExchangeBody`.
    *
    * @param socket Connection to answer on.
    * @param error Failure that stopped the read.
    *
    * @return Always `std::nullopt`.
    */
   static Promise<std::optional<HttpRequest>>
   RefuseBody(std::shared_ptr<AsyncSocket> socket, TransportError const& error) noexcept(false);

   /**
    * @brief Run the HTTP handler and write its response.
    *
    * @param state Server state.
    * @param socket Connection to answer on.
    * @param request Request to dispatch; the caller must await this before it goes out of scope.
    *
    * @return A promise handle resolving to `true` to keep the connection open.
    */
   static Promise<bool> Respond(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     HttpRequest const&           request,
     std::string                  peer
   ) noexcept(false);

   /**
    * @brief Body of `Respond`, split for the same reason as `ExchangeBody`.
    *
    * @param state Server state.
    * @param socket Connection to answer on.
    * @param request Request to dispatch.
    *
    * @return `true` to keep the connection open for another request.
    */
   static Promise<bool> RespondBody(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     HttpRequest const&           request,
     std::string                  peer
   ) noexcept(false);

   /** @brief Write a response, honouring keep-alive, compression, metrics and the access log. */
   static Promise<bool> WriteResponse(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     HttpRequest const&           request,
     HttpResponse                 response,
     bool                         body_available,
     std::string                  peer
   ) noexcept(false);

   /** @brief Coroutine body of `WriteResponse`. */
   static Promise<bool> WriteResponseBody(
     std::shared_ptr<State>       state,
     std::shared_ptr<AsyncSocket> socket,
     HttpRequest const&           request,
     HttpResponse                 response,
     bool                         body_available,
     std::string                  peer
   ) noexcept(false);

   /** @brief Server state, shared so a detached session cannot outlive it. */
   std::shared_ptr<State> state_;

   /** @brief Bound port, kept for `Port()`. */
   std::uint16_t port_{0};
};

}  // namespace transport
