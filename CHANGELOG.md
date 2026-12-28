# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] - 2.0.0

A breaking release: the API moved from free-form strings to typed enums, and the library grew the
pieces a production server needs. See *Migrating from 1.x* below.

### Added

- **Local-network exposure and host discovery**: `Exposure::LAN` (named `lan` / `local-network`) exposes a listener on all interfaces for trusted private networks without requiring a shared secret. It accepts same-origin browser WebSocket upgrades based on the request authority, admits originless non-browser clients from loopback only, keeps the regular transport limits, and (when `allowed_hosts_` is empty) derives its authorities from this machine's active IPv4 interfaces and host names. `LocalHostAddresses()`, `LocalHostNames()` and `LocalAllowedHosts()` publish that discovery for connection URLs and custom host lists; `SecurityOptions::allowed_origins_`, `loopback_origins_` and `allow_lan_origins_` tune accepted origins.
- **Client support**:
  - **`HttpClient`** (`jspronet/client/HttpClient.h`): HTTP/1.1 GET/POST/`Send`, per-origin keep-alive connection pooling, redirect following with method rewriting and credential stripping across origins, phase/request timeouts, response compression decoding, and deterministic `Stop()`.
  - **HTTP/2 client** (`jspronet/client/Http2Client.h`): nghttp2-backed multiplexed connections (`Http2ClientConnection`), selected automatically through ALPN `h2` on HTTPS when `JSPRONET_HTTP2=ON`, or through prior-knowledge cleartext `h2c` with `HttpClientConfig::prior_knowledge_http2_`.
  - **`WebSocketClient`** (`jspronet/client/WebSocketClient.h`) and `WebSocketStream::Connect`: `ws://`/`wss://` client upgrade with random key generation, `Sec-WebSocket-Accept` validation, leftover frame bytes preserved after the `101` response, masked outgoing frames via wslay client mode, and text/binary messages.
  - **Client TLS seam** (`jspronet/client/ClientTls.h`): `IClientTlsEngine` receives hostname/SNI, ALPN offer and the connected transport; `NullClientTlsEngine` is the default and refuses `https`/`wss` with `ErrorCode::TLS`. Optional OpenSSL (`OpenSslClientTlsEngine`) and Windows Schannel (`SchannelClientTlsEngine`) backends are built when available.
  - **Client building blocks**: `Url` parsing and redirect resolution, `TcpConnector` asynchronous DNS plus non-blocking IPv4/IPv6 connect, `HttpRequestSerializer`, `HttpResponseParser` (llhttp response mode, chunked, trailers, interim 1xx, HEAD/204/304, limits), `DecodeBody` for gzip/brotli, and new error codes `INVALID_URL`, `DNS`, `CONNECT`, `TOO_MANY_REDIRECTS`, `HTTP2`, `UNSUPPORTED`.
- **Request body streaming**: `Server::OnRequest(StreamingRequestHandler)` dispatches HTTP/1.1 requests after parsing only the head; the handler reads fixed-length or chunked bodies incrementally through `RequestStream::Read` / `ReadAll`. `Expect: 100-continue` is answered before dispatch, `Limits::body_bytes_` and `Timeouts::body_` remain enforced, and an early response without draining the body closes the connection. `HttpRequestReader::ReadStream` exposes the same stream to lower-layer users.
- **Routing and query strings**: `Router` (`jspronet/http/Router.h`) matches methods and patterns with literals, `:name` parameters and a trailing `*` wildcard, percent-decodes captured parameters, falls back from `HEAD` to `GET` and answers `405` with `Allow`. `PercentDecode`, `ParseQuery`, `QueryValue` and `Server::Request::Path/QueryString/Query` provide decoded query access.
- **Cookies and sessions**: `Cookie` (`jspronet/http/Cookie.h`) serializes validated `Set-Cookie` values (Path, Domain, Max-Age, Secure, HttpOnly, SameSite), `HttpResponse::AddCookie` appends multiple cookies, and `ParseCookies`/`FindCookie`/`Request::Cookie` read request cookies. `SessionStore` (`jspronet/server/Session.h`) keeps thread-safe in-memory sessions with 256-bit OS-random IDs, sliding expiry, bounded capacity and `HttpOnly`/`SameSite` cookies.
- **OpenSSL TLS backend (opt-in)**: `OpenSslTlsEngine` and `OpenSslClientTlsEngine` (`JSPRONET_TLS`, enabled automatically when OpenSSL Crypto and SSL are found) provide TLS 1.2+ transport through the existing `ITlsEngine` / `IClientTlsEngine` seams, with PEM certificate/key loading, SNI, ALPN, certificate-chain and hostname verification. `NullTlsEngine` stays the default; with TLS disabled the classes compile as stubs rejecting with `UNSUPPORTED`.
- **Windows Schannel TLS backend (opt-in)**: `SchannelTlsEngine` and `SchannelClientTlsEngine` (`JSPRONET_SCHANNEL`, enabled by default on Windows) provide TLS 1.2+ transport through the same seams using the operating system's Schannel provider, with PKCS#12 server certificates, SNI, ALPN, and certificate-chain and hostname verification against the Windows trust store or a configured CA file. `NullTlsEngine` stays the default; with Schannel disabled the classes compile as stubs rejecting with `UNSUPPORTED`.
- **`PlainTransport::Release`**: hand a socket back without closing it, used by TLS engines when a handshake fails so the server closes the accepted handle exactly once.
- **Documentation**: README now covers routing, streaming, cookies, sessions and the TLS backend, and points to [alx-home/json](https://github.com/alx-home/json) for JSON parsing and serialization.
- **Header/source folder reorganisation**: public headers now live under `include/jspronet/{core,http,websocket,client,server}/`, and sources under `src/{core,http,websocket,client,server}/`. Include paths updated across the project and README examples.
- **`Server`**: a one-call facade that owns the listener, the worker pool, keep-alive, the
  configured limits and deadlines, the connection ceiling and graceful drain.
  - `Server::Create(ServerConfig)` binds and returns a ready server.
  - `OnRequest` / `OnUpgrade` install handlers; `Run()` serves until stopped. The upgrade handler
    owns the connection until its promise settles, so it performs the handshake and reads its own
    `WebSocketStream` - the server never consumes a message.
  - `Drain(Duration)` stops accepting, marks live responses `Connection: close`, waits for
    in-flight exchanges, then force-closes and reports how many connections were left.
  - `Stop()`, `Port()`, `Connections()` and `Stopped()` for the rest of the lifecycle.
  - Server state is reference counted, so a session that outlives the handle cannot touch freed
    memory.
- **`Acceptor`**: a production-safe accept loop.
  - Drains the whole backlog per cycle instead of one connection per wake-up.
  - Classifies `EMFILE`/`ENFILE`/`ENOBUFS`/`ENOMEM` as `EXHAUSTED` and backs off exponentially up to
    `ConnectionPolicy::accept_backoff_`, instead of spinning at 100 % CPU.
  - Enforces `max_connections_`, giving the slot back and either closing the connection or handing
    it back with `over_limit_` so the caller can answer `503`.
  - `Released()` and `Connections()` keep the count honest.
- **`ITransport` / `PlainTransport`**: a byte-stream seam under `AsyncSocket`.
  - `AsyncSocket::Wrap(transport, handle)` injects any transport, so TLS, a test double or an
    in-memory pipe is a decorator rather than a build option.
  - `PlainTransport` is the default and only shipped implementation; it owns the descriptor and
    reuses one receive buffer per connection.
- **Deadlines**: `SocketReadiness::Wait(socket, event, deadline)` rejects with
  `ErrorCode::TIMEOUT`, `SocketPlatform::Poll` takes a timeout, and `PlainTransport` applies
  `Timeouts::header_` to reads and `Timeouts::write_stall_` to writes. This is what makes a
  slowloris peer harmless.
- **`Expect: 100-continue`**: `HttpRequestReader::Read` takes an optional decision callback and answers the peer after the headers, before the body arrives, so an unwanted upload can be refused with `417` without receiving it. `HttpRequestParser::HeaderBlockComplete()` and `Headers()` expose the same window.
- **Request bodies**: `HttpRequest::body_` now carries the body (bounded by `Limits::body_bytes_`, chunked bodies de-chunked), and `Server::Request::ReadBody()` returns it. Previously bodies were counted and discarded, so POST and REST workloads were impossible.
- **I/O backends**: `IIoBackend` seam with `PollBackend` (portable) and `EpollBackend` (Linux). `SocketReadiness` takes a backend, so the reactor is no longer welded to `poll`; `BackendName()` reports the choice. `MakeEpollBackend()` is only declared where epoll exists (`JSPRONET_HAS_EPOLL`), so a portability mistake is a compile error. Verified on both platforms: 75/75 tests on Linux with epoll as the default backend, 75/75 on Windows.
- **I/O completion ports** (Windows): `ServerConfig::proactor_threads_` drives connection I/O through a completion port instead of the poller, via `IIoProactor` and a `WSARecv`/`WSASend` transport. No `WSAPoll` scan, and the waiting coroutine resumes on the thread that received the completion instead of being dispatched to the handler pool. Settlement is serialized per connection, because `AsyncSocket` allows one read and one write in flight and their completions can land on two port threads at once. `MakeIocpProactor` and `MakeIocpTransport` are only declared where `JSPRONET_HAS_IOCP` is set. It is a choice for high connection counts rather than a blanket speed-up: a port cannot complete inline, so the poller remains faster on small-request throughput - the measured comparison is in the README.
- **`ITlsEngine::Wrap(std::shared_ptr<ITransport>, ...)`**: a second overload that decorates an already-built transport, with a default that rejects. This is what lets TLS compose with any I/O model - including the completion port, which has no readiness to wait on - instead of forcing the poller. `NullTlsEngine` hands the transport back unchanged.
- **`HEAD` is answered correctly**: the response carries the headers a `GET` would, `Content-Length` included, with no body (RFC 9110 9.3.2). Previously the body was sent, which makes a proxy disagree with the origin about message length.
- **`LogSink` is wired**: every diagnostic the library emits - thread naming, reactor failures, completion dispatch, socket cancellation, wake failures - goes through `ReportDiagnostic`, and `ServerConfig::log_` installs the sink via `SetLogSink`. Before this the field was decorative and everything went to `std::cerr`. A sink now receives `Write(level, message)` on whatever thread produced the record.
- **`Clock` drives deadlines**: `ServerConfig::clock_` is injected into every poller and read by `SocketReadiness::Now()`, which `PlainTransport` uses to compute its deadlines. A test can advance a fake clock and expire both the poller waits and the transport deadlines without sleeping. Previously the field existed and the code called `steady_clock::now()` directly.
- **Pipelined requests are answered.** `HttpRequestReader::Read` takes the bytes a previous request left behind as a `prefix` and feeds them before touching the socket, and `Server` carries that remainder across the keep-alive loop. A peer that sends two requests in one segment - which optimistic clients and some proxies do - used to have the second silently discarded and then wait for ever; it is now served.
- **Content coding**: `Compression.h` with `NegotiationEncoding` (RFC 9110 12.5.3, `q=0` as refusal, `*` wildcard), `Compress` and `ApplyCompression`, wired into `ServerConfig::compression_`. Backed by zlib-ng or zlib for `gzip` and by Brotli for `br`, both opt-in through `JSPRONET_COMPRESSION` / `JSPRONET_BROTLI` so the default build still links nothing. Bodies under `threshold_bytes_` are skipped, already-encoded responses are untouched, incompressible media stays uncompressed, and `Vary: Accept-Encoding` is added whenever compression is possible.
- **`Date` on every response** (RFC 9110 6.6.1), formatted once per second and shared, skipped for 1xx and never duplicated when the caller set one. Emitted on the HTTP/1.1 path by the serializer and on the HTTP/2 path by the header block builder, both from the same `HttpDate()`.
- **HTTP/2 cleartext**: `Http2.h` with `ServeHttp2` and `StartsWithHttp2Preface`, enabled by `JSPRONET_HTTP2` and selected per server through `ServerConfig::http2_`. nghttp2 owns HPACK, stream state, flow control and the settings handshake; this library owns the socket and the handler seam. `Server` reads once before parsing and routes a connection to either protocol, so the same listener, the same `OnRequest` and the same limits serve both. `HEAD`, `Date` and content coding are applied identically on both paths; limits are enforced per stream; flow-control credits are returned as the body arrives.
- **HTTP/2 over TLS through ALPN `h2`**: both built-in server engines (`OpenSslTlsEngine` and `SchannelTlsEngine`) negotiate HTTP/2 when `alpn_protocols_` advertises `"h2"` in preference order (for example `{"h2", "http/1.1"}`) in a build with `JSPRONET_HTTP2=ON`. `Server` routes a connection whose handshake selected `h2` to its HTTP/2 driver independently of `ServerConfig::http2_`, and never sniffs a TLS connection for the cleartext preface. The engines validate the ALPN list when constructed: `"h2"` without HTTP/2 support and the cleartext-only `"h2c"` token are rejected with `ErrorCode::TLS`, and Schannel now rejects empty or over-long names eagerly. `HttpClient` offers `{"h2", "http/1.1"}` when re-dialing an HTTPS HTTP/2 connection and rejects a server that does not select `h2` with `ErrorCode::HTTP2`.
- **Binary WebSocket messages**: `WebSocketStream::WriteBinary` and `WebSocketProtocol::QueueBinary` send opcode `0x2` with no UTF-8 validation, and `WebSocketStream::LastMessageWasBinary` reports the frame type of the message a `Read` returned (`WebSocketProtocol::MessageTypes` gives it per message). The inbound side already decoded binary frames; only the outbound side was text-only, which forced a relay carrying a binary product protocol to Base64 it.
- **`StaticFiles`**: `StaticFiles.h` turns a resource map into a `Server::OnRequest` handler. `MimeType` maps the extensions a web build emits, with `text/javascript` and `text/css` correct (a stylesheet answered as `text/html` is refused by the browser, which silently loses the styling of a production bundle). `StaticFilesConfig` adds a mount prefix, a configurable index, an SPA fallback that applies to extensionless paths only — a missing `.js` must stay a 404 or the browser parses HTML as JavaScript — and a `Cache-Control` applied to matches but not to 404s.
- **Host validation**: an HTTP/1.1 request without exactly one non-empty `Host` is answered `400`. With no reverse proxy in front, this is what prevents host-header attacks.
- **`ServerConfig::access_log_`**: per-exchange `ExchangeResult` (status, bytes, keep-alive) plus the request. Fires for every answered request, including failures, before the write so a peer disconnecting mid-response still leaves a record.
- `ConnectionPolicy::pipelining_depth_` was removed: it promised pipelining and nothing read it.
- **Batched completions**: every waiter found in one poll cycle is completed by a single dispatched task instead of one task each, so a busy cycle costs one queue push and one worker wake. Measured on 64 sockets becoming ready together: **14.8 us -> 6.3 us per socket on Linux**; unchanged wall time on Windows with less CPU spent on dispatch. Each waiter still receives its own result and its own error, which the suite asserts.
- **Sharded pollers**: `ServerConfig::pollers_` starts N poller threads, each with its own `SocketReadiness` and backend instance, and hands accepted connections to them round-robin. `Server::Pollers()` reports the count. The listener, the connection ceiling, the metrics and shutdown stay global; `1` is the default and is exactly the previous behaviour. Accepts deliberately stay on one poller instead of using `SO_REUSEPORT`, which would buy nothing for a one-syscall accept path and would split the backlog.
- **Gathered writes**: `ITransport::WriteMany`, `AsyncSocket::WriteMany` and `WebSocketStream`'s coalescing. `PlainTransport` sends the parts with `writev`/`WSASend` and tracks a `(part, offset)` resume point, so a header and a body cost one syscall and no copy, and a run of queued frames retires with one send. Measured for 16 parts totalling 1 KiB: **78 us -> 5.2 us on Windows, 8.0 us -> 2.8 us on Linux**. The default `ITransport::WriteMany` awaits `Write()` per part, so a third-party transport written against 2.0 keeps working without implementing it.
- **Observability**: `Metrics` (always-maintained counters covering connections, requests, bytes and readiness waits), `Metrics::Sink` to publish, `LogSink` to replace the library's own diagnostics, and an injectable `Clock` so timeouts are testable without sleeping.
- **TLS seam**: `ITlsEngine` with `NullTlsEngine` as the default engine. `ServerConfig::tls_` selects it per server, so a connection can be TLS, plain, or any `ITransport` the application writes. No crypto library is linked by default; the library deliberately ships no backend.
- **Runtime configuration**: `Limits`, `Timeouts` and `ConnectionPolicy` replace compile-time
  constants, with `Limits::Default()`, `Limits::Local()`, `Timeouts::Default()` and
  `Timeouts::Relaxed()` profiles.
- **Typed API**: `Status` (63 codes), `Method` (llhttp's table), `Header` (28 names), `ByteLimit`,
  `ErrorCode`.
- **Typed errors**: `TransportError` derives from `std::runtime_error` (so existing handlers keep
  working) and carries a switchable `Code()`; `Describe()` adds the code to the message.
- **`HttpResponse` builders**: `Text`, `Json`, `Empty`, `Redirect`, plus `SetHeader`, `AddHeader` and
  `SetBody`.
- **`HttpRequest` lookups**: `Get(Header)` and `Get(name)` are case-insensitive; `WantsKeepAlive()`
  implements the HTTP/1.1 versus 1.0 default.
- **Robustness test suite** built from published vectors: RFC 6455 section 1.3 (the canonical
  `Sec-WebSocket-Accept`), RFC 6455 section 4.1 (malformed keys), RFC 9112 section 5.1/6.1/6.3
  (request smuggling and conformance shapes) and the OWASP/CERT slowloris pattern at both the
  readiness and transport level.
- **Fuzzing**: `JSPRONET_BUILD_FUZZERS` builds libFuzzer targets for `HttpRequestParser`,
  `WebSocketHandshake` and `WebSocketProtocol`, with a seed corpus under `fuzz/corpus`. The option
  is honoured only when `-fsanitize=fuzzer` links, so a toolchain without the runtime (MSVC targets
  link against the Visual Studio sanitizer libraries instead) reports why it was skipped.
- **Load and soak harness**: `transport_load` drives a server and a non-blocking client fleet over
  loopback - HTTP/1.1 keep-alive, WebSocket echo, HTTP/2 cleartext, large response bodies and
  connection churn - and asserts on served counts, metric agreement, resident-memory stability
  (budget proportional to the duration), descriptor release and clean drain.
- **`stress.yml`**: a daily five-minute quick pass plus a weekly six-hour long run (each profile its
  own parallel job, sized under GitHub's six-hour job ceiling, corpus cached between runs) covering
  fuzzing for 5 h 50 min per target in the long run plus the soak profiles, a Windows IOCP soak and
  a smaller ASan + UBSan soak, kept out of the pull-request path. A manual dispatch chooses a
  `profile`: `quick`, `long`, or `custom` with its own `fuzz_seconds` / `soak_seconds`.
- **External security stress suite**: `scripts/security-stress.sh` starts the new `security_server`
  target (a hardened HTTP/1.1 + h2c + WebSocket + static-files server) on loopback and points
  third-party tools at it - `h2spec`, `h2load`, `slowhttptest`, `websocat`, `nikto`, `nmap`, `curl`
  and the raw-socket probes in `scripts/security_probes.py` - then reports pass/fail with every
  tool's raw output. `.github/workflows/security.yml` runs it on pull requests and pushes.
- **`AsyncSocket::SetReadDeadline` / `ITransport::SetReadDeadline`**: an overall read deadline that
  applies across reads instead of per stall. `PlainTransport` and `IocpTransport` enforce it; the
  default implementation is a no-op so external transports still build. `HttpRequestReader::Read`
  uses it to enforce `idle_`, `header_`, `body_` and `request_` as phase totals when the caller
  supplies its `Timeouts`.
- **Clock-independent benchmark rows**: `transport_benchmark` pins its measuring thread to a
  performance core for the lifetime of the process, calibrates the effective core frequency in
  process with a dependent multiply-add chain, and prints a `cycles` column (`wall ns x GHz`) next
  to the nanoseconds in the `[cpu]` and promise tables. A `memcpy` of the same 4 KiB is reported as
  a roofline reference for `HttpResponse::Serialize`, with the ratio printed explicitly.
- **Peer comparison benchmarks and prebuilt cache**: `-DJSPRONET_BUILD_PEER_BENCHMARK=ON` builds `transport_peer_benchmark` (Linux/GCC), which compiles JSProNet and widely used peers at pinned commits (Boost.Beast 1.83, Drogon 1.9.14, uWebSockets 20.81.0, picohttpparser 1.5, cpp-httplib 0.20.0, libdeflate 1.27, zlib 1.3, Brotli 1.1.0) into one static executable and measures HTTP parsing (2 KiB whole and 64 B chunks), 4 KiB response serialization, WebSocket accept key, WebSocket receive/send framing and 100 KiB gzip/Brotli compression on the same inputs in the same process. The Benchmark workflow replaces the base-commit A/B comparison with these same-run peer ratios (JSProNet wall / peer wall, median of five passes) and publishes a **Compared with widely used libraries** table inside the generated README block; `peer-comparison.md` in the report artifact lists every metric and library. Inside each pass every row is measured in five rotated-order rounds of 80 ms process CPU time; each round reports the fastest batch of the row (immune to transient deschedules on the shared runner) and the row's pass value is the median of its rounds; a pass with too many rounds cut short by the wall-time cap is reported as `PASS|unstable` and excluded, so a descheduled runner pass cannot pull the published ratios. To reduce build time, `scripts/benchmark_peer_cache_key.py` hashes the effective inputs (benchmark source, JSProNet `include/` and `src/`, `CMakeLists.txt`, `cmake/PeerBenchmarkDependencies.cmake`, the pinned JSProCpp revision, compiler version, configure flags and platform) and the workflow restores the executable prebuilt by an earlier run from the GitHub Actions cache: on an exact hit no peer package is installed, no peer source is fetched and nothing is compiled for the comparison, and the cached binary (which depends only on the base image's C/C++ runtime, verified with `ldd`) is run as is. It is rebuilt only when that key changes - documentation and workflow edits do not invalidate it. README.md is still only rewritten when a metric's ratio against its fastest peer moves beyond tolerance (more than 20 % and at least 0.05x in absolute terms) compared with the ratios published in the block, or a promise operation's allocation count/bytes changes; the signed `automation/benchmark-refresh` pull request flow and the `performance-regression` issue are kept, the latter now reporting JSProNet losing ground relative to a peer.

### Changed

- **Documentation moved to the wiki**: the reference documentation now lives in the [JSProNet wiki](https://github.com/alx-home/JSProNet/wiki) (Getting started, Server, HTTP/WebSocket/transport, Clients, Security, Testing and coverage, Build, License). `README.md` is a short showcase of the library with runnable highlights and links to the wiki. The benchmark tables and methodology moved to [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md); the Benchmark workflow now refreshes that page through `scripts/update_benchmark_readme.py --page docs/PERFORMANCE.md` (and gates on the fastest peer per metric: the largest `JSProNet / peer` ratio, at least 20 % and 0.05x away from the published value).
- `HttpResponse::status_` is a `Status` instead of the status line text. `status_text_` overrides the
  reason phrase, `status_code_` carries a vendor code.
- `HttpRequest::method_` is a `Method`; the raw token stays in `method_raw_`.
- `HttpRequestParser` takes `Limits` in its constructor (defaulted, so existing code still builds).
- `HttpRequestReader::Read` takes an optional `Limits` (defaulted) and `std::optional<Timeouts>`
  after `prefix`; callers that omit them keep the previous per-stall behaviour. `Server` passes
  both its configured `Limits` and its `Timeouts`.
- `HttpResponse::Serialize` sizes the output in one allocation (452 ns to 294 ns for a 4 KiB body).
- `WebSocketHandshake::Digest` hashes with the predefined BCrypt SHA-1 handle instead of opening a
  provider per handshake (1.21 us to 0.78 us).
- The poller wakes itself only when it is actually parked in `poll`, so registering N waits costs one
  wake instead of N.
- `AsyncSocket::Read` no longer keeps a 16 KiB zeroed stack buffer per read; the buffer lives on the
  transport and is reused.

### Fixed

- **A failed TLS handshake stopped the accept loop.** `Server` started sessions inline from the accept loop without handling an exception from `ITlsEngine::Wrap`; one client aborting its handshake ended `Run()` and left later connections unaccepted. Handshake failures now close that connection, release its acceptor slot and keep serving. A secured poller engine is also no longer wrapped twice (`Wrap(inner)` now applies only to the completion-port path, where the server built the transport).
- **A TLS socket accepted from the listener was blocking.** `OpenSslTlsEngine` puts the accepted descriptor in non-blocking mode before the handshake so `SSL_do_handshake` waits through `SocketReadiness` instead of blocking the accepting thread.
- **An HTTP/2 connection grew without bound with the number of requests it served.** The frame
  scanner remembered every client stream identifier ever seen in a `std::set` to tell a trailer on
  an opened stream from a backwards new stream identifier, so a long-lived connection accumulated
  one tree node per request - several megabytes per minute under the HTTP/2 soak. Opened identifiers
  are now kept as step-two ranges (one range for the sequential identifiers clients normally
  allocate) with a per-connection cap.
- **A shed connection released a slot it never held.** `Acceptor::Next()` already gives an
  over-limit connection's slot back before handing it to `Server` to answer `503`; the session then
  released it again at cleanup. Under real shedding `Connections()` collapsed toward zero and the
  peer count fell below `max_per_peer_`, admitting connections that should have been refused.
- **A `503` refusal could be lost to a connection reset.** The shed response was written and the
  socket closed while the client's unread request was still in the receive buffer, which makes the
  OS send RST instead of FIN and can discard the `503`; the socket now drains what already arrived,
  bounded by a short deadline, before closing.
- **Destroying the `Server` handle while a request was still in flight could abort the process
  with `std::system_error: Resource deadlock avoided`.** Detached sessions keep the shared server
  state alive; when the handle was already gone, a handler worker dropping the last reference ran
  the state's destructor on that worker, which destroyed the handler pool inside its own worker
  thread and joined that thread from itself. `Server` now owns a `WorkerPool` that can be joined
  without being destroyed, and its destructor joins the handler and accept workers before it
  releases the state, so no worker can ever be the last owner. Reproduced deterministically in
  `robustness_test` ("Dropping the server handle while a handler runs is safe"); observed on CI as
  a sporadic abort in "A blocking handler does not stall the accept loop" after its assertions
  had already passed.
- **An HTTP/2 connection could close with RST instead of FIN after the peer's GOAWAY.** Once
  nghttp2 has received GOAWAY with no active streams it reports that it wants no more input, so
  frames the peer sent afterwards (h2spec's generic 3.8 sends a PING right after its GOAWAY) stayed
  unread in the kernel buffer. Closing a socket with unread received bytes makes the OS reset the
  connection, so the peer saw `connection reset by peer` rather than an orderly close; the HTTP/2
  driver now drains what is already buffered, bounded by a short deadline, before returning. This
  was a race (it passed locally and failed on the GitHub runner), so h2spec is run five times in a
  row against the fix.
- **A trickling peer could hold an HTTP/1.1 connection indefinitely.** `Timeouts::header_` was applied
  as a per-stall timeout on each wait for readability, so a slowloris sending one byte per second
  kept every read succeeding and never hit it. Reads now also honour an absolute `SetReadDeadline`
  armed by `HttpRequestReader` with the remaining budget, checked before the receive as well as on
  the wait. Found by `slowhttptest` in the new external security stress suite (modes `-H`, `-B`,
  `-R` left 50/50 connections open; all are now closed by the server).
- **`Timeouts::body_`, `idle_` and `request_` were documented but never enforced on `Server`.** The
  reader now switches from the header phase to the body phase when the header block completes,
  bounds the wait for the next request on a keep-alive connection by `idle_`, and caps both by the
  remaining `request_` budget. `SecurityServer`'s slow-body and idle probes and the `RobustnessTest`
  cases cover each phase.
- **`Server` ignored `config.limits_` on the HTTP/1.1 path.** `HttpRequestReader::Read` built its
  parser with `Limits::Default()`, so a server configured with a 64 KiB body limit still accepted
  bodies up to 1 MiB (and used the default header limit). It now receives the server's limits.
- **An oversized `Content-Length` was only refused once body bytes arrived.** The parser now rejects
  a declared length beyond `body_bytes_` as soon as the header block completes, with `413`,
  before reading or buffering any body byte; a peer announcing an upload it can never send no
  longer holds the connection until the body deadline.
- **An HTTP/2 `HEADERS` frame with a decreasing stream identifier was ignored instead of failing
  the connection.** nghttp2 is deliberately conservative there; the driver now scans frame headers
  and terminates the session with `GOAWAY(PROTOCOL_ERROR)` when a new stream id does not exceed the
  highest seen, while leaving trailers on existing streams alone. h2spec 5.1.1 #2 now passes.
- **The benchmark's CPU-counter self-check could fail on a healthy machine.** It asserted that a
  50 ms sleep charges under 15 ms of CPU, but Windows accounts CPU in 15.625 ms ticks, so a run that
  straddled one tick was charged exactly 15.625 ms and the whole `[cpu]`/compression pass aborted.
  The bound is now 25 ms, above one tick and still far below the 50 ms a spinning thread is charged.
- `SocketReadiness` expired deadlines were defined but never collected, so an expired wait never
  settled. The reactor loop now expires waiters before completing readiness.
- `co_await` on a bare `Promise` is not supported by the promise library and crashed at run time.
  Every coroutine is now split into a `Promise` body plus a `Promise` wrapper, and only handles are
  awaited.
- **`PlainTransport` closed its descriptor while the poller could still act on it.** The poller
  keeps every watched descriptor in its registration set and calls `epoll_ctl`/`poll` on it from
  another thread, so a transport destroyed without first cancelling left a window where the
  descriptor was closed and then used - and, once the kernel reused the number, acted on an
  unrelated socket. `~PlainTransport` now cancels before closing, which waits for the poller to
  publish a revision that no longer contains the socket. Found by running the suite under
  ThreadSanitizer, which reports it as a race between `close` and `epoll_ctl`.
- Enumerators, a class comment and the `LogLevel::INFO` entry were missing from the public headers,
  and the `Server` class comment had been left attached to `ServerConfig`.
- `Server::Serve`, `Server::Exchange`, `Server::Track` and `Server::Untrack` were private and never
  called; the accept loop uses the `*Impl` bodies directly. Removed rather than tested.
- One-line lambda bodies violated the project's one-statement-per-line rule in six places.
- **Accepting is now independent of handler load.** The listener owns its own poller and thread, and
  sessions are started on the handler pool rather than inline on the accept thread, so a handler
  that blocks on file or CPU work cannot delay the next connection. `robustness_test` covers the
  blocking-handler case.
- `ServerConfig::threads_` was documented as the handler thread count but `Server` ignored it and
  always used four. It is now honoured, rounded up to the nearest supported pool size (1, 2, 4, 8,
  16), because `Pool` is sized at compile time.

### Migrating from 1.x

1. **Status line to enum**:
   `response.status_ = "404 Not Found";` becomes
   `response.status_ = transport::Status::NOT_FOUND;`
   or, better, `transport::HttpResponse::Text(transport::Status::NOT_FOUND, "Not Found")`.
2. **Method comparison**:
   `request.method_ == "GET"` becomes `request.method_ == transport::Method::GET`.
3. **Header lookup**: replace hand-rolled case-insensitive loops with
   `request.Get(transport::Header::USER_AGENT)` or `request.Get("x-custom")`.
4. **Error handling**: catch `transport::TransportError` and switch on `Code()` instead of matching
   message text. `what()` is unchanged, so existing string matching still works.
5. **Hand-rolled accept loop**: replace it with `Acceptor`, or with `Server` if you do not need a
   custom accept strategy. A bare loop will spin at 100 % CPU once the process runs out of
   descriptors.
6. **Limits**: compile-time constants became `Limits` fields; pass a `Limits` to
   `HttpRequestParser` or set `ServerConfig::limits_`.
