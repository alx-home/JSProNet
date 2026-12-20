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

#include <jspronet/server/Server.h>
#include <jspronet/server/Security.h>

#include <jspronet/http/Cookie.h>
#include <jspronet/http/Query.h>

#include <jspronet/core/Acceptor.h>
#include <jspronet/core/Error.h>
#include <jspronet/http/Http2.h>
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/http/RequestStream.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/core/Transport.h>

#include "../core/WorkerPool.h"

#include <utils/Pool.h>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <sys/socket.h>
#endif

#include <mutex>
#include <thread>
#include <unordered_set>
#include <vector>

namespace transport {

namespace {

void ReportExchange(
  AccessLog const&   log,
  HttpRequest const& request,
  Status             status,
  std::size_t        bytes,
  bool               keep_alive,
  std::string_view   peer
) noexcept;

/**
 * @brief Whether an error code means the peer is already gone.
 *
 * These are normal traffic - a client that timed out, cancelled, disconnected or ran out of
 * deadline - rather than a server failure, so they close the connection without being logged as an
 * error. Everything else is a real fault and stops the socket explicitly.
 *
 * @param code Error reported by the exchange.
 *
 * @return True when the connection needs no error handling beyond closing it.
 */
bool
PeerGone(ErrorCode code) noexcept {
   switch (code) {
      case ErrorCode::TIMEOUT:
      case ErrorCode::CANCELLED:
      case ErrorCode::STOPPED:
      case ErrorCode::END_OF_STREAM:
         return true;

      default:
         return false;
   }
}

/** @brief Host part of an authority, without a port and lowercased. */
std::string
HostPart(std::string_view authority) {
   // `[::1]:8080` keeps its brackets, so an IPv6 literal is compared as written.
   if (!authority.empty() && authority.front() == '[') {
      auto const close = authority.find(']');

      if (close == std::string_view::npos) {
         authority = {};
      } else {
         authority = authority.substr(0, close + 1);
      }
   } else if (auto const colon = authority.rfind(':'); colon != std::string_view::npos) {
      authority = authority.substr(0, colon);
   }

   std::string lowered{authority};
   std::ranges::transform(lowered, lowered.begin(), [](char character) {
      return static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
   });
   return lowered;
}

/** @brief The `Host` value of a request, empty when absent. */
std::string_view
HostOf(HttpRequest const& request) noexcept {
   for (auto const& [name, value] : request.headers_) {
      if (EqualsAsciiNoCase(name, HeaderName(Header::HOST))) {
         return value;
      }
   }
   return {};
}

/** @brief Whether the request predates HTTP/1.1, which did not require a `Host` header. */
bool
PreHttp11(HttpRequest const& request) noexcept {
   return request.major_ < 1 || (request.major_ == 1 && request.minor_ < 1);
}

/**
 * @brief Count the `Host` headers, mapping "one of them is empty" onto the invalid sentinel `2`.
 *
 * @param request Request whose headers to scan.
 *
 * @return 0 when absent, 1 when exactly one non-empty value is present, 2 otherwise.
 */
std::size_t
CountHostHeaders(HttpRequest const& request) noexcept {
   auto hosts = std::size_t{0};
   for (auto const& [name, value] : request.headers_) {
      if (!EqualsAsciiNoCase(name, HeaderName(Header::HOST))) {
         continue;
      }

      ++hosts;
      if (value.empty()) {
         return 2;  // an empty Host is as unusable as a missing one
      }
   }

   return hosts;
}

/** @brief Whether the request's authority is one of the configured ones, port ignored. */
bool
HostAllowed(HttpRequest const& request, std::vector<std::string> const& allowed) {
   auto const host = HostPart(HostOf(request));
   return std::ranges::any_of(allowed, [&host](std::string const& candidate) {
      return HostPart(candidate) == host;
   });
}

/**
 * @brief Enforce exactly one non-empty authority, optionally one of an expected set.
 *
 * RFC 9112 3.2 requires it of an HTTP/1.1 request and RFC 9113 8.3.1 of an HTTP/2 one, and a server
 * that accepts a message without it is open to host-header attacks: a request that claims an
 * arbitrary authority is what poisons a shared cache or resets a password on the wrong tenant.
 *
 * Checking only that *a* Host exists leaves DNS rebinding open: an attacker points their own domain
 * at `127.0.0.1`, the browser then sends that domain as the authority, and the server happily
 * answers. `allowed_hosts_` closes that, so when it is set the value is compared too.
 *
 * @param request Request to check.
 * @param allowed Configured authorities; empty accepts any well-formed one.
 *
 * @throws TransportError with `ErrorCode::INVALID_HTTP` when the authority is missing, empty,
 *         supplied twice, or not one of `allowed`.
 */
void
ValidateHost(HttpRequest const& request, std::vector<std::string> const& allowed) noexcept(false) {
   if (PreHttp11(request)) {
      return;
   }

   auto const hosts = CountHostHeaders(request);
   if (hosts != 1) {
      throw TransportError{
        ErrorCode::INVALID_HTTP,
        hosts == 0 ? "Request is missing its Host header" : "Request carries an invalid Host header"
      };
   }

   if (allowed.empty() || HostAllowed(request, allowed)) {
      return;
   }

   // 421 rather than 400: the message is well formed, it is addressed to a name this server does
   // not answer for - which is exactly what Misdirected Request means.
   throw TransportError{
     ErrorCode::INVALID_HTTP, "Request is addressed to an authority this server does not serve"
   };
}

/** @brief Whether the configured origin list is the `*` wildcard accepting any origin. */
bool
AcceptsAnyOrigin(std::vector<std::string> const& origins) noexcept {
   return std::ranges::any_of(origins, [](std::string const& candidate) {
      return candidate == "*";
   });
}

/** @brief The request's `Origin` header, empty when absent. */
std::string_view
OriginOf(HttpRequest const& request) noexcept {
   for (auto const& [name, value] : request.headers_) {
      if (EqualsAsciiNoCase(name, HeaderName(Header::ORIGIN))) {
         return value;
      }
   }

   return {};
}

/** @brief Whether `origin` is listed verbatim (case-insensitively) in `origins`. */
bool
OriginListed(std::string_view origin, std::vector<std::string> const& origins) noexcept {
   return std::ranges::any_of(origins, [origin](std::string const& candidate) {
      return EqualsAsciiNoCase(candidate, origin);
   });
}

/**
 * @brief Whether an origin's host is one of `hosts`, the implicit same-origin list.
 *
 * With no explicit origin list, an origin is accepted when its host is one of the configured
 * authorities - that is same-origin, and it means a server lists its names only once.
 */
bool
OriginHostAllowed(std::string_view origin, std::vector<std::string> const& hosts) {
   auto const scheme_end = origin.find("://");
   auto const host_part =
     scheme_end == std::string_view::npos ? origin : origin.substr(scheme_end + 3);
   auto const host = HostPart(host_part);

   return std::ranges::any_of(hosts, [&host](std::string const& candidate) {
      return HostPart(candidate) == host;
   });
}

/**
 * @brief Enforce the WebSocket `Origin`, or throw.
 *
 * The handshake is not subject to CORS, so without this check a page on any site can open a socket
 * to `ws://127.0.0.1:<port>` and drive whatever it controls - the browser becomes a confused deputy
 * for the attacker. This is the check that matters most for a local control server.
 *
 * @param request Upgrade request.
 * @param config Server configuration, for the origin and authority lists.
 *
 * @throws TransportError with `ErrorCode::INVALID_HTTP` when the origin is absent or not allowed.
 */
void
ValidateOrigin(HttpRequest const& request, ServerConfig const& config) noexcept(false) {
   if (!config.require_same_origin_ || AcceptsAnyOrigin(config.allowed_origins_)) {
      return;
   }

   auto const origin = OriginOf(request);
   if (origin.empty()) {
      // A browser always sends one on a WebSocket handshake, so its absence means a non-browser
      // client: exactly the case a relayed control socket should not accept by default.
      throw TransportError{
        ErrorCode::INVALID_HTTP,
        "WebSocket upgrade has no Origin; set ServerConfig::require_same_origin_ to false to allow "
        "non-browser clients"
      };
   }

   if (OriginListed(origin, config.allowed_origins_)) {
      return;
   }

   // Only when there is no explicit origin list is the authority list consulted as the implicit
   // same-origin set.
   if (config.allowed_origins_.empty() && OriginHostAllowed(origin, config.allowed_hosts_)) {
      return;
   }

   throw TransportError{
     ErrorCode::INVALID_HTTP,
     "WebSocket upgrade refused: Origin '" + std::string{origin} + "' is not allowed"
   };
}

/**
 * @brief Parse a HAProxy PROXY protocol v1 header line (without the CRLF).
 *
 * Accepted forms: `PROXY TCP4 <src> <dst> <sport> <dport>`, `PROXY TCP6 <src> <dst> <sport>
 * <dport>` and `PROXY UNKNOWN[ ...]`. The source address is validated as an IP literal of the
 * advertised family; an UNKNOWN header leaves `source` empty so the connection's real peer is kept.
 *
 * @param line   Header line without CRLF.
 * @param source Receives the client source address when the header carries one.
 *
 * @return True when the header is valid.
 */
bool
ParseProxyProtocolV1(std::string_view line, std::string& source) {
   if (!line.starts_with("PROXY ")) {
      return false;
   }

   auto const rest     = line.substr(6);
   auto const protocol = rest.substr(0, rest.find(' '));
   if (protocol == "UNKNOWN") {
      return true;
   }

   bool const is_v4 = protocol == "TCP4";
   bool const is_v6 = protocol == "TCP6";
   if (!is_v4 && !is_v6) {
      return false;
   }

   std::vector<std::string_view> fields{};
   auto                          remaining = rest;
   while (!remaining.empty()) {
      auto const separator = remaining.find(' ');
      auto const field     = remaining.substr(0, separator);

      if (!field.empty()) {
         fields.push_back(field);
      }

      if (separator == std::string_view::npos) {
         break;
      }

      remaining.remove_prefix(separator + 1);
   }

   if (fields.size() != 5) {
      return false;
   }

   auto const valid_port = [](std::string_view text) {
      if (text.empty() || text.size() > 5) {
         return false;
      }

      return std::ranges::all_of(text, [](char c) {
         return c >= '0' && c <= '9';
      });
   };

   if (!valid_port(fields[3]) || !valid_port(fields[4])) {
      return false;
   }

   std::string const text{fields[1]};
   if (is_v4) {
      in_addr v4{};

      if (inet_pton(AF_INET, text.c_str(), &v4) != 1) {
         return false;
      }
   } else {
      in6_addr v6{};

      if (inet_pton(AF_INET6, text.c_str(), &v6) != 1) {
         return false;
      }
   }

   source = text;
   return true;
}

}  // namespace

/** @brief Everything the server owns, kept out of the header so the ABI stays small. */
struct Server::State {
   /**
    * @brief Build the state with the configured listener.
    *
    * @param config Listener, limits, deadlines and policy.
    */
   explicit State(ServerConfig settings)
      : config_{std::move(settings)}
      , pools_{MakePools(config_.threads_)}
      , accept_readiness_{
          [this](std::function<void()> completion) {
             accept_pool_.Dispatch(std::move(completion));
          },
          config_.metrics_,
          MakeDefaultIoBackend(),
          config_.clock_
        }
      , readiness_{BuildPollers(config_)}
      , acceptor_{
          accept_readiness_,
          SocketPlatform::Listen(config_.port_, config_.listen_address_),
          config_.policy_
        } {
#if JSPRONET_HAS_IOCP
      if (config_.proactor_threads_ > 0) {
         proactor_ = MakeIocpProactor(config_.proactor_threads_);
      }
#endif

      // Makes `log_` real: the poller, the transports and the proactor have no `ServerConfig`, so
      // the sink is installed process-wide. Null restores the default, which is what the field
      // documents as "silences the library".
      SetLogSink(config_.log_);
   }
   /** @brief Configuration, kept here so a detached session never reads a dead `Server`. */
   ServerConfig config_;

   /** @brief Handlers, likewise owned by the state rather than by the `Server` handle. */
   Server::RequestHandler          on_request_{};
   Server::StreamingRequestHandler on_stream_request_{};
   Server::UpgradeHandler          on_upgrade_{};
   Server::ExpectHandler           on_expect_{};

   /**
    * @brief Handler pools, chosen from a bounded set of sizes.
    *
    * `Pool` is sized at compile time, so `threads_` is rounded up to the nearest supported size
    * rather than being a value the library silently ignores. Five instantiations cover the range a
    * server actually uses without generating one per possible number.
    */
   using Pools =
     std::variant<WorkerPool<1>, WorkerPool<2>, WorkerPool<4>, WorkerPool<8>, WorkerPool<16>>;
   Pools pools_{MakePools(config_.threads_)};

   /**
    * @brief Dispatch a completion onto whichever handler pool the configuration selected.
    *
    * @param completion Work to run on a handler thread.
    */
   void DispatchCompletion(std::function<void()> completion) {
      std::visit(
        [&completion](auto& pool) {
           pool.Dispatch(std::move(completion));
        },
        pools_
      );
   }

   /**
    * @brief Stop every handler pool, waiting for their threads to finish.
    */
   void StopPools() {
      std::visit(
        [](auto& pool) {
           pool.Stop();
        },
        pools_
      );
   }

   /**
    * @brief Join every handler thread, after which no session or completion runs on the pools.
    *
    * @note Must be called from a thread that is not a handler worker.
    */
   void JoinPools() noexcept {
      std::visit(
        [](auto& pool) {
           pool.Join();
        },
        pools_
      );
   }

   /**
    * @brief Pick the handler pool size for a configured thread count.
    *
    * @param threads Requested handler threads; zero and one both mean one.
    *
    * @return The pool, rounded up to the nearest supported size.
    */
   static Pools MakePools(std::size_t threads) {
      // `WorkerPool` owns threads and a mutex, so it is neither copyable nor movable: the variant
      // has to be constructed in place rather than assigned from a temporary.
      if (threads <= 1) {
         return Pools{std::in_place_type<WorkerPool<1>>, "jspronet handler"};
      }

      if (threads <= 2) {
         return Pools{std::in_place_type<WorkerPool<2>>, "jspronet handler"};
      }

      if (threads <= 4) {
         return Pools{std::in_place_type<WorkerPool<4>>, "jspronet handler"};
      }

      if (threads <= 8) {
         return Pools{std::in_place_type<WorkerPool<8>>, "jspronet handler"};
      }

      return Pools{std::in_place_type<WorkerPool<16>>, "jspronet handler"};
   }

   /**
    * @brief One dedicated thread that only dispatches accept-loop work.
    *
    * Accepting must never queue behind user code. A handler coroutine whose `Read()` keeps
    * completing inline - a peer streaming frames as fast as they are consumed - never suspends, so
    * it holds its worker for as long as the peer keeps writing. Sharing the handler pool with the
    * accept loop therefore stalls connections under exactly the load a server is built for, which
    * the soak harness reproduces as a flat accepted count.
    */
   WorkerPool<1> accept_pool_{"jspronet accept"};

   /** @brief Poller that drives the listener, kept apart from the connection shards. */
   SocketReadiness accept_readiness_;

#if JSPRONET_HAS_IOCP
   /**
    * @brief Completion port used for connection I/O, or null when the reactor is in charge.
    *
    * Transports keep a reference to it, so it is stopped explicitly before this state is destroyed:
    * closing the port discards queued completions, and a discarded completion is a coroutine that
    * never resumes.
    */
   std::shared_ptr<IIoProactor> proactor_{};
#endif

   /**
    * @brief One poller per configured shard, each serving the connections assigned to it.
    *
    * Every shard shares the server's `Metrics`, whose counters are relaxed atomics, so the numbers
    * stay global while the readiness work does not.
    */
   std::vector<std::shared_ptr<SocketReadiness>> readiness_;
   Acceptor                                      acceptor_;

   /** @brief Round-robin cursor used to spread accepted connections over the pollers. */
   std::atomic<std::size_t> next_poller_{0};

   /**
    * @brief Hand out the next poller to an accepted connection.
    *
    * @return The poller that will own the connection's readiness.
    */
   SocketReadiness& NextPoller() noexcept {
      auto const index = next_poller_.fetch_add(1, std::memory_order_relaxed) % readiness_.size();
      return *readiness_[index];
   }

   /**
    * @brief Create as many pollers as the configuration asks for.
    *
    * @param settings Configuration supplying the count and the shared metrics.
    *
    * @return At least one poller, so `front()` is always valid.
    */
   std::vector<std::shared_ptr<SocketReadiness>> BuildPollers(ServerConfig const& settings) {
      auto const count = std::max<std::size_t>(settings.pollers_, 1);
      std::vector<std::shared_ptr<SocketReadiness>> pollers{};
      pollers.reserve(count);

      for (std::size_t i = 0; i < count; ++i) {
         // Each poller gets its own backend instance: an epoll backend owns its set, and a poll
         // backend owns the wake pair, so sharing one would make the shards contend by design.
         pollers.push_back(
           std::make_shared<SocketReadiness>(
             [this](std::function<void()> completion) {
                DispatchCompletion(std::move(completion));
             },
             settings.metrics_,
             MakeDefaultIoBackend(),
             settings.clock_
           )
         );
      }

      return pollers;
   }

   /** @brief Live connections, so `Drain()` can close whatever is left. */
   std::mutex                                       connections_mutex_{};
   std::unordered_set<std::shared_ptr<AsyncSocket>> connections_{};

   /**
    * @brief Stop every connection that is still live.
    *
    * `Stop()` and `Drain()` both need it, and both must take the snapshot under the lock rather
    * than stopping sockets while holding it: `Stop()` on a socket takes other locks.
    */
   void StopAllConnections() {
      std::vector<std::shared_ptr<AsyncSocket>> live{};
      {
         std::scoped_lock lock{connections_mutex_};
         live.assign(connections_.begin(), connections_.end());
      }

      for (auto& socket : live) {
         socket->Stop();
      }
   }

   /**
    * @brief Count the connections still open.
    *
    * @return How many live connections the server is tracking.
    */
   std::size_t OpenConnections() {
      std::scoped_lock lock{connections_mutex_};
      return connections_.size();
   }

   /**
    * @brief Answer one HTTP/2 request; called on a handler worker, not on the connection's loop.
    *
    * @param request Request assembled by the HTTP/2 driver.
    *
    * @return The handler's response, or the client error the authority check produced.
    */
   HttpResponse HandleHttp2(HttpRequest const& request, std::string_view peer) {
      struct Permit {
         State* state_;
         ~Permit() { state_->LeaveRequest(); }
      };

      if (!TryEnterRequest()) {
         auto response = HttpResponse::Text(Status::SERVICE_UNAVAILABLE, "Service Unavailable");
         response.SetHeader("Retry-After", "1");
         response.SetHeader("Connection", "close");

         if (config_.response_filter_) {
            try {
               config_.response_filter_(request, response, peer);
            } catch (...) {
            }
         }

         return response;
      }

      Permit permit{this};
      try {
         // The same authority check as the HTTP/1.1 path: HTTP/2 carries it as `:authority`,
         // which the driver turns into a `Host` header. nghttp2 already resets a stream that omits
         // or empties the pseudo-header, so this runs as defence in depth - it is what still holds
         // if that validation is ever switched off.
         ValidateHost(request, config_.allowed_hosts_);
      } catch (TransportError const& error) {
         return HttpResponse::Text(
           StatusFor(error.Code()).value_or(Status::BAD_REQUEST), error.what()
         );
      }

      if (config_.request_guard_) {
         try {
            if (auto refusal = config_.request_guard_(request, peer, false)) {
               return *refusal;
            }
         } catch (...) {
            return HttpResponse::Text(Status::INTERNAL_SERVER_ERROR, "Internal Server Error");
         }
      }

      auto response =
        on_request_
          ? on_request_(Server::Request{request, nullptr, 0, std::string{peer}, config_.limits_})
          : HttpResponse::Text(Status::NOT_FOUND, "Not Found");

      if (config_.response_filter_) {
         try {
            config_.response_filter_(request, response, peer);
         } catch (...) {
         }
      }

      return response;
   }

   /**
    * @brief Admit one handler execution against `max_in_flight_requests_`.
    *
    * @return True when admitted (the caller must call LeaveRequest); false when the budget is
    *         exhausted.
    */
   [[nodiscard]] bool TryEnterRequest() noexcept {
      auto const limit = config_.max_in_flight_requests_;
      if (limit == 0) {
         in_flight_.fetch_add(1, std::memory_order_relaxed);
         return true;
      }

      auto current = in_flight_.load(std::memory_order_relaxed);
      while (current < limit) {
         if (
           in_flight_.compare_exchange_weak(
             current, current + 1, std::memory_order_acq_rel, std::memory_order_relaxed
           )
         ) {
            return true;
         }
      }

      return false;
   }

   /** @brief Release one admitted handler execution. */
   void LeaveRequest() noexcept { in_flight_.fetch_sub(1, std::memory_order_acq_rel); }

   std::atomic<std::size_t> in_flight_{0};
   std::atomic<bool>        stopping_{false};
   std::atomic<bool>        drained_{false};
   /** @brief Over-limit connections currently being answered with 503, outside the admitted slots.
    */
   std::atomic<std::size_t> refusing_{0};
};

/**
 * @brief RAII permit for one in-flight over-limit connection.
 *
 * The permit is allocated before the counter is incremented and armed once the connection is
 * admitted into the refusal budget, so allocation failure cannot leak a counter slot and every
 * exit path - normal completion, transport failure or a stopped queue - returns it exactly once.
 */
struct Server::RefusalPermit {
   std::shared_ptr<State> state_{};
   bool                   armed_{false};

   explicit RefusalPermit(std::shared_ptr<State> state) noexcept
      : state_{std::move(state)} {}

   RefusalPermit(RefusalPermit const&)            = delete;
   RefusalPermit& operator=(RefusalPermit const&) = delete;
   RefusalPermit(RefusalPermit&&)                 = delete;
   RefusalPermit& operator=(RefusalPermit&&)      = delete;

   /** @brief Mark the permit as owning one unit of the refusal counter. */
   void Arm() noexcept { armed_ = true; }

   ~RefusalPermit() {
      if (armed_) {
         state_->refusing_.fetch_sub(1, std::memory_order_acq_rel);
      }
   }
};

Server::Request::Request(
  HttpRequest                     request,
  std::shared_ptr<PlainTransport> transport,
  std::size_t                     body_bytes,
  std::string                     peer,
  struct Limits                   limits
)
   : request_{std::move(request)}
   , transport_{std::move(transport)}
   , body_bytes_{body_bytes}
   , peer_{std::move(peer)}
   , limits_{limits} {}

std::string_view
Server::Request::Path() const noexcept {
   auto const end = request_.target_.find_first_of("?#");
   if (end == std::string::npos) {
      return request_.target_;
   }

   return std::string_view{request_.target_}.substr(0, end);
}

std::string_view
Server::Request::QueryString() const noexcept {
   auto const start = request_.target_.find('?');
   if (start == std::string::npos) {
      return {};
   }

   auto const end = request_.target_.find('#', start + 1);
   return std::string_view{request_.target_}.substr(
     start + 1, end == std::string::npos ? std::string::npos : end - start - 1
   );
}

std::optional<std::string>
Server::Request::Query(std::string_view name) const {
   return QueryValue(QueryString(), name);
}

std::optional<std::string>
Server::Request::Cookie(std::string_view name) const {
   auto const header = request_.Get(Header::COOKIE);
   if (!header) {
      return std::nullopt;
   }

   return FindCookie(*header, name);
}

Promise<std::string>
Server::Request::ReadBody() noexcept(false) {
   // The parser retains the body (bounded by `Limits::body_bytes_`), so hand it over once. A second
   // call returns empty rather than replaying it: a handler that needs the body twice should keep
   // the returned string.
   if (body_consumed_) {
      return Promise<std::string>::Resolve(std::string{});
   }

   body_consumed_ = true;
   return Promise<std::string>::Resolve(std::move(request_.body_));
}

Server::Server(ServerConfig config) {
   state_ = std::make_shared<State>(std::move(config));

   sockaddr_storage address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif

   if (
     getsockname(state_->acceptor_.Handle(), reinterpret_cast<sockaddr*>(&address), &length) == 0
   ) {
      if (address.ss_family == AF_INET6) {
         port_ = ntohs(reinterpret_cast<sockaddr_in6*>(&address)->sin6_port);
      } else {
         port_ = ntohs(reinterpret_cast<sockaddr_in*>(&address)->sin_port);
      }
   }
}

std::shared_ptr<Server>
Server::Create(ServerConfig config) noexcept(false) {
   struct ServerEnabler : public Server {
      explicit ServerEnabler(ServerConfig config)
         : Server{std::move(config)} {}
   };

   return std::make_shared<ServerEnabler>(std::move(config));
}

Server::~Server() {
   Stop();

   // Join every poller before the pool it dispatches into dies: a completion must never outlive it.
   for (auto const& poller : state_->readiness_) {
      poller->Stop();
   }
   state_->accept_readiness_.Stop();
   state_->StopPools();
   state_->accept_pool_.Stop();

   // Join the worker threads before the state is released. A detached session keeps the state
   // alive and, when the handle is already gone, drops its reference from inside a handler
   // worker; if that reference were the last, the state would destroy its pools on the very
   // thread they own, and joining a thread from itself throws `std::system_error(EDEADLK)` out of
   // a destructor, terminating the process (seen on CI as "Resource deadlock avoided"). Once the
   // joins below return no worker is running, so the last reference can only be dropped here.
   state_->JoinPools();
   state_->accept_pool_.Join();

#if JSPRONET_HAS_IOCP
   // Last: every transport holds a reference, so its operations have all settled by now, and
   // closing the port with completions still queued would strand their coroutines.
   if (state_->proactor_) {
      state_->proactor_->Stop();
   }
#endif
}

Server&
Server::OnRequest(RequestHandler handler) {
   state_->on_request_ = std::move(handler);
   return *this;
}

Server&
Server::OnRequest(StreamingRequestHandler handler) {
   state_->on_stream_request_ = std::move(handler);
   return *this;
}

Server&
Server::OnUpgrade(UpgradeHandler handler) {
   state_->on_upgrade_ = std::move(handler);
   return *this;
}

Server&
Server::OnExpect(ExpectHandler handler) {
   state_->on_expect_ = std::move(handler);
   return *this;
}

std::size_t
Server::Connections() const noexcept {
   return state_->acceptor_.Connections();
}

std::size_t
Server::Pollers() const noexcept {
   return state_->readiness_.size();
}

bool
Server::Stopped() const noexcept {
   return state_->stopping_.load();
}

void
Server::Stop() noexcept {
   if (state_->stopping_.exchange(true)) {
      return;
   }

   state_->acceptor_.Stop();
   state_->StopAllConnections();
}

std::size_t
Server::Drain(Duration deadline) noexcept {
   state_->stopping_.store(true);
   state_->acceptor_.Stop();

   auto const until = std::chrono::steady_clock::now() + deadline;
   for (;;) {
      auto const remaining = state_->OpenConnections();

      if (remaining == 0 || std::chrono::steady_clock::now() >= until) {
         // Out of time (or out of work): force whatever is left, then report how much there was.
         state_->StopAllConnections();
         state_->drained_.store(true);
         return remaining;
      }

      std::this_thread::sleep_for(std::chrono::milliseconds{2});
   }
}

Promise<void>
Server::ServeImpl(
  std::shared_ptr<State>          state,
  std::shared_ptr<AsyncSocket>    socket,
  bool                            over_limit,
  std::shared_ptr<ConnectionSlot> slot,
  std::shared_ptr<RefusalPermit>  refusal,
  std::string                     peer
) noexcept(false) {
   {
      // Tracked before anything can block. This is what makes forced shutdown possible:
      // `StopAllConnections()` iterates this set, so a connection that is not in it cannot be
      // closed by `Stop()` at all. It pairs with the erase in the cleanup below - one without the
      // other leaves either a leak or a set of sockets nothing can reach.
      std::scoped_lock lock{state->connections_mutex_};
      state->connections_.insert(socket);
   }

   try {
      co_await ServeProtocol(state, socket, over_limit, std::move(peer));
   } catch (TransportError const& error) {
      // A peer that times out or disappears is normal traffic, not a server failure.
      if (!PeerGone(error.Code())) {
         socket->Stop();
      }
   } catch (std::exception const&) {
      socket->Stop();
   }

   socket->Stop();

   {
      std::scoped_lock lock{state->connections_mutex_};
      state->connections_.erase(socket);
   }

   // Admitted connections carry a one-shot slot; shed connections never held one and only give
   // back their in-flight refusal permit.
   if (slot) {
      static_cast<void>(slot->Release());
   }
   refusal.reset();

   state->config_.metrics_->Add(Metric::CONNECTIONS_CLOSED);
   state->config_.metrics_->Set(Metric::CONNECTIONS_OPEN, state->acceptor_.Connections());
}

Promise<void>
Server::ServeProtocol(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit,
  std::string                  peer
) noexcept(false) {
   auto task = [state  = std::move(state),
                socket = std::move(socket),
                over_limit,
                peer = std::move(peer)]() mutable {
      return ServeProtocolBody(std::move(state), std::move(socket), over_limit, std::move(peer));
   };
   return Promise<void>{std::move(task)};
}

Promise<void>
Server::ServeProtocolBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit,
  std::string                  peer
) noexcept(false) {
   // A session can be dispatched after `Stop()` ran - the accept loop had already handed it to
   // the pool when the stop landed. Checking here, before the protocol sniff reads, is what keeps
   // such a session from parking on a socket until its header deadline expires: with no request to
   // serve and the server shutting down, there is nothing to wait for.
   if (state->stopping_.load()) {
      socket->Stop();
      co_return;
   }

   std::string pending{};

   // PROXY protocol v1: the load balancer's header precedes every other byte on the connection.
   if (state->config_.proxy_protocol_ && !over_limit) {
      while (pending.find("\r\n") == std::string::npos) {
         auto chunk = co_await socket->Read();
         if (chunk.empty()) {
            co_return;
         }

         pending += chunk;
         if (pending.size() > 107) {
            break;
         }
      }

      auto const line_end = pending.find("\r\n");
      if (line_end == std::string::npos || line_end > 107) {
         co_await socket->Write(
           HttpResponse::Text(Status::BAD_REQUEST, "Invalid PROXY protocol header").Serialize()
         );

         co_return;
      }

      auto const  line = std::string_view{pending}.substr(0, line_end);
      std::string source{};
      if (!ParseProxyProtocolV1(line, source)) {
         co_await socket->Write(
           HttpResponse::Text(Status::BAD_REQUEST, "Invalid PROXY protocol header").Serialize()
         );

         co_return;
      }

      if (!source.empty()) {
         peer = std::move(source);
      }

      pending.erase(0, line_end + 2);
   }

   // One read decides the protocol. An HTTP/2 client opens with a literal preface that llhttp would
   // reject, so the branch has to happen before the HTTP/1.1 parser ever sees a byte. Over TLS, an
   // ALPN negotiation of `h2` selects HTTP/2 directly; cleartext `h2c` requires `http2_`.
#if JSPRONET_HAS_HTTP2
   auto const negotiated = socket->NegotiatedProtocol();
   bool const alpn_h2    = negotiated == "h2";
   if (!over_limit && (alpn_h2 || (state->config_.http2_ && negotiated.empty()))) {
      if (pending.empty()) {
         pending = co_await socket->Read();
      }

      if (pending.empty()) {
         co_return;
      }

      if (alpn_h2 || StartsWithHttp2Preface(pending)) {
         co_await ServeHttp2Connection(state, socket, std::move(pending), std::move(peer));
         co_return;
      }
   }
#else
   static_cast<void>(over_limit);
#endif

   co_await ServeHttp1(state, socket, over_limit, std::move(pending), std::move(peer));
}

Promise<void>
Server::ServeHttp1(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit,
  std::string                  pending,
  std::string                  peer
) noexcept(false) {
   auto task = [state  = std::move(state),
                socket = std::move(socket),
                over_limit,
                pending = std::move(pending),
                peer    = std::move(peer)]() mutable {
      return ServeHttp1Loop(
        std::move(state), std::move(socket), over_limit, std::move(pending), std::move(peer)
      );
   };
   return Promise<void>{std::move(task)};
}

Promise<void>
Server::ServeHttp1Loop(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit,
  std::string                  pending,
  std::string                  peer
) noexcept(false) {
   for (;;) {
      if (state->stopping_.load()) {
         break;
      }

      auto outcome = co_await ExchangeImpl(state, socket, over_limit, std::move(pending), peer);
      over_limit   = false;  // the 503 is only ever sent once
      pending      = std::move(outcome.leftover_);

      if (!outcome.keep_alive_) {
         break;
      }
   }
}

#if JSPRONET_HAS_HTTP2
Promise<void>
Server::ServeHttp2Connection(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  std::string                  pending,
  std::string                  peer
) noexcept(false) {
   auto task = [state   = std::move(state),
                socket  = std::move(socket),
                pending = std::move(pending),
                peer    = std::move(peer)]() mutable {
      return ServeHttp2ConnectionBody(
        std::move(state), std::move(socket), std::move(pending), std::move(peer)
      );
   };
   return Promise<void>{std::move(task)};
}

Promise<void>
Server::ServeHttp2ConnectionBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  std::string                  pending,
  std::string                  peer
) noexcept(false) {
   co_await ServeHttp2(
     socket,
     // Each stream's handler runs on a handler-pool worker, so multiplexed requests on one
     // connection execute in parallel and a slow handler cannot stall the others.
     [state, peer](HttpRequest const& request) -> Promise<HttpResponse> {
        auto [promise, resolve, reject] = Promise<HttpResponse>::Create();
        try {
           state->DispatchCompletion([state, request, peer, resolve, reject]() mutable {
              try {
                 (*resolve)(state->HandleHttp2(request, peer));
              } catch (...) {
                 (*reject)(std::current_exception());
              }
           });
        } catch (...) {
           (*reject)(std::current_exception());
        }

        return std::move(promise);
     },
     state->config_.limits_,
     state->config_.compression_,
     std::move(pending),
     [state, peer](HttpRequest const& request, HttpResponse const& response) {
        if (state->config_.access_log_) {
           try {
              state->config_.access_log_(
                ExchangeResult{
                  .status_     = response.status_,
                  .bytes_      = response.body_.size(),
                  .keep_alive_ = true,
                  .peer_       = peer,
                },
                request
              );
           } catch (...) {
           }
        }
     }
   );
}
#endif

Promise<Server::ExchangeOutcome>
Server::ExchangeImpl(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit,
  std::string                  pending,
  std::string                  peer
) noexcept(false) {
   // A coroutine cannot return `Promise`, and `co_await` on a bare `Promise` is unsupported by the
   // promise library, so the body stays a `Promise` coroutine and this wraps it in a handle.
   auto task =
     [state, socket, over_limit, pending = std::move(pending), peer = std::move(peer)]() mutable {
        return ExchangeBody(state, socket, over_limit, std::move(pending), std::move(peer));
     };

   return Promise<ExchangeOutcome>{std::move(task)};
}

Promise<void>
Server::RefuseOverload(std::shared_ptr<AsyncSocket> socket) noexcept(false) {
   auto task = [socket]() {
      return RefuseOverloadBody(socket);
   };

   return Promise<void>{std::move(task)};
}

Promise<void>
Server::RefuseOverloadBody(std::shared_ptr<AsyncSocket> socket) noexcept(false) {
   auto const response =
     HttpResponse::Text(Status::SERVICE_UNAVAILABLE, "Too many connections").Serialize();

   co_await socket->Write(response);

   // The request that triggered this connection is still unread in the receive buffer: the 503 is
   // sent without parsing it. Closing a socket with unread received bytes makes the OS send RST
   // instead of FIN, and an RST can discard the 503 before the peer reads it - the shed client then
   // sees a connection reset rather than the refusal. Consume what is already there, bounded by a
   // short deadline, so the close is orderly. The HTTP/2 GOAWAY path drains for the same reason.
   try {
      socket->SetReadDeadline(std::chrono::milliseconds{50});

      while (!(co_await socket->Read()).empty()) {
      }
   } catch (std::exception const&) {
      // A timeout means the peer had nothing more to send; either way the close can proceed.
   }

   socket->SetReadDeadline(Duration::zero());
}

Promise<Server::ExchangeOutcome>
Server::ExchangeStreaming(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  std::string                  pending,
  std::string                  peer
) noexcept(false) {
   auto task = [state, socket, pending = std::move(pending), peer = std::move(peer)]() mutable {
      return ExchangeStreamingBody(state, socket, std::move(pending), std::move(peer));
   };

   return Promise<ExchangeOutcome>{std::move(task)};
}

Promise<Server::ExchangeOutcome>
Server::ExchangeStreamingBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  std::string                  pending,
  std::string                  peer
) noexcept(false) {
   std::shared_ptr<RequestStream> stream{};
   std::optional<TransportError>  failure{};

   try {
      stream = co_await HttpRequestReader::ReadStream(
        socket,
        state->on_expect_,
        std::move(pending),
        state->config_.limits_,
        state->config_.timeouts_
      );
      ValidateHost(stream->Headers(), state->config_.allowed_hosts_);
   } catch (TransportError const& error) {
      failure = error;
   }

   if (failure) {
      co_await Refuse(socket, *failure);
      co_return ExchangeOutcome{};
   }

   if (auto upgraded = co_await TryUpgradeStreaming(state, socket, stream, peer)) {
      co_return std::move(*upgraded);
   }

   auto const    request_copy = stream->Headers();
   Request const wrapped{request_copy, nullptr, 0, peer, state->config_.limits_};

   struct InFlightPermit {
      std::shared_ptr<State> state_;
      ~InFlightPermit() { state_->LeaveRequest(); }
   };

   if (!state->TryEnterRequest()) {
      auto response = HttpResponse::Text(Status::SERVICE_UNAVAILABLE, "Service Unavailable");
      response.SetHeader("Retry-After", "1");

      static_cast<void>(co_await WriteResponse(
        state, socket, request_copy, std::move(response), false, std::move(peer)
      ));

      co_return ExchangeOutcome{};
   }

   InFlightPermit const permit{state};

   std::optional<TransportError> handler_failure{};
   HttpResponse                  response{};
   try {
      if (state->config_.request_guard_) {
         if (auto refusal = state->config_.request_guard_(request_copy, peer, false)) {
            response = std::move(*refusal);
         } else {
            response = co_await state->on_stream_request_(wrapped, *stream);
         }
      } else {
         response = co_await state->on_stream_request_(wrapped, *stream);
      }
   } catch (TransportError const& error) {
      handler_failure = error;
   }

   if (handler_failure) {
      auto const status = StatusFor(handler_failure->Code()).value_or(Status::BAD_REQUEST);
      response          = HttpResponse::Text(status, handler_failure->what());
   }

   bool const body_complete = stream->Complete();
   bool const keep_alive =
     co_await WriteResponse(state, socket, request_copy, std::move(response), body_complete, peer);
   co_return ExchangeOutcome{
     .keep_alive_ = keep_alive,
     .leftover_   = stream->TakeRemaining(),
   };
}

Promise<std::optional<Server::ExchangeOutcome>>
Server::TryUpgradeStreaming(
  std::shared_ptr<State>         state,
  std::shared_ptr<AsyncSocket>   socket,
  std::shared_ptr<RequestStream> stream,
  std::string                    peer
) noexcept(false) {
   auto task = [state, socket, stream, peer = std::move(peer)]() {
      return TryUpgradeStreamingBody(state, socket, stream, std::move(peer));
   };

   return Promise<std::optional<ExchangeOutcome>>{std::move(task)};
}

Promise<std::optional<Server::ExchangeOutcome>>
Server::TryUpgradeStreamingBody(
  std::shared_ptr<State>         state,
  std::shared_ptr<AsyncSocket>   socket,
  std::shared_ptr<RequestStream> stream,
  std::string                    peer
) noexcept(false) {
   auto const& head = stream->Headers();
   if (!head.upgrade_ || !state->on_upgrade_) {
      co_return std::nullopt;
   }

   std::optional<TransportError> refusal{};
   try {
      ValidateOrigin(head, state->config_);
   } catch (TransportError const& error) {
      refusal = error;
   }

   if (refusal) {
      auto response = HttpResponse::Text(Status::FORBIDDEN, refusal->what());
      if (state->config_.response_filter_) {
         try {
            state->config_.response_filter_(head, response, peer);
         } catch (...) {
         }
      }

      ReportExchange(
        state->config_.access_log_, head, response.status_, response.Serialize().size(), false, peer
      );
      co_await socket->Write(response.Serialize());

      co_return std::optional<ExchangeOutcome>{ExchangeOutcome{}};
   }

   if (state->config_.request_guard_) {
      std::optional<HttpResponse> guard_refusal{};
      try {
         guard_refusal = state->config_.request_guard_(head, peer, true);
      } catch (...) {
         guard_refusal = HttpResponse::Text(Status::INTERNAL_SERVER_ERROR, "Internal Server Error");
      }

      if (guard_refusal) {
         guard_refusal->SetHeader("Connection", "close");
         if (state->config_.response_filter_) {
            try {
               state->config_.response_filter_(head, *guard_refusal, peer);
            } catch (...) {
            }
         }

         ReportExchange(
           state->config_.access_log_,
           head,
           guard_refusal->status_,
           guard_refusal->Serialize().size(),
           false,
           peer
         );

         co_await socket->Write(guard_refusal->Serialize());

         co_return std::optional<ExchangeOutcome>{ExchangeOutcome{}};
      }
   }

   struct InFlightPermit {
      std::shared_ptr<State> state_;
      ~InFlightPermit() { state_->LeaveRequest(); }
   };

   if (!state->TryEnterRequest()) {
      auto response = HttpResponse::Text(Status::SERVICE_UNAVAILABLE, "Service Unavailable");

      response.SetHeader("Retry-After", "1");
      response.SetHeader("Connection", "close");

      if (state->config_.response_filter_) {
         try {
            state->config_.response_filter_(head, response, peer);
         } catch (...) {
         }
      }

      ReportExchange(
        state->config_.access_log_, head, response.status_, response.Serialize().size(), false, peer
      );

      co_await socket->Write(response.Serialize());

      co_return std::optional<ExchangeOutcome>{ExchangeOutcome{}};
   }

   InFlightPermit const permit{state};

   Request const wrapped{stream->TakeUpgradeRequest(), nullptr, 0, peer, state->config_.limits_};
   co_await state->on_upgrade_(wrapped, socket);
   co_return std::optional<ExchangeOutcome>{ExchangeOutcome{}};
}

Promise<Server::ExchangeOutcome>
Server::ExchangeUpgrade(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest const&           request,
  std::string                  peer
) noexcept(false) {
   auto task = [state, socket, &request, peer = std::move(peer)]() {
      return ExchangeUpgradeBody(state, socket, request, std::move(peer));
   };

   return Promise<ExchangeOutcome>{std::move(task)};
}

Promise<Server::ExchangeOutcome>
Server::ExchangeUpgradeBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest const&           request,
  std::string                  peer
) noexcept(false) {
   // An upgrade takes over the connection: the handler owns it until its promise settles. The
   // server deliberately does not read the stream - `WebSocketStream` allows one reader, and
   // consuming a message here would take it from the application.
   //
   // The Origin check runs here rather than in the handler so it cannot be forgotten: a page on any
   // site can open a WebSocket to a local port, and the handshake is not subject to CORS.
   // `co_await` is illegal inside a catch handler, so the refusal is recorded and written after the
   // handler has unwound - the same shape as `ReadOrRefuse`.
   std::optional<TransportError> refusal{};
   try {
      ValidateOrigin(request, state->config_);
   } catch (TransportError const& error) {
      refusal = error;
   }

   if (refusal) {
      auto response = HttpResponse::Text(Status::FORBIDDEN, refusal->what());
      if (state->config_.response_filter_) {
         try {
            state->config_.response_filter_(request, response, peer);
         } catch (...) {
         }
      }

      ReportExchange(
        state->config_.access_log_,
        request,
        response.status_,
        response.Serialize().size(),
        false,
        peer
      );

      co_await socket->Write(response.Serialize());

      co_return ExchangeOutcome{};
   }

   // The admission guard runs before the handshake, so a refused upgrade never reaches the
   // WebSocket layer.
   if (state->config_.request_guard_) {
      std::optional<HttpResponse> guard_refusal{};
      try {
         guard_refusal = state->config_.request_guard_(request, peer, true);
      } catch (...) {
         guard_refusal = HttpResponse::Text(Status::INTERNAL_SERVER_ERROR, "Internal Server Error");
      }

      if (guard_refusal) {
         guard_refusal->SetHeader("Connection", "close");
         if (state->config_.response_filter_) {
            try {
               state->config_.response_filter_(request, *guard_refusal, peer);
            } catch (...) {
            }
         }

         ReportExchange(
           state->config_.access_log_,
           request,
           guard_refusal->status_,
           guard_refusal->Serialize().size(),
           false,
           peer
         );

         co_await socket->Write(guard_refusal->Serialize());

         co_return ExchangeOutcome{};
      }
   }

   Request const wrapped{request, nullptr, 0, peer, state->config_.limits_};
   co_await state->on_upgrade_(wrapped, socket);
   co_return ExchangeOutcome{};
}

Promise<Server::ExchangeOutcome>
Server::ExchangeBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit,
  std::string                  pending,
  std::string                  peer
) noexcept(false) {
   if (over_limit) {
      co_await RefuseOverload(socket);
      co_return ExchangeOutcome{};
   }

   if (state->on_stream_request_) {
      co_return co_await ExchangeStreaming(state, socket, std::move(pending), std::move(peer));
   }

   auto request = co_await ReadOrRefuse(state, socket, std::move(pending));
   if (!request) {
      co_return ExchangeOutcome{};
   }

   // In-flight budget: applied once the request is complete (an idle keep-alive connection does
   // not consume a slot while waiting for bytes), released however the handler ends.
   struct InFlightPermit {
      std::shared_ptr<State> state_;
      ~InFlightPermit() { state_->LeaveRequest(); }
   };

   if (!state->TryEnterRequest()) {
      auto response = HttpResponse::Text(Status::SERVICE_UNAVAILABLE, "Service Unavailable");

      response.SetHeader("Retry-After", "1");
      response.SetHeader("Connection", "close");

      if (state->config_.response_filter_) {
         try {
            state->config_.response_filter_(*request, response, peer);
         } catch (...) {
         }
      }

      ReportExchange(
        state->config_.access_log_,
        *request,
        response.status_,
        response.Serialize().size(),
        false,
        peer
      );

      co_await socket->Write(response.Serialize());

      co_return ExchangeOutcome{};
   }

   InFlightPermit const permit{state};

   if (request->upgrade_ && state->on_upgrade_) {
      co_return co_await ExchangeUpgrade(state, socket, *request, std::move(peer));
   }

   auto const keep_alive = co_await Respond(state, socket, *request, std::move(peer));
   co_return ExchangeOutcome{
     .keep_alive_ = keep_alive, .leftover_ = std::move(request->remaining_)
   };
}

Promise<bool>
Server::Respond(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest const&           request,
  std::string                  peer
) noexcept(false) {
   // `co_await` on a bare `Promise` is unsupported, so the body is a `Promise` coroutine and this
   // hands back a handle. The request is referenced, not copied: the caller awaits this before the
   // request it read can go out of scope.
   auto task = [state, socket, &request, peer = std::move(peer)]() {
      return RespondBody(state, socket, request, std::move(peer));
   };

   return Promise<bool>{std::move(task)};
}

namespace {

/**
 * @brief Bytes of a serialized response that go on the wire.
 *
 * RFC 9110 9.3.2: a HEAD response carries the headers a GET would - including Content-Length - but
 * no body. Sending one makes caches and clients disagree with the origin about the message length,
 * which is why this is a correctness fix rather than an optimisation.
 *
 * @param serialized Serialized head plus body.
 * @param head Whether the request was a HEAD.
 *
 * @return The whole response, or for HEAD only the head up to and including the blank line.
 */
std::string_view
WrittenSlice(std::string const& serialized, bool head) noexcept {
   if (!head) {
      return serialized;
   }

   auto const header_end = serialized.find("\r\n\r\n");
   auto const head_bytes = header_end == std::string::npos ? serialized.size() : header_end + 4;
   return std::string_view{serialized}.substr(0, head_bytes);
}

/**
 * @brief Report one finished exchange to the access log, if one is installed.
 *
 * Called before the write, so the log records the decision the server made. A logging hook that
 * ran after `Write` would lose the exchange whenever the peer disconnected mid-response - which is
 * exactly the case worth knowing about.
 *
 * @param log Access log; may be empty.
 * @param request Request that was served.
 * @param status Status the response carries.
 * @param bytes Bytes written on the wire.
 * @param keep_alive Whether the connection stays open.
 */
void
ReportExchange(
  AccessLog const&   log,
  HttpRequest const& request,
  Status             status,
  std::size_t        bytes,
  bool               keep_alive,
  std::string_view   peer
) noexcept {
   if (!log) {
      return;
   }

   try {
      log(
        ExchangeResult{
          .status_     = status,
          .bytes_      = bytes,
          .keep_alive_ = keep_alive,
          .peer_       = std::string{peer},
        },
        request
      );
   } catch (...) {
      // A logging hook must never break the response it is logging.
   }
}

}  // namespace

Promise<bool>
Server::RespondBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest const&           request,
  std::string                  peer
) noexcept(false) {
   HttpResponse response{};
   try {
      if (state->config_.request_guard_) {
         if (auto refusal = state->config_.request_guard_(request, peer, false)) {
            response = std::move(*refusal);
            co_return co_await WriteResponse(
              state, socket, request, std::move(response), true, std::move(peer)
            );
         }
      }

      response = state->on_request_
                   ? state->on_request_(Request{request, nullptr, 0, peer, state->config_.limits_})
                   : HttpResponse::Text(Status::NOT_FOUND, "Not Found");
   } catch (...) {
      response = HttpResponse::Text(Status::INTERNAL_SERVER_ERROR, "Internal Server Error");
   }

   co_return co_await WriteResponse(
     state, socket, request, std::move(response), true, std::move(peer)
   );
}

Promise<bool>
Server::WriteResponse(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest const&           request,
  HttpResponse                 response,
  bool                         body_available,
  std::string                  peer
) noexcept(false) {
   auto task = [state,
                socket,
                &request,
                response = std::move(response),
                body_available,
                peer = std::move(peer)]() mutable {
      return WriteResponseBody(
        state, socket, request, std::move(response), body_available, std::move(peer)
      );
   };

   return Promise<bool>{std::move(task)};
}

Promise<bool>
Server::WriteResponseBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest const&           request,
  HttpResponse                 response,
  bool                         body_available,
  std::string                  peer
) noexcept(false) {
   // Response hardening runs first, so compression, Content-Length, keep-alive, the metrics and
   // the access log all observe the headers that actually go out.
   if (state->config_.response_filter_) {
      try {
         state->config_.response_filter_(request, response, peer);
      } catch (...) {
      }
   }

   // Applied before the keep-alive decision, so the log and `Content-Length` report the size that
   // actually goes out. An absent `Accept-Encoding` negotiates identity but still adds `Vary`,
   // which is what stops a shared cache handing a compressed body to a client that cannot decode
   // it.
   auto const accept = request.Get(Header::ACCEPT_ENCODING);
   ApplyCompression(response, accept.value_or(std::string_view{}), state->config_.compression_);

   bool const keep_alive = body_available && request.WantsKeepAlive() && state->config_.keep_alive_;
   bool const closing    = state->stopping_.load();
   if (!keep_alive || closing) {
      response.SetHeader("Connection", "close");
   }

   auto const serialized = response.Serialize();
   bool const head       = request.method_ == Method::HEAD;
   auto const written    = WrittenSlice(serialized, head);

   auto& metrics = *state->config_.metrics_;
   metrics.Add(Metric::REQUESTS_TOTAL);
   if (!head) {
      metrics.Add(Metric::BYTES_OUT, serialized.size());
   }

   ReportExchange(
     state->config_.access_log_, request, response.status_, written.size(), keep_alive, peer
   );

   if (head) {
      co_await socket->Write(std::string{written});
   } else {
      co_await socket->Write(serialized);
   }

   co_return keep_alive && !closing;
}

Promise<std::optional<HttpRequest>>
Server::ReadOrRefuse(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  std::string                  pending
) noexcept(false) {
   // Same split as `Exchange`: the body must be a `Promise` coroutine, the caller needs a handle.
   auto task = [state, socket, pending = std::move(pending)]() mutable {
      return ReadOrRefuseBody(state, socket, std::move(pending));
   };

   return Promise<std::optional<HttpRequest>>{std::move(task)};
}

Promise<std::optional<HttpRequest>>
Server::ReadOrRefuseBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  std::string                  pending
) noexcept(false) {
   std::optional<TransportError> failure{};

   try {
      // `co_await` is illegal inside a catch handler, so a failure is recorded here and answered
      // by `Refuse` after the handler has unwound.
      auto request = co_await HttpRequestReader::Read(
        socket,
        state->on_expect_,
        std::move(pending),
        state->config_.limits_,
        state->config_.timeouts_
      );

      ValidateHost(request, state->config_.allowed_hosts_);

      co_return request;
   } catch (TransportError const& error) {
      failure = error;
   }

   co_return co_await Refuse(socket, *failure);
}

Promise<std::optional<HttpRequest>>
Server::Refuse(std::shared_ptr<AsyncSocket> socket, TransportError const& error) noexcept(false) {
   auto task = [socket, &error]() {
      return RefuseBody(socket, error);
   };

   return Promise<std::optional<HttpRequest>>{std::move(task)};
}

Promise<std::optional<HttpRequest>>
Server::RefuseBody(std::shared_ptr<AsyncSocket> socket, TransportError const& error) noexcept(
  false
) {
   if (auto const status = StatusFor(error.Code())) {
      co_await socket->Write(HttpResponse::Text(*status, error.what()).Serialize());
   }

   co_return std::nullopt;
}

Promise<void>
Server::Run() noexcept(false) {
   // The accept loop only needs the state, never the `Server` handle: capture the shared state so
   // the loop stays valid even if the handle is released first.
   auto state = state_;

   // Only the first step runs on the caller's thread: the loop suspends in `WaitNext` almost
   // immediately, and every later resumption is dispatched by the listener's own poller onto the
   // dedicated accept thread, so handler load cannot delay an accept.
   auto task = [state]() {
      return RunLoop(state);
   };

   return Promise<void>{std::move(task)};
}

Promise<void>
Server::RunLoop(std::shared_ptr<State> state) noexcept(false) {
   while (!state->stopping_.load()) {
      auto result = co_await state->acceptor_.WaitNext();

      switch (result.outcome_) {
         case AcceptOutcome::STOPPED:
            co_return;

         case AcceptOutcome::EMPTY:
            continue;

         case AcceptOutcome::EXHAUSTED:
            // Out of descriptors: give the process time to release some instead of spinning.
            std::this_thread::sleep_for(state->acceptor_.Backoff());
            continue;

         case AcceptOutcome::CONNECTED:
            co_await StartSession(
              state,
              result.socket_,
              result.over_limit_,
              result.slot_,
              FormatPeerAddress(result.peer_)
            );
            break;
      }
   }
}

Promise<void>
Server::StartSession(
  std::shared_ptr<State>          state,
  NativeSocket                    handle,
  bool                            over_limit,
  std::shared_ptr<ConnectionSlot> slot,
  std::string                     peer
) noexcept(false) {
   auto task = [state = std::move(state),
                handle,
                over_limit,
                slot = std::move(slot),
                peer = std::move(peer)]() mutable {
      return StartSessionBody(
        std::move(state), handle, over_limit, std::move(slot), std::move(peer)
      );
   };

   return Promise<void>{std::move(task)};
}

bool
Server::AdmitRefusal(
  std::shared_ptr<State> const&   state,
  NativeSocket                    handle,
  std::shared_ptr<RefusalPermit>& refusal
) noexcept(false) {
   auto const& config  = state->config_;
   auto&       metrics = *config.metrics_;

   // A 503 in clear would mean nothing to a TLS peer (it sees a record error, not a response)
   // and a handshake would let excess connections burn work outside the ceiling.
   if (config.tls_->Secured()) {
      metrics.Add(Metric::CONNECTIONS_ACCEPTED);
      metrics.Add(Metric::CONNECTIONS_SHED);
      metrics.Add(Metric::CONNECTIONS_DROPPED);

      SocketPlatform::Close(handle);
      return false;
   }

   try {
      // Allocate the permit before touching the counter: if allocation fails there is nothing
      // to roll back and the handle is simply closed.
      refusal = std::make_shared<RefusalPermit>(state);
   } catch (...) {
      SocketPlatform::Close(handle);
      return false;
   }

   auto const limit  = config.policy_.max_pending_refusals_;
   auto const before = state->refusing_.fetch_add(1, std::memory_order_acq_rel);
   if (limit != 0 && before >= limit) {
      state->refusing_.fetch_sub(1, std::memory_order_acq_rel);

      metrics.Add(Metric::CONNECTIONS_ACCEPTED);
      metrics.Add(Metric::CONNECTIONS_SHED);
      metrics.Add(Metric::CONNECTIONS_DROPPED);

      SocketPlatform::Close(handle);
      return false;
   }

   refusal->Arm();
   return true;
}

Promise<std::shared_ptr<ITransport>>
Server::OpenTransport(std::shared_ptr<State> state, NativeSocket handle, bool over_limit) noexcept(
  false
) {
   // The transport decides what the connection actually is. With a completion port the socket is
   // associated with it and every read and write is posted; the TLS engine then decorates that
   // transport rather than replacing it. Without a completion port the TLS engine builds the
   // transport itself (plain TCP for `NullTlsEngine`, handshake and encryption for a real engine),
   // so it must not be wrapped a second time.
#if JSPRONET_HAS_IOCP
   bool const proactor = state->proactor_ != nullptr;
#endif

   if (over_limit) {
      // Answer shed connections in the clear: a TLS handshake for a peer that is about to
      // receive 503 would let excess connections burn handshake work outside the ceiling.
#if JSPRONET_HAS_IOCP
      if (proactor) {
         co_return MakeIocpTransport(
           state->proactor_, handle, state->config_.limits_, state->config_.timeouts_
         );
      }
#endif

      co_return PlainTransport::Adopt(
        state->NextPoller(), handle, state->config_.limits_, state->config_.timeouts_
      );
   }

#if JSPRONET_HAS_IOCP
   if (proactor) {
      auto transport = MakeIocpTransport(
        state->proactor_, handle, state->config_.limits_, state->config_.timeouts_
      );

      if (state->config_.tls_->Secured()) {
         transport = co_await state->config_.tls_->Wrap(
           std::move(transport), state->config_.limits_, state->config_.timeouts_
         );
      }

      co_return transport;
   }
#endif

   co_return co_await state->config_.tls_->Wrap(
     state->NextPoller(), handle, state->config_.limits_, state->config_.timeouts_
   );
}

Promise<void>
Server::StartSessionBody(
  std::shared_ptr<State>          state,
  NativeSocket                    handle,
  bool                            over_limit,
  std::shared_ptr<ConnectionSlot> slot,
  std::string                     peer
) noexcept(false) {
   bool proactor = false;
#if JSPRONET_HAS_IOCP
   proactor = state->proactor_ != nullptr;
#endif

   // Over-limit connections hold no admitted slot. They get their own in-flight ceiling so a
   // flood cannot keep unbounded sessions alive outside `max_connections_`.
   std::shared_ptr<RefusalPermit> refusal{};
   if (over_limit && !AdmitRefusal(state, handle, refusal)) {
      co_return;
   }

   std::shared_ptr<ITransport> transport{};
   try {
      transport = co_await OpenTransport(state, handle, over_limit);
   } catch (std::exception const&) {
      // A failed TLS handshake is one bad connection, not a reason to stop accepting. The engine
      // leaves the accepted handle to its caller on failure; close it here and give the slot back.
      if (!proactor) {
         SocketPlatform::Close(handle);
      }

      slot.reset();
      refusal.reset();
      co_return;
   }

   auto socket = AsyncSocket::Wrap(transport, handle);

   auto& metrics = *state->config_.metrics_;
   metrics.Add(Metric::CONNECTIONS_ACCEPTED);
   if (over_limit) {
      metrics.Add(Metric::CONNECTIONS_SHED);
   }

   metrics.Set(Metric::CONNECTIONS_OPEN, state->acceptor_.Connections());

   // The session outlives this accept iteration and keeps the state alive through its own capture,
   // so nothing here can dangle. It is *started* on the handler pool rather than inline: a session
   // runs synchronously up to its first suspension, and a handler that blocks there would
   // otherwise block the accept thread itself.
   try {
      // The slot and permit travel with the session: releasing them gives back both the accounting
      // and the refusal budget exactly once, on every exit path.
      state->DispatchCompletion([state,
                                 socket,
                                 over_limit,
                                 slot    = std::move(slot),
                                 refusal = std::move(refusal),
                                 peer    = std::move(peer)]() {
         try {
            Promise<void> session{[state, socket, over_limit, slot, refusal, peer]() {
               return ServeImpl(state, socket, over_limit, slot, refusal, peer);
            }};
            std::move(session).Detach();
         } catch (...) {
            // A failed task allocation must not terminate the worker; stopping the socket also
            // lets the captures unwind and release their slot and refusal permit.
            socket->Stop();
         }
      });
   } catch (QueueStopped const&) {
      // Shutting down: the connection is not going to be served, so close it here. The lambda
      // captures were destroyed during unwinding and already returned the slot and permit.
      socket->Stop();
   }
}

}  // namespace transport
