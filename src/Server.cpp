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

#include <jspronet/Server.h>

#include <jspronet/Acceptor.h>
#include <jspronet/Error.h>
#include <jspronet/HttpRequestReader.h>
#include <jspronet/SocketPlatform.h>
#include <jspronet/SocketReadiness.h>
#include <jspronet/Transport.h>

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
          MakeDefaultIoBackend()
        }
      , readiness_{BuildPollers(config_)}
      , acceptor_{accept_readiness_, SocketPlatform::Listen(config_.port_), config_.policy_} {
#if JSPRONET_HAS_IOCP
      if (config_.proactor_threads_ > 0) {
         proactor_ = MakeIocpProactor(config_.proactor_threads_);
      }
#endif
   }
   /** @brief Configuration, kept here so a detached session never reads a dead `Server`. */
   ServerConfig config_;

   /** @brief Handlers, likewise owned by the state rather than by the `Server` handle. */
   Server::RequestHandler on_request_{};
   Server::UpgradeHandler on_upgrade_{};
   Server::ExpectHandler  on_expect_{};

   /**
    * @brief Handler pools, chosen from a bounded set of sizes.
    *
    * `Pool` is sized at compile time, so `threads_` is rounded up to the nearest supported size
    * rather than being a value the library silently ignores. Five instantiations cover the range a
    * server actually uses without generating one per possible number.
    */
   using Pools =
     std::variant<Pool<true, 1>, Pool<true, 2>, Pool<true, 4>, Pool<true, 8>, Pool<true, 16>>;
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
    * @brief Pick the handler pool size for a configured thread count.
    *
    * @param threads Requested handler threads; zero and one both mean one.
    *
    * @return The pool, rounded up to the nearest supported size.
    */
   static Pools MakePools(std::size_t threads) {
      // `Pool` owns a thread and a mutex, so it is neither copyable nor movable: the variant has to
      // be constructed in place rather than assigned from a temporary.
      if (threads <= 1) {
         return Pools{std::in_place_type<Pool<true, 1>>, "jspronet handler"};
      }

      if (threads <= 2) {
         return Pools{std::in_place_type<Pool<true, 2>>, "jspronet handler"};
      }

      if (threads <= 4) {
         return Pools{std::in_place_type<Pool<true, 4>>, "jspronet handler"};
      }

      if (threads <= 8) {
         return Pools{std::in_place_type<Pool<true, 8>>, "jspronet handler"};
      }

      return Pools{std::in_place_type<Pool<true, 16>>, "jspronet handler"};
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
   Pool<true, 1> accept_pool_{"jspronet accept"};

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
             MakeDefaultIoBackend()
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

   std::atomic<bool> stopping_{false};
   std::atomic<bool> drained_{false};
};

Server::Request::Request(
  HttpRequest                     request,
  std::shared_ptr<PlainTransport> transport,
  std::size_t                     body_bytes
)
   : request_{std::move(request)}
   , transport_{std::move(transport)}
   , body_bytes_{body_bytes} {}

WPromise<std::string>
Server::Request::ReadBody() noexcept(false) {
   // The parser retains the body (bounded by `Limits::body_bytes_`), so hand it over once. A second
   // call returns empty rather than replaying it: a handler that needs the body twice should keep
   // the returned string.
   if (body_consumed_) {
      return WPromise<std::string>::Resolve(std::string{});
   }

   body_consumed_ = true;
   return WPromise<std::string>::Resolve(std::move(request_.body_));
}

Server::Server(ServerConfig config) {
   state_ = std::make_shared<State>(std::move(config));

   sockaddr_in address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif

   if (
     getsockname(state_->acceptor_.Handle(), reinterpret_cast<sockaddr*>(&address), &length) == 0
   ) {
      port_ = ntohs(address.sin_port);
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
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit
) noexcept(false) {
   {
      std::scoped_lock lock{state->connections_mutex_};
      state->connections_.insert(socket);
   }

   try {
      for (;;) {
         if (state->stopping_.load()) {
            break;
         }

         auto const keep_alive = co_await ExchangeImpl(state, socket, over_limit);
         over_limit            = false;  // the 503 is only ever sent once

         if (!keep_alive) {
            break;
         }
      }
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

   state->acceptor_.Released();

   state->config_.metrics_->Add(Metric::CONNECTIONS_CLOSED);
   state->config_.metrics_->Set(Metric::CONNECTIONS_OPEN, state->acceptor_.Connections());
}

WPromise<bool>
Server::ExchangeImpl(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit
) noexcept(false) {
   // A coroutine cannot return `WPromise`, and `co_await` on a bare `Promise` is unsupported by the
   // promise library, so the body stays a `Promise` coroutine and this wraps it in a handle.
   auto task = [state, socket, over_limit]() {
      return ExchangeBody(state, socket, over_limit);
   };

   return WPromise<bool>{std::move(task)};
}

Promise<bool>
Server::ExchangeBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  bool                         over_limit
) noexcept(false) {
   if (over_limit) {
      auto const response =
        HttpResponse::Text(Status::SERVICE_UNAVAILABLE, "Too many connections").Serialize();
      co_await socket->Write(response);
      co_return false;
   }

   auto request = co_await ReadOrRefuse(state, socket);
   if (!request) {
      co_return false;
   }

   // An upgrade takes over the connection: the handler owns it until its promise settles. The
   // server deliberately does not read the stream - `WebSocketStream` allows one reader, and
   // consuming a message here would take it from the application.
   if (request->upgrade_ && state->on_upgrade_) {
      Request const wrapped{*request, nullptr, 0};
      co_await state->on_upgrade_(wrapped, socket);
      co_return false;
   }

   co_return co_await Respond(state, socket, *request);
}

WPromise<bool>
Server::Respond(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest const&           request
) noexcept(false) {
   // `co_await` on a bare `Promise` is unsupported, so the body is a `Promise` coroutine and this
   // hands back a handle. The request is referenced, not copied: the caller awaits this before the
   // request it read can go out of scope.
   auto task = [state, socket, &request]() {
      return RespondBody(state, socket, request);
   };

   return WPromise<bool>{std::move(task)};
}

Promise<bool>
Server::RespondBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest const&           request
) noexcept(false) {
   auto response = state->on_request_ ? state->on_request_(Request{request, nullptr, 0})
                                      : HttpResponse::Text(Status::NOT_FOUND, "Not Found");

   bool const keep_alive = request.WantsKeepAlive() && state->config_.keep_alive_;
   bool const closing    = state->stopping_.load();

   if (!keep_alive || closing) {
      response.SetHeader("Connection", "close");
   }

   auto const serialized = response.Serialize();
   auto&      metrics    = *state->config_.metrics_;
   metrics.Add(Metric::REQUESTS_TOTAL);
   metrics.Add(Metric::BYTES_OUT, serialized.size());

   co_await socket->Write(serialized);
   co_return keep_alive && !closing;
}

WPromise<std::optional<HttpRequest>>
Server::ReadOrRefuse(std::shared_ptr<State> state, std::shared_ptr<AsyncSocket> socket) noexcept(
  false
) {
   // Same split as `Exchange`: the body must be a `Promise` coroutine, the caller needs a handle.
   auto task = [state, socket]() {
      return ReadOrRefuseBody(state, socket);
   };

   return WPromise<std::optional<HttpRequest>>{std::move(task)};
}

Promise<std::optional<HttpRequest>>
Server::ReadOrRefuseBody(
  std::shared_ptr<State>       state,
  std::shared_ptr<AsyncSocket> socket
) noexcept(false) {
   std::optional<TransportError> failure{};

   try {
      // `co_await` is illegal inside a catch handler, so a failure is recorded here and answered
      // by `Refuse` after the handler has unwound.
      auto request = co_await HttpRequestReader::Read(socket, state->on_expect_);
      co_return request;
   } catch (TransportError const& error) {
      failure = error;
   }

   co_return co_await Refuse(socket, *failure);
}

WPromise<std::optional<HttpRequest>>
Server::Refuse(std::shared_ptr<AsyncSocket> socket, TransportError const& error) noexcept(false) {
   auto task = [socket, &error]() {
      return RefuseBody(socket, error);
   };

   return WPromise<std::optional<HttpRequest>>{std::move(task)};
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

WPromise<void>
Server::Run() noexcept(false) {
   // The accept loop only needs the state, never the `Server` handle: capture the shared state so
   // the loop stays valid even if the handle is released first.
   auto state = state_;

   // Only the first step runs on the caller's thread: the loop suspends in `WaitNext` almost
   // immediately, and every later resumption is dispatched by the listener's own poller onto the
   // dedicated accept thread, so handler load cannot delay an accept.
   auto impl = [state]() -> Promise<void> {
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

            case AcceptOutcome::CONNECTED: {
               // The transport decides what the connection actually is. With a completion port the
               // socket is associated with it and every read and write is posted; otherwise a plain
               // readiness-driven transport is built by the TLS engine.
               //
               // TLS then decorates whichever transport won, rather than replacing it: that is what
               // lets it compose with both I/O models instead of forcing the poller.
               auto transport = std::shared_ptr<ITransport>{};
#if JSPRONET_HAS_IOCP
               if (state->proactor_) {
                  transport = MakeIocpTransport(
                    state->proactor_,
                    result.socket_,
                    state->config_.limits_,
                    state->config_.timeouts_
                  );
               } else
#endif
               {
                  transport = co_await state->config_.tls_->Wrap(
                    state->NextPoller(),
                    result.socket_,
                    state->config_.limits_,
                    state->config_.timeouts_
                  );
               }

               if (state->config_.tls_->Secured()) {
                  transport = co_await state->config_.tls_->Wrap(
                    std::move(transport), state->config_.limits_, state->config_.timeouts_
                  );
               }

               auto socket = AsyncSocket::Wrap(transport, result.socket_);

               auto& metrics = *state->config_.metrics_;
               metrics.Add(Metric::CONNECTIONS_ACCEPTED);
               if (result.over_limit_) {
                  metrics.Add(Metric::CONNECTIONS_SHED);
               }

               metrics.Set(Metric::CONNECTIONS_OPEN, state->acceptor_.Connections());

               // The session outlives this accept iteration and keeps the state alive through its
               // own capture, so nothing here can dangle. It is *started* on the handler pool
               // rather than inline: a session runs synchronously up to its first suspension, and
               // a handler that blocks there would otherwise block the accept thread itself.
               try {
                  state->DispatchCompletion([state, socket, over = result.over_limit_]() {
                     WPromise<void> session{[state, socket, over]() {
                        return ServeImpl(state, socket, over);
                     }};
                     std::move(session).Detach();
                  });
               } catch (QueueStopped const&) {
                  // Shutting down: the connection is not going to be served, so close it here.
                  socket->Stop();
               }
               break;
            }
         }
      }
   };

   return WPromise<void>{std::move(impl)};
}

}  // namespace transport
