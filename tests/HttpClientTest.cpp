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

#include <jspronet/client/ClientTls.h>
#include <jspronet/client/HttpClient.h>
#include <jspronet/client/TcpConnector.h>
#include <jspronet/client/Url.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/Observability.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/http/Compression.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/server/Server.h>

#include <promise/Pool.h>
#include <promise/promise.h>

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

constexpr std::chrono::milliseconds DEFAULT_WAIT_BUDGET{5'000};
constexpr std::chrono::milliseconds CONNECT_TIMEOUT{2'000};
constexpr std::chrono::milliseconds LONG_CONNECT_TIMEOUT{5'000};
constexpr std::chrono::milliseconds CLIENT_REQUEST_TIMEOUT{150};
constexpr std::chrono::milliseconds SLOW_RESPONSE_DELAY{700};
constexpr std::chrono::milliseconds POOL_RESPONSE_DELAY{100};
constexpr std::chrono::milliseconds STALE_IDLE_TIMEOUT{100};
constexpr std::chrono::milliseconds SERVER_REQUEST_TIMEOUT{5'000};
constexpr std::chrono::milliseconds STALE_POOL_DELAY{300};
#if JSPRONET_HAS_HTTP2
constexpr std::chrono::milliseconds HTTP2_CONNECT_TIMEOUT{200};
#endif
constexpr std::chrono::milliseconds RAW_SERVER_POLL_TIMEOUT{50};
constexpr std::uint16_t             UNUSED_HTTP_PORT        = 80;
constexpr std::size_t               RAW_SERVER_BUFFER_BYTES = 1024;
constexpr int                       RAW_SERVER_ACCEPT_POLLS = 2000;

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
sockaddr*
SockAddr(sockaddr_in& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

template <typename T>
void
WaitDone(Promise<T>& promise, std::chrono::milliseconds budget = DEFAULT_WAIT_BUDGET) {
   auto const deadline = Clock::now() + budget;
   while (!promise.Done() && Clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(promise.Done());
}

template <typename T>
T
ValueOf(Promise<T>& promise) {
   WaitDone(promise);
   if (promise.Rejected()) {
      std::rethrow_exception(promise.Exception());
   }
   return promise.Value();
}

template <typename T>
transport::TransportError
ErrorOf(Promise<T>& promise) {
   WaitDone(promise);
   REQUIRE(promise.Rejected());
   try {
      std::rethrow_exception(promise.Exception());
   } catch (transport::TransportError const& error) {
      return error;
   }
}

struct ServerGuard {
   transport::Server*   server_;
   Promise<void> const* running_;

   ServerGuard(transport::Server& server, Promise<void> const& running) noexcept
      : server_{&server}
      , running_{&running} {}

   ServerGuard(ServerGuard const&)            = delete;
   ServerGuard& operator=(ServerGuard const&) = delete;
   ServerGuard(ServerGuard&&)                 = delete;
   ServerGuard& operator=(ServerGuard&&)      = delete;

   ~ServerGuard() {
      try {
         if (server_ != nullptr) {
            server_->Stop();
         }
         if (running_ != nullptr) {
            running_->WaitDone();
         }
      } catch (...) {
         // The guard runs during stack unwinding; a shutdown failure must not terminate the test.
         static_cast<void>(0);
      }
   }
};

transport::Url
LocalUrl(transport::Server const& server, std::string target) {
   return transport::Url::Parse("http://127.0.0.1:" + std::to_string(server.Port()) + target);
}

class FakeTlsEngine final : public transport::IClientTlsEngine {
public:
   explicit FakeTlsEngine(std::string negotiated)
      : negotiated_{std::move(negotiated)} {}

   Promise<transport::ClientTlsResult> Wrap(
     transport::ClientTlsParams             params,
     std::shared_ptr<transport::ITransport> inner,
     transport::Limits,
     transport::Timeouts
   ) noexcept(false) override {
      {
         std::scoped_lock lock{mutex_};
         server_name_ = params.server_name_;
         alpn_        = params.alpn_protocols_;
         ++calls_;
      }
      return Promise<transport::ClientTlsResult>::Resolve(
        transport::ClientTlsResult{.transport_ = std::move(inner), .negotiated_alpn_ = negotiated_}
      );
   }

   [[nodiscard]] bool Secured() const noexcept override { return true; }

   std::string ServerName() const {
      std::scoped_lock lock{mutex_};
      return server_name_;
   }

   std::vector<std::string> Alpn() const {
      std::scoped_lock lock{mutex_};
      return alpn_;
   }

   int Calls() const {
      std::scoped_lock lock{mutex_};
      return calls_;
   }

private:
   mutable std::mutex       mutex_{};
   std::string              negotiated_{};
   std::string              server_name_{};
   std::vector<std::string> alpn_{};
   int                      calls_{0};
};

}  // namespace

TEST_CASE("HttpClient performs HTTP/1.1 GET and POST exchanges", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      if (request.Target() == "/get") {
         auto response = transport::HttpResponse::Text(transport::Status::OK, "get-body");
         response.SetHeader("X-Target", std::string{request.Target()});
         return response;
      }
      if (request.Target() == "/post") {
         auto response =
           transport::HttpResponse::Text(transport::Status::CREATED, request.Raw().body_);
         response.SetHeader("X-Method", std::string{transport::MethodName(request.Method())});
         response.SetHeader(
           "X-Content-Type", std::string{request.Header("content-type").value_or("")}
         );
         return response;
      }
      return transport::HttpResponse::Text(transport::Status::NOT_FOUND, "missing");
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client test"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   auto       get          = client.Get(LocalUrl(*server, "/get"));
   auto const get_response = ValueOf(get);
   REQUIRE(get_response.status_code_ == 200);
   REQUIRE(get_response.body_ == "get-body");
   REQUIRE(get_response.Get("x-target") == "/get");
   REQUIRE(get_response.protocol_ == "http/1.1");

   transport::HttpClientConfig post_config{};
   post_config.default_headers_ = {{"X-Default", "yes"}};
   transport::HttpClient post_client{readiness, post_config};
   auto       post          = post_client.Post(LocalUrl(*server, "/post"), "payload", "text/plain");
   auto const post_response = ValueOf(post);
   REQUIRE(post_response.status_code_ == 201);
   REQUIRE(post_response.body_ == "payload");
   REQUIRE(post_response.Get("x-method") == "POST");
   REQUIRE(post_response.Get("x-content-type") == "text/plain");

   client.Stop();
   post_client.Stop();
}

TEST_CASE("HttpClient reuses pooled HTTP/1.1 keep-alive connections", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto metrics                = config.metrics_;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "ok:" + std::string{request.Target()}
      );
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client pool test"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   auto first = client.Get(LocalUrl(*server, "/one"));
   REQUIRE(ValueOf(first).body_ == "ok:/one");
   auto second = client.Get(LocalUrl(*server, "/two"));
   REQUIRE(ValueOf(second).body_ == "ok:/two");
   auto third = client.Get(LocalUrl(*server, "/three"));
   REQUIRE(ValueOf(third).body_ == "ok:/three");

   REQUIRE(metrics->Get(transport::Metric::CONNECTIONS_ACCEPTED) == 1);
   client.Stop();
}

TEST_CASE("HttpClient follows redirects and rewrites methods safely", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      if (request.Target() == "/redirect") {
         return transport::HttpResponse::Redirect(transport::Status::FOUND, "/final");
      }
      if (request.Target() == "/submit") {
         return transport::HttpResponse::Redirect(transport::Status::SEE_OTHER, "/method");
      }
      if (request.Target() == "/method") {
         return transport::HttpResponse::Text(
           transport::Status::OK,
           std::string{transport::MethodName(request.Method())} + ":" + request.Raw().body_
         );
      }
      if (request.Target() == "/final") {
         return transport::HttpResponse::Text(transport::Status::OK, "final-body");
      }
      if (request.Target() == "/loop") {
         return transport::HttpResponse::Redirect(transport::Status::FOUND, "/loop");
      }
      return transport::HttpResponse::Text(transport::Status::NOT_FOUND, "missing");
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client redirect test"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   auto       redirected = client.Get(LocalUrl(*server, "/redirect"));
   auto const response   = ValueOf(redirected);
   REQUIRE(response.status_code_ == 200);
   REQUIRE(response.body_ == "final-body");
   REQUIRE(response.redirect_count_ == 1);
   REQUIRE(response.final_url_.target_ == "/final");

   auto       posted = client.Post(LocalUrl(*server, "/submit"), "body-data", "text/plain");
   auto const method_response = ValueOf(posted);
   REQUIRE(method_response.status_code_ == 200);
   REQUIRE(method_response.body_ == "GET:");

   transport::HttpClientConfig no_follow{};
   no_follow.follow_redirects_ = false;
   transport::HttpClient direct_client{readiness, no_follow};
   auto                  direct          = direct_client.Get(LocalUrl(*server, "/redirect"));
   auto const            direct_response = ValueOf(direct);
   REQUIRE(direct_response.status_code_ == 302);
   REQUIRE(direct_response.redirect_count_ == 0);

   auto       loop  = client.Get(LocalUrl(*server, "/loop"));
   auto const error = ErrorOf(loop);
   REQUIRE(error.Code() == transport::ErrorCode::TOO_MANY_REDIRECTS);

   client.Stop();
   direct_client.Stop();
}

TEST_CASE("HttpClient passes SNI and ALPN to the client TLS seam", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "secure-body");
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client tls test"};
   transport::SocketReadiness readiness{pool};

   auto                        tls = std::make_shared<FakeTlsEngine>("http/1.1");
   transport::HttpClientConfig tls_config{};
   tls_config.tls_ = tls;
   transport::HttpClient secure_client{readiness, tls_config};

   auto url = transport::Url::Parse("https://127.0.0.1:" + std::to_string(server->Port()) + "/tls");
   auto request        = secure_client.Get(url);
   auto const response = ValueOf(request);
   REQUIRE(response.status_code_ == 200);
   REQUIRE(response.body_ == "secure-body");
   REQUIRE(response.protocol_ == "http/1.1");
   REQUIRE(tls->Calls() == 1);
   REQUIRE(tls->ServerName() == "127.0.0.1");
#if JSPRONET_HAS_HTTP2
   REQUIRE(tls->Alpn() == std::vector<std::string>{"h2", "http/1.1"});
#else
   REQUIRE(tls->Alpn() == std::vector<std::string>{"http/1.1"});
#endif

   auto second = secure_client.Get(url);
   REQUIRE(ValueOf(second).body_ == "secure-body");
   REQUIRE(tls->Calls() == 1);

   transport::HttpClient refusing{readiness};
   auto                  refused = refusing.Get(url);
   auto const            error   = ErrorOf(refused);
   REQUIRE(error.Code() == transport::ErrorCode::TLS);

   secure_client.Stop();
   refusing.Stop();
}

TEST_CASE("HttpClient applies its overall deadline to a slow response", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      std::this_thread::sleep_for(SLOW_RESPONSE_DELAY);
      return transport::HttpResponse::Text(transport::Status::OK, "late");
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client timeout test"};
   transport::SocketReadiness readiness{pool};
   auto                       client_config = transport::HttpClientConfig{};
   client_config.timeouts_.request_         = CLIENT_REQUEST_TIMEOUT;
   transport::HttpClient client{readiness, client_config};

   auto       request = client.Get(LocalUrl(*server, "/slow"));
   auto const error   = ErrorOf(request);
   REQUIRE(error.Code() == transport::ErrorCode::TIMEOUT);
   client.Stop();
}

TEST_CASE("HttpClient decodes compressed responses when a coder is built", "[client]") {
   if (!transport::CompressionSupport::Gzip()) {
      SUCCEED("no gzip coder compiled in");
      return;
   }

   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   std::string const body(8192, 'a');
   auto              server = transport::Server::Create(config);
   server->OnRequest([&body](transport::Server::Request const&) {
      auto response = transport::HttpResponse::Text(transport::Status::OK, body);
      response.SetHeader("Content-Type", "text/plain");
      return response;
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client compression test"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   auto       request  = client.Get(LocalUrl(*server, "/compressed"));
   auto const response = ValueOf(request);
   REQUIRE(response.status_code_ == 200);
   REQUIRE(response.body_ == body);
   REQUIRE_FALSE(response.Get("content-encoding").has_value());
   client.Stop();
}

namespace {

class NullTransportTlsEngine final : public transport::IClientTlsEngine {
public:
   Promise<transport::ClientTlsResult> Wrap(
     transport::ClientTlsParams,
     std::shared_ptr<transport::ITransport>,
     transport::Limits,
     transport::Timeouts
   ) noexcept(false) override {
      auto [promise, resolve, reject] = Promise<transport::ClientTlsResult>::Create();
      (*resolve)(transport::ClientTlsResult{});
      return Promise<transport::ClientTlsResult>{std::move(promise)};
   }

   [[nodiscard]] bool Secured() const noexcept override { return true; }
};

std::string
HeaderValue(transport::Server::Request const& request, std::string_view name) {
   return std::string{request.Header(name).value_or("")};
}

}  // namespace

TEST_CASE("HttpClient merges headers, honours Connection: close and rejects misuse", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      std::string body{};
      body.append("x-dup=").append(HeaderValue(request, "x-dup")).append(";");
      body.append("transfer=").append(HeaderValue(request, "transfer-encoding")).append(";");
      body.append("length=").append(HeaderValue(request, "content-length")).append(";");
      body.append("connection=").append(HeaderValue(request, "connection"));
      return transport::HttpResponse::Text(transport::Status::OK, body);
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client headers test"};
   transport::SocketReadiness readiness{pool};
   auto                       client_config = transport::HttpClientConfig{};
   client_config.default_headers_           = {{"X-Dup", "default"}, {"x-dup", "twice"}};
   transport::HttpClient client{readiness, client_config};

   transport::HttpClientRequest request{};
   request.method_  = transport::Method::POST;
   request.url_     = LocalUrl(*server, "/headers");
   request.headers_ = {
     {"x-dup", "override"},
     {"Transfer-Encoding", "chunked"},
     {"Content-Length", "999"},
   };
   request.body_       = "payload";
   auto       posted   = client.Send(std::move(request));
   auto const response = ValueOf(posted);
   REQUIRE(response.status_code_ == 200);
   REQUIRE(response.body_ == "x-dup=override;transfer=;length=7;connection=");

   transport::HttpClientRequest closing{};
   closing.url_              = LocalUrl(*server, "/close");
   closing.headers_          = {{"Connection", "keep-alive,   close  "}};
   auto       closed         = client.Send(std::move(closing));
   auto const close_response = ValueOf(closed);
   REQUIRE(close_response.body_.find("connection=keep-alive,   close") != std::string::npos);

   transport::HttpClientRequest single{};
   single.url_         = LocalUrl(*server, "/single");
   single.headers_     = {{"Connection", "close"}};
   auto single_promise = client.Send(std::move(single));
   REQUIRE(ValueOf(single_promise).status_code_ == 200);

   client.Stop();
   REQUIRE(client.Stopped());
   auto after_stop = client.Get(LocalUrl(*server, "/after"));
   REQUIRE(ErrorOf(after_stop).Code() == transport::ErrorCode::STOPPED);

   transport::HttpClient ws_client{readiness};
   auto                  ws_request = transport::HttpClientRequest{};
   ws_request.url_                  = transport::Url::Parse("ws://127.0.0.1:1/ws");
   auto ws_promise                  = ws_client.Send(std::move(ws_request));
   REQUIRE(ErrorOf(ws_promise).Code() == transport::ErrorCode::INVALID_URL);
   ws_client.Stop();
}

TEST_CASE("HttpClient decodes encoding variants and rejects unsupported coding", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      auto response = transport::HttpResponse::Text(transport::Status::OK, "raw");
      if (request.Target() == "/gzip-space") {
         if (transport::CompressionSupport::Gzip()) {
            response.body_ = transport::Compress(
              transport::Encoding::GZIP, "decoded-gzip", transport::CompressionPolicy::Default()
            );
            response.SetHeader("Content-Encoding", " gzip ");
         }
      } else if (request.Target() == "/x-gzip") {
         if (transport::CompressionSupport::Gzip()) {
            response.body_ = transport::Compress(
              transport::Encoding::GZIP, "decoded-xgzip", transport::CompressionPolicy::Default()
            );
            response.SetHeader("Content-Encoding", "x-gzip");
         }
      } else if (request.Target() == "/br") {
         if (transport::CompressionSupport::Brotli()) {
            response.body_ = transport::Compress(
              transport::Encoding::BROTLI, "decoded-br", transport::CompressionPolicy::Default()
            );
            response.SetHeader("Content-Encoding", "br");
         } else {
            response.body_    = "not-brotli";
            response.status_  = transport::Status::OK;
            response.headers_ = {{"Content-Encoding", "br"}};
         }
      } else if (request.Target() == "/unknown") {
         response.body_ = "opaque";
         response.SetHeader("Content-Encoding", "deflate");
      }
      return response;
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client encoding test"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   if (transport::CompressionSupport::Gzip()) {
      auto gzip = client.Get(LocalUrl(*server, "/gzip-space"));
      REQUIRE(ValueOf(gzip).body_ == "decoded-gzip");
      auto xgzip = client.Get(LocalUrl(*server, "/x-gzip"));
      REQUIRE(ValueOf(xgzip).body_ == "decoded-xgzip");
   }

   if (transport::CompressionSupport::Brotli()) {
      auto br = client.Get(LocalUrl(*server, "/br"));
      REQUIRE(ValueOf(br).body_ == "decoded-br");
   } else {
      auto br = client.Get(LocalUrl(*server, "/br"));
      REQUIRE(ErrorOf(br).Code() == transport::ErrorCode::UNSUPPORTED);
   }

   auto       unknown  = client.Get(LocalUrl(*server, "/unknown"));
   auto const response = ValueOf(unknown);
   REQUIRE(response.body_ == "opaque");
   REQUIRE(response.Get("content-encoding") == "deflate");
   client.Stop();
}

TEST_CASE("HttpClient stops on missing or unsupported redirects", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      if (request.Target() == "/missing") {
         return transport::HttpResponse::Empty(transport::Status::FOUND);
      }
      if (request.Target() == "/ws") {
         return transport::HttpResponse::Redirect(transport::Status::FOUND, "ws://127.0.0.1/ws");
      }
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client redirect errors test"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   auto       missing          = client.Get(LocalUrl(*server, "/missing"));
   auto const missing_response = ValueOf(missing);
   REQUIRE(missing_response.status_code_ == 302);
   REQUIRE(missing_response.redirect_count_ == 0);

   auto ws_redirect = client.Get(LocalUrl(*server, "/ws"));
   REQUIRE(ErrorOf(ws_redirect).Code() == transport::ErrorCode::INVALID_URL);
   client.Stop();
}

TEST_CASE("HttpClient strips credentials across origins on redirect", "[client]") {
   transport::ServerConfig config_a{};
   config_a.port_                = 0;
   config_a.require_same_origin_ = false;

   auto server_a = transport::Server::Create(config_a);

   transport::ServerConfig config_b{};
   config_b.port_                = 0;
   config_b.require_same_origin_ = false;
   auto server_b                 = transport::Server::Create(config_b);

   transport::Server* server_b_ptr = server_b.get();
   server_a->OnRequest([server_b_ptr](transport::Server::Request const&) {
      return transport::HttpResponse::Redirect(
        transport::Status::TEMPORARY_REDIRECT,
        "http://127.0.0.1:" + std::to_string(server_b_ptr->Port()) + "/target"
      );
   });
   server_b->OnRequest([](transport::Server::Request const& request) {
      std::string body{};
      body.append("auth=").append(HeaderValue(request, "authorization")).append(";");
      body.append("cookie=").append(HeaderValue(request, "cookie"));
      return transport::HttpResponse::Text(transport::Status::OK, body);
   });

   auto const  running_a = server_a->Run();
   ServerGuard guard_a{*server_a, running_a};
   auto const  running_b = server_b->Run();
   ServerGuard guard_b{*server_b, running_b};

   Pool<true, 2>              pool{"http client cross origin test"};
   transport::SocketReadiness readiness{pool};
   auto                       client_config = transport::HttpClientConfig{};
   client_config.default_headers_ = {{"Authorization", "Bearer default"}, {"Cookie", "default=1"}};
   transport::HttpClient client{readiness, client_config};

   transport::HttpClientRequest request{};
   request.url_          = LocalUrl(*server_a, "/start");
   request.headers_      = {{"authorization", "Bearer secret"}, {"Cookie", "session=abc"}};
   auto       redirected = client.Send(std::move(request));
   auto const response   = ValueOf(redirected);
   REQUIRE(response.status_code_ == 200);
   REQUIRE(response.body_ == "auth=;cookie=");
   REQUIRE(response.redirect_count_ == 1);
   client.Stop();
}

TEST_CASE("HttpClient closes excess pooled connections", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      std::this_thread::sleep_for(POOL_RESPONSE_DELAY);
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 3>              pool{"http client pool cap test"};
   transport::SocketReadiness readiness{pool};
   auto                       client_config  = transport::HttpClientConfig{};
   client_config.max_connections_per_origin_ = 1;
   transport::HttpClient client{readiness, client_config};

   auto first  = client.Get(LocalUrl(*server, "/one"));
   auto second = client.Get(LocalUrl(*server, "/two"));
   REQUIRE(ValueOf(first).body_ == "/one");
   REQUIRE(ValueOf(second).body_ == "/two");

   auto third = client.Get(LocalUrl(*server, "/three"));
   REQUIRE(ValueOf(third).body_ == "/three");
   client.Stop();
}

TEST_CASE("HttpClient rejects a TLS engine that returns no transport", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "unused");
   });
   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client null tls test"};
   transport::SocketReadiness readiness{pool};
   auto                       client_config = transport::HttpClientConfig{};
   client_config.tls_                       = std::make_shared<NullTransportTlsEngine>();
   transport::HttpClient client{readiness, client_config};

   auto url = transport::Url::Parse("https://127.0.0.1:" + std::to_string(server->Port()) + "/");
   auto request = client.Get(url);
   REQUIRE(ErrorOf(request).Code() == transport::ErrorCode::TLS);
   client.Stop();
}

TEST_CASE("HttpClient retries a stale pooled keep-alive connection", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   config.timeouts_.idle_      = STALE_IDLE_TIMEOUT;
   config.timeouts_.header_    = SERVER_REQUEST_TIMEOUT;
   config.timeouts_.body_      = SERVER_REQUEST_TIMEOUT;
   config.timeouts_.request_   = SERVER_REQUEST_TIMEOUT;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "alive");
   });
   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http client stale pool test"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   auto first = client.Get(LocalUrl(*server, "/first"));
   REQUIRE(ValueOf(first).body_ == "alive");
   std::this_thread::sleep_for(STALE_POOL_DELAY);

   auto second = client.Get(LocalUrl(*server, "/second"));
   REQUIRE(ValueOf(second).body_ == "alive");
   client.Stop();
}

TEST_CASE("TcpConnector reports DNS and connection failures", "[client]") {
   Pool<true, 2>              pool{"tcp connector failure test"};
   transport::SocketReadiness readiness{pool};

   auto bad_name = transport::TcpConnector::Connect(
     readiness, "256.256.256.256", UNUSED_HTTP_PORT, CONNECT_TIMEOUT
   );
   REQUIRE(ErrorOf(bad_name).Code() == transport::ErrorCode::DNS);

   std::uint16_t unused_port = 0;
   {
      auto const  listener = transport::SocketPlatform::Listen(0);
      sockaddr_in address{};
#ifdef _WIN32
      int length = sizeof(address);
#else
      socklen_t length = sizeof(address);
#endif
      REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
      unused_port = ntohs(address.sin_port);
      transport::SocketPlatform::Close(listener);
   }

   auto refused =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", unused_port, CONNECT_TIMEOUT);
   auto const error = ErrorOf(refused);
   bool const expected =
     error.Code() == transport::ErrorCode::CONNECT || error.Code() == transport::ErrorCode::TIMEOUT;
   REQUIRE(expected);

   auto refused_long =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", unused_port, LONG_CONNECT_TIMEOUT);
   auto const refused_error = ErrorOf(refused_long);
   bool const refused_ok    = refused_error.Code() == transport::ErrorCode::CONNECT
                              || refused_error.Code() == transport::ErrorCode::TIMEOUT;
   REQUIRE(refused_ok);

   auto const  listener = transport::SocketPlatform::Listen(0);
   sockaddr_in laddr{};
#ifdef _WIN32
   int llen = sizeof(laddr);
#else
   socklen_t llen = sizeof(laddr);
#endif
   REQUIRE(getsockname(listener, SockAddr(laddr), &llen) == 0);
   auto const success_port = ntohs(laddr.sin_port);
   auto       success =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", success_port, CONNECT_TIMEOUT);
   auto connected_handle = ValueOf(success);
   REQUIRE(transport::SocketPlatform::Valid(connected_handle));
   transport::SocketPlatform::Close(connected_handle);
   transport::SocketPlatform::Close(listener);
}

namespace {

class RejectingTlsEngine final : public transport::IClientTlsEngine {
public:
   Promise<transport::ClientTlsResult> Wrap(
     transport::ClientTlsParams,
     std::shared_ptr<transport::ITransport>,
     transport::Limits,
     transport::Timeouts
   ) noexcept(false) override {
      return Promise<transport::ClientTlsResult>::Reject<transport::TransportError>(
        transport::ErrorCode::TLS, "handshake refused"
      );
   }

   [[nodiscard]] bool Secured() const noexcept override { return true; }
};

}  // namespace

TEST_CASE("HttpClient cleans up when the TLS engine rejects", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto        server          = transport::Server::Create(config);
   auto const  running         = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>               pool{"http client rejecting tls test"};
   transport::SocketReadiness  readiness{pool};
   transport::HttpClientConfig tls_config{};
   tls_config.tls_ = std::make_shared<RejectingTlsEngine>();
   transport::HttpClient client{readiness, tls_config};
   auto url = transport::Url::Parse("https://127.0.0.1:" + std::to_string(server->Port()) + "/");
   auto request = client.Get(url);
   REQUIRE(ErrorOf(request).Code() == transport::ErrorCode::TLS);
   client.Stop();
}

TEST_CASE("HttpClient reports malformed responses from a raw server", "[client]") {
   Pool<true, 2>              pool{"http client raw server test"};
   transport::SocketReadiness readiness{pool};
   auto const                 listener = transport::SocketPlatform::Listen(0);
   sockaddr_in                address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
   auto const port = ntohs(address.sin_port);

   std::thread server_thread{[listener]() {
      transport::NativeSocket client = transport::SocketPlatform::INVALID;
      for (int i = 0; i < RAW_SERVER_ACCEPT_POLLS && client == transport::SocketPlatform::INVALID;
           ++i) {
         client = transport::SocketPlatform::Accept(listener);
         if (client == transport::SocketPlatform::INVALID) {
            std::this_thread::sleep_for(1ms);
         }
      }
      if (client != transport::SocketPlatform::INVALID) {
         // Accepted sockets are non-blocking: wait for readiness instead of assuming recv returns
         // the whole request at once, or the partial response can be sent and the socket closed
         // while the request is still unread - an RST that overtakes the response.
         transport::SocketPlatform                                platform{};
         std::array<transport::SocketPlatform::PollDescriptor, 1> descriptor{};
         auto const                                               wait_readable = [&] {
            descriptor.at(0).fd      = client;
            descriptor.at(0).events  = POLLIN;
            descriptor.at(0).revents = 0;
            static_cast<void>(platform.Poll(std::span{descriptor}, RAW_SERVER_POLL_TIMEOUT));
         };

         auto const                                deadline = std::chrono::steady_clock::now() + 5s;
         std::string                               request{};
         std::array<char, RAW_SERVER_BUFFER_BYTES> buffer{};
         while (request.find("\r\n\r\n") == std::string::npos
                && std::chrono::steady_clock::now() < deadline) {
            auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
            if (count > 0) {
               request.append(buffer.data(), static_cast<std::size_t>(count));
               continue;
            }

            if (
              count == 0
              || !transport::SocketPlatform::WouldBlock(transport::SocketPlatform::LastError())
            ) {
               break;
            }

            wait_readable();
         }

         auto const partial = std::string{"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc"};
         static_cast<void>(transport::SocketPlatform::Send(client, partial));
         // Half-close so the client observes the truncated body as a clean end of stream, then
         // wait for it to close before releasing the socket: closing while the peer is still
         // reading can turn the orderly FIN into an RST that overtakes the response.
#ifdef _WIN32
         using ShutdownFn                 = int (*)(SOCKET, int);
         ShutdownFn const shutdown_socket = &::shutdown;
         static_cast<void>(shutdown_socket(client, SD_SEND));
#else
         using ShutdownFn                 = int (*)(int, int);
         ShutdownFn const shutdown_socket = &::shutdown;
         static_cast<void>(shutdown_socket(client, SHUT_WR));
#endif
         while (std::chrono::steady_clock::now() < deadline) {
            auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
            if (count > 0) {
               continue;
            }

            if (
              count == 0
              || !transport::SocketPlatform::WouldBlock(transport::SocketPlatform::LastError())
            ) {
               break;
            }

            wait_readable();
         }
         transport::SocketPlatform::Close(client);
      }
      transport::SocketPlatform::Close(listener);
   }};

   // If an assertion below fails, unwind joins the server thread instead of calling std::terminate.
   struct JoinOnExit {
      std::thread* thread_;
      explicit JoinOnExit(std::thread& thread) noexcept
         : thread_{&thread} {}
      JoinOnExit(JoinOnExit const&)            = delete;
      JoinOnExit& operator=(JoinOnExit const&) = delete;
      JoinOnExit(JoinOnExit&&)                 = delete;
      JoinOnExit& operator=(JoinOnExit&&)      = delete;
      ~JoinOnExit() {
         if (thread_->joinable()) {
            thread_->join();
         }
      }
   } const join_on_exit{server_thread};

   transport::HttpClient client{readiness};
   auto url     = transport::Url::Parse("http://127.0.0.1:" + std::to_string(port) + "/broken");
   auto request = client.Get(url);
   auto error   = ErrorOf(request);
   REQUIRE(error.Code() == transport::ErrorCode::INVALID_HTTP);
   client.Stop();
   server_thread.join();
}

#if JSPRONET_HAS_HTTP2
TEST_CASE("HttpClient rethrows prior-knowledge HTTP/2 dial failures", "[http2]") {
   Pool<true, 2>              pool{"http client prior h2 failure test"};
   transport::SocketReadiness readiness{pool};
   std::uint16_t              unused_port = 0;
   {
      auto const  listener = transport::SocketPlatform::Listen(0);
      sockaddr_in address{};
#   ifdef _WIN32
      int length = sizeof(address);
#   else
      socklen_t length = sizeof(address);
#   endif
      REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
      unused_port = ntohs(address.sin_port);
      transport::SocketPlatform::Close(listener);
   }

   auto client_config                   = transport::HttpClientConfig{};
   client_config.prior_knowledge_http2_ = true;
   client_config.connect_timeout_       = HTTP2_CONNECT_TIMEOUT;
   transport::HttpClient client{readiness, client_config};

   auto       url = transport::Url::Parse("http://127.0.0.1:" + std::to_string(unused_port) + "/");
   auto       request = client.Get(url);
   auto const error   = ErrorOf(request);
   bool const expected =
     error.Code() == transport::ErrorCode::CONNECT || error.Code() == transport::ErrorCode::TIMEOUT;
   REQUIRE(expected);
   client.Stop();
}
#endif
