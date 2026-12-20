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

// Windows SDK headers must come before JSProNet headers: Cookie.h undefines their STRICT/NONE
// macros so the SameSite enumerators can use those names.
#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL
#   include <winsock2.h>
#   include <windows.h>
#   include <wincrypt.h>
#   include <atomic>
#   include <filesystem>
#   include <fstream>
#   include <type_traits>
#   include <vector>
#endif

#include <jspronet/client/HttpClient.h>
#include <jspronet/client/OpenSslClientTls.h>
#include <jspronet/client/SchannelClientTls.h>
#include <jspronet/client/Url.h>
#include <jspronet/client/WebSocketClient.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/http/Cookie.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/http/Query.h>
#include <jspronet/http/RequestStream.h>
#include <jspronet/http/Router.h>
#include <jspronet/server/OpenSslTls.h>
#include <jspronet/server/SchannelTls.h>
#include <jspronet/server/Server.h>
#include <jspronet/server/Session.h>

#include <promise/Pool.h>
#include <promise/promise.h>

#include <catch2/catch_test_macros.hpp>

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
#   include <openssl/evp.h>
#   include <openssl/pem.h>
#   include <openssl/x509.h>
#   include <openssl/x509v3.h>
#   include <atomic>
#   include <filesystem>
#   include <fstream>
#   include <type_traits>
#endif

#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#   include <process.h>
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <sys/time.h>
#   include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;

constexpr std::chrono::milliseconds DEFAULT_WAIT_BUDGET{5'000};
constexpr int                       RAW_SOCKET_TIMEOUT_MS  = 5000;
constexpr std::size_t               KIB                    = 1024;
constexpr std::size_t               RAW_CHUNK_BYTES        = 4096;
constexpr std::size_t               STREAM_BODY_LIMIT      = 512 * KIB;
constexpr std::size_t               UPLOAD_CHUNK_BYTES     = 7'000;
constexpr std::size_t               SMALL_STREAM_LIMIT     = 1000;
constexpr std::size_t               OVERSIZED_CHUNK_BYTES  = 2000;
constexpr std::int64_t              COOKIE_MAX_AGE_SECONDS = 3600;
constexpr std::chrono::milliseconds SESSION_TTL{60'000};
constexpr std::chrono::milliseconds SESSION_SLEEP{10};

/** @brief View a pointer as a pointer to another byte type without `reinterpret_cast`. */
template <typename T, typename U>
[[nodiscard]] T*
BytePtr(U* pointer) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(pointer);
   return std::bit_cast<T*>(raw);
}

/** @brief View a socket address as the generic `sockaddr` the socket API takes. */
template <typename ADDRESS>
[[nodiscard]] sockaddr*
SockAddr(ADDRESS& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

#if (defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS) \
  || (defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL)
using Clock = std::chrono::steady_clock;

template <typename T>
T
ValueOf(Promise<T>& promise, std::chrono::milliseconds budget = DEFAULT_WAIT_BUDGET) {
   auto const deadline = Clock::now() + budget;
   while (!promise.Done() && Clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(promise.Done());
   if (promise.Rejected()) {
      std::rethrow_exception(promise.Exception());
   }
   if constexpr (std::is_void_v<T>) {
      return;
   } else {
      return promise.Value();
   }
}

template <typename T>
transport::TransportError
ErrorOf(Promise<T>& promise, std::chrono::milliseconds budget = DEFAULT_WAIT_BUDGET) {
   auto const deadline = Clock::now() + budget;
   while (!promise.Done() && Clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(promise.Done());
   REQUIRE(promise.Rejected());
   try {
      std::rethrow_exception(promise.Exception());
   } catch (transport::TransportError const& error) {
      return error;
   }
}
#endif

void
SetSocketTimeout(transport::NativeSocket socket, int milliseconds) {
#ifdef _WIN32
   auto const timeout = static_cast<DWORD>(milliseconds);
   setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, BytePtr<char const>(&timeout), sizeof(timeout));
#else
   constexpr std::int64_t MILLIS_PER_SECOND = 1000;
   constexpr std::int64_t MICROS_PER_MILLI  = 1000;
   auto const             millis            = static_cast<std::int64_t>(milliseconds);
   timeval                timeout{};
   timeout.tv_sec = static_cast<decltype(timeout.tv_sec)>(millis / MILLIS_PER_SECOND);
   timeout.tv_usec =
     static_cast<decltype(timeout.tv_usec)>((millis % MILLIS_PER_SECOND) * MICROS_PER_MILLI);
   setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif
}

/** @brief Minimal blocking HTTP client used to exercise server routes directly. */
class RawConnection {
public:
   explicit RawConnection(std::uint16_t port) {
      Open(AF_INET);
      sockaddr_in address{};
      address.sin_family      = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(port);
      if (connect(socket_, SockAddr(address), sizeof(address)) != 0) {
         throw std::runtime_error("connect() failed");
      }
   }

   /** @brief Connect to an IPv6 loopback or literal address. */
   RawConnection(std::string_view literal, std::uint16_t port) {
      Open(AF_INET6);
      sockaddr_in6 address{};
      address.sin6_family = AF_INET6;
      address.sin6_port   = htons(port);
      auto const text     = std::string{literal};
      REQUIRE(inet_pton(AF_INET6, text.c_str(), &address.sin6_addr) == 1);
      if (connect(socket_, SockAddr(address), sizeof(address)) != 0) {
         throw std::runtime_error("connect() failed");
      }
   }

   ~RawConnection() {
      if (transport::SocketPlatform::Valid(socket_)) {
         transport::SocketPlatform::Close(socket_);
      }
   }

   RawConnection(RawConnection const&)            = delete;
   RawConnection& operator=(RawConnection const&) = delete;
   RawConnection(RawConnection&&)                 = delete;
   RawConnection& operator=(RawConnection&&)      = delete;

   void Send(std::string_view data) {
      while (!data.empty()) {
         auto const sent = send(socket_, data.data(), static_cast<int>(data.size()), 0);
         REQUIRE(sent > 0);
         data.remove_prefix(static_cast<std::size_t>(sent));
      }
   }

   std::string ReadRawUntil(std::string_view marker) {
      for (;;) {
         auto const found = buffer_.find(marker);
         if (found != std::string::npos) {
            auto const end = found + marker.size();
            auto       out = buffer_.substr(0, end);
            buffer_.erase(0, end);
            return out;
         }
         Fill();
      }
   }

   std::string ReadResponse() {
      for (;;) {
         auto const header_end = buffer_.find("\r\n\r\n");
         if (header_end != std::string::npos) {
            auto const head  = std::string_view{buffer_}.substr(0, header_end);
            auto const lower = Lower(head);
            auto const cl    = lower.find("content-length:");
            if (cl != std::string::npos) {
               auto const line_end = lower.find("\r\n", cl);
               auto const value    = std::string_view{lower}.substr(
                 cl + std::string_view{"content-length:"}.size(),
                 line_end - cl - std::string_view{"content-length:"}.size()
               );
               auto const length = static_cast<std::size_t>(std::stoull(std::string{Trim(value)}));
               auto const total  = header_end + 4 + length;
               if (buffer_.size() >= total) {
                  auto out = buffer_.substr(0, total);
                  buffer_.erase(0, total);
                  return out;
               }
            } else if (
              head.find(" 204 ") != std::string_view::npos
              || head.find(" 304 ") != std::string_view::npos
            ) {
               auto out = buffer_.substr(0, header_end + 4);
               buffer_.erase(0, header_end + 4);
               return out;
            }
         }
         Fill();
      }
   }

private:
   static std::string Lower(std::string_view value) {
      std::string out{value};
      for (char& character : out) {
         if (character >= 'A' && character <= 'Z') {
            character = static_cast<char>(character + ('a' - 'A'));
         }
      }
      return out;
   }

   static std::string_view Trim(std::string_view value) {
      while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
         value.remove_prefix(1);
      }
      while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
         value.remove_suffix(1);
      }
      return value;
   }

   void Open(int family) {
      auto const raw = ::socket(family, SOCK_STREAM, IPPROTO_TCP);
      if (raw == transport::SocketPlatform::INVALID) {
         throw std::runtime_error("socket() failed");
      }

      socket_ = raw;
      SetSocketTimeout(socket_, RAW_SOCKET_TIMEOUT_MS);
   }

   void Fill() {
      std::array<char, RAW_CHUNK_BYTES> chunk{};
      auto const count = recv(socket_, chunk.data(), static_cast<int>(chunk.size()), 0);
      REQUIRE(count > 0);
      buffer_.append(chunk.data(), static_cast<std::size_t>(count));
   }

   transport::NativeSocket socket_{transport::SocketPlatform::INVALID};
   std::string             buffer_{};
};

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

std::string
HeaderValue(std::string_view response, std::string_view name) {
   std::string lower{response};
   for (char& character : lower) {
      if (character >= 'A' && character <= 'Z') {
         character = static_cast<char>(character + ('a' - 'A'));
      }
   }
   std::string needle{name};
   for (char& character : needle) {
      if (character >= 'A' && character <= 'Z') {
         character = static_cast<char>(character + ('a' - 'A'));
      }
   }
   auto const position = lower.find(needle + ": ");
   if (position == std::string::npos) {
      return {};
   }
   auto const start = position + needle.size() + 2;
   auto const end   = lower.find("\r\n", start);
   return std::string{response.substr(start, end - start)};
}

std::string
ResponseBody(std::string_view response) {
   auto const position = response.find("\r\n\r\n");
   if (position == std::string_view::npos) {
      return {};
   }
   return std::string{response.substr(position + 4)};
}

}  // namespace

TEST_CASE("Query strings decode names, values and separators", "[features][query]") {
   REQUIRE(transport::PercentDecode("hello%20world", false) == "hello world");
   REQUIRE(transport::PercentDecode("a+b%2Bc", true) == "a b+c");
   REQUIRE(transport::PercentDecode("a+b%2Bc", false) == "a+b+c");
   REQUIRE(transport::PercentDecode("%zz%2", false) == "%zz%2");

   auto const params = transport::ParseQuery("/search?q=hello+world&lang=en%2DUS&flag&x=1&x=2");
   REQUIRE(params.size() == 5);
   REQUIRE(params.at(0).first == "q");
   REQUIRE(params.at(0).second == "hello world");
   REQUIRE(params.at(1).first == "lang");
   REQUIRE(params.at(1).second == "en-US");
   REQUIRE(params.at(2).first == "flag");
   REQUIRE(params.at(2).second.empty());
   REQUIRE(params.at(3).second == "1");
   REQUIRE(params.at(4).second == "2");

   REQUIRE(transport::QueryValue("/search?q=hello+world", "q") == "hello world");
   REQUIRE_FALSE(transport::QueryValue("/search?q=hello", "missing").has_value());
   REQUIRE(transport::ParseQuery("/path?").empty());
   REQUIRE(transport::ParseQuery("a=1&&b=2").size() == 2);
}

TEST_CASE("Router matches literals, parameters, wildcards and methods", "[features][router]") {
   transport::Router router;
   router.Get("/health", [](auto const&, auto const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "healthy");
   });
   router.Get("/users/:id", [](auto const&, auto const& params) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "user:" + std::string{*params.Get("id")}
      );
   });
   router.Post("/users/:id", [](auto const&, auto const& params) {
      return transport::HttpResponse::Text(
        transport::Status::CREATED, "created:" + std::string{*params.Get("id")}
      );
   });
   router.Get("/files/*", [](auto const&, auto const& params) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "file:" + std::string{*params.Get("*")}
      );
   });
   router.NotFound(transport::HttpResponse::Text(transport::Status::NOT_FOUND, "nothing here"));

   auto const health = router.Match(transport::Method::GET, "/health?verbose=1");
   REQUIRE(health.status_ == transport::Status::OK);
   REQUIRE(health.params_.Empty());

   auto const user = router.Match(transport::Method::GET, "/users/jane%20doe");
   REQUIRE(user.status_ == transport::Status::OK);
   REQUIRE(user.params_.Get("id") == "jane doe");

   auto const created = router.Match(transport::Method::POST, "/users/42");
   REQUIRE(created.status_ == transport::Status::OK);

   auto const wrong_method = router.Match(transport::Method::PUT, "/users/42");
   REQUIRE(wrong_method.status_ == transport::Status::METHOD_NOT_ALLOWED);
   REQUIRE(wrong_method.allowed_methods_.size() == 2);

   auto const head = router.Match(transport::Method::HEAD, "/health");
   REQUIRE(head.status_ == transport::Status::OK);

   auto const file = router.Match(transport::Method::GET, "/files/a/b/c.txt");
   REQUIRE(file.status_ == transport::Status::OK);
   REQUIRE(file.params_.Get("*") == "a/b/c.txt");

   auto const missing = router.Match(transport::Method::GET, "/unknown");
   REQUIRE(missing.status_ == transport::Status::NOT_FOUND);

   REQUIRE_THROWS_AS(
     router.Get(
       "no-slash",
       [](auto const&, auto const&) {
          return transport::HttpResponse::Text(transport::Status::OK, "");
       }
     ),
     std::invalid_argument
   );
   REQUIRE_THROWS_AS(
     router.Get(
       "/users/:",
       [](auto const&, auto const&) {
          return transport::HttpResponse::Text(transport::Status::OK, "");
       }
     ),
     std::invalid_argument
   );
   REQUIRE_THROWS_AS(
     router.Get(
       "/a/*/b",
       [](auto const&, auto const&) {
          return transport::HttpResponse::Text(transport::Status::OK, "");
       }
     ),
     std::invalid_argument
   );
}

TEST_CASE("A server dispatches routed requests and parses the query", "[features][router]") {
   transport::Router router;
   router.Get(
     "/items/:id",
     [](transport::Server::Request const& request, transport::RouteParams const& params) {
        auto const query = request.Query("fields").value_or("none");
        return transport::HttpResponse::Text(
          transport::Status::OK, std::string{*params.Get("id")} + "|" + query
        );
     }
   );
   router.NotFound(transport::HttpResponse::Text(transport::Status::NOT_FOUND, "nothing here"));

   transport::ServerConfig config{};
   config.port_ = 0;
   auto server  = transport::Server::Create(config);
   server->OnRequest(router.Handler());
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection connection{server->Port()};
   connection.Send(
     "GET /items/7?fields=name%2Csize HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
   );
   auto const ok = connection.ReadResponse();
   REQUIRE(ok.starts_with("HTTP/1.1 200 OK"));
   REQUIRE(ResponseBody(ok) == "7|name,size");

   RawConnection second{server->Port()};
   second.Send("POST /items/7 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   auto const refused = second.ReadResponse();
   REQUIRE(refused.starts_with("HTTP/1.1 405 Method Not Allowed"));
   REQUIRE(HeaderValue(refused, "allow") == "GET");

   RawConnection third{server->Port()};
   third.Send("GET /missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   auto const missing = third.ReadResponse();
   REQUIRE(missing.starts_with("HTTP/1.1 404 Not Found"));
   REQUIRE(ResponseBody(missing) == "nothing here");
}

TEST_CASE("Cookies serialize attributes and parse request headers", "[features][cookie]") {
   transport::Cookie cookie{};
   cookie.name_      = "session";
   cookie.value_     = "abc123";
   cookie.path_      = "/app";
   cookie.domain_    = "example.com";
   cookie.max_age_   = COOKIE_MAX_AGE_SECONDS;
   cookie.secure_    = true;
   cookie.http_only_ = true;
   cookie.same_site_ = transport::SameSite::LAX;
   REQUIRE(
     cookie.Serialize()
     == "session=abc123; Path=/app; Domain=example.com; Max-Age=3600; Secure; HttpOnly; "
        "SameSite=Lax"
   );

   transport::Cookie bad = cookie;
   bad.value_            = "x; evil=1";
   REQUIRE_THROWS_AS(bad.Serialize(), std::invalid_argument);
   bad       = cookie;
   bad.name_ = "bad name";
   REQUIRE_THROWS_AS(bad.Serialize(), std::invalid_argument);

   auto const parsed = transport::ParseCookies(R"Cookie(a=1; b="two"; ; c = spaced )Cookie");
   REQUIRE(parsed.size() == 3);
   REQUIRE(parsed.at(0).name_ == "a");
   REQUIRE(parsed.at(0).value_ == "1");
   REQUIRE(parsed.at(1).name_ == "b");
   REQUIRE(parsed.at(1).value_ == "two");
   REQUIRE(parsed.at(2).name_ == "c");
   REQUIRE(parsed.at(2).value_ == "spaced");

   REQUIRE(transport::FindCookie("a=1; b=two", "b") == "two");
   REQUIRE_FALSE(transport::FindCookie("a=1", "b").has_value());

   auto response = transport::HttpResponse::Text(transport::Status::OK, "ok");
   response.AddCookie(transport::Cookie{.name_ = "a", .value_ = "1", .path_ = "/"});
   response.AddCookie(
     transport::Cookie{
       .name_ = "b", .value_ = "2", .http_only_ = true, .same_site_ = transport::SameSite::STRICT
     }
   );
   auto const serialized = response.Serialize();
   REQUIRE(serialized.find("Set-Cookie: a=1; Path=/\r\n") != std::string::npos);
   REQUIRE(serialized.find("Set-Cookie: b=2; HttpOnly; SameSite=Strict\r\n") != std::string::npos);
}

TEST_CASE(
  "SessionStore issues random identifiers, persists data and expires sessions",
  "[features][session]"
) {
   transport::SessionConfig config{};
   config.cookie_name_ = "sid";
   config.ttl_         = SESSION_TTL;
   transport::SessionStore store{config};

   auto first_response = transport::HttpResponse::Text(transport::Status::OK, "ok");
   auto session        = store.Open("", first_response);
   REQUIRE(session != nullptr);
   REQUIRE(session->Id().size() == 43);
   for (char const character : session->Id()) {
      bool const valid =
        (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
        || (character >= '0' && character <= '9') || character == '-' || character == '_';
      REQUIRE(valid);
   }

   auto const set_cookie = HeaderValue(first_response.Serialize(), "set-cookie");
   REQUIRE(set_cookie.starts_with("sid=" + session->Id() + ";"));
   REQUIRE(set_cookie.find("Path=/") != std::string::npos);
   REQUIRE(set_cookie.find("HttpOnly") != std::string::npos);
   REQUIRE(set_cookie.find("SameSite=Lax") != std::string::npos);
   REQUIRE(set_cookie.find("Max-Age=60") != std::string::npos);

   session->Set("user", "alice");
   session->Set("role", "admin");
   store.Save(*session);
   REQUIRE(store.Count() == 1);

   std::string const cookie_header = "sid=" + session->Id();
   auto const        found         = store.Find(cookie_header);
   REQUIRE(found != nullptr);
   REQUIRE(found->Get("user") == "alice");
   REQUIRE(found->Get("role") == "admin");

   auto second_response = transport::HttpResponse::Text(transport::Status::OK, "ok");
   auto reopened        = store.Open(cookie_header, second_response);
   REQUIRE(reopened->Id() == session->Id());
   REQUIRE(reopened->Get("user") == "alice");
   REQUIRE(HeaderValue(second_response.Serialize(), "set-cookie").empty());

   auto unknown_response = transport::HttpResponse::Text(transport::Status::OK, "ok");
   auto other            = store.Open("sid=not-a-real-identifier", unknown_response);
   REQUIRE(other->Id() != session->Id());
   REQUIRE(store.Count() == 2);

   auto destroy_response = transport::HttpResponse::Text(transport::Status::OK, "ok");
   store.Destroy(cookie_header, destroy_response);
   REQUIRE(store.Find(cookie_header) == nullptr);
   REQUIRE(
     HeaderValue(destroy_response.Serialize(), "set-cookie").find("Max-Age=0") != std::string::npos
   );
   REQUIRE(store.Count() == 1);

   transport::SessionConfig short_config{};
   short_config.ttl_ = 1ms;
   transport::SessionStore short_store{short_config};
   auto short_response = transport::HttpResponse::Text(transport::Status::OK, "ok");
   auto fleeting       = short_store.Open("", short_response);
   REQUIRE(short_store.Count() == 1);
   std::this_thread::sleep_for(SESSION_SLEEP);
   REQUIRE(short_store.Count() == 0);
   short_store.PurgeExpired();
   REQUIRE(short_store.Count() == 0);
}

TEST_CASE("A server issues and reads sessions through cookies", "[features][session]") {
   transport::SessionConfig config{};
   config.cookie_name_ = "sid";
   transport::SessionStore store{config};

   transport::ServerConfig server_config{};
   server_config.port_ = 0;
   auto server         = transport::Server::Create(server_config);
   server->OnRequest([&store](transport::Server::Request const& request) {
      auto response = transport::HttpResponse::Text(transport::Status::OK, "");
      auto session  = store.Open(
        request.Header(transport::Header::COOKIE).value_or(std::string_view{}), response
      );
      if (request.Path() == "/login") {
         session->Set("user", "alice");
         store.Save(*session);
         response.body_ = "logged in";
      } else {
         response.body_ = session->Get("user").value_or("anonymous");
      }
      return response;
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection connection{server->Port()};
   connection.Send("GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   auto const login  = connection.ReadResponse();
   auto const cookie = HeaderValue(login, "set-cookie");
   auto const sep    = cookie.find(';');
   auto const first  = cookie.substr(0, sep);

   RawConnection second{server->Port()};
   second.Send(
     "GET /me HTTP/1.1\r\nHost: localhost\r\nCookie: " + first + "\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(ResponseBody(second.ReadResponse()) == "alice");

   RawConnection anonymous_user{server->Port()};
   anonymous_user.Send("GET /me HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(ResponseBody(anonymous_user.ReadResponse()) == "anonymous");
}

TEST_CASE(
  "Streaming handlers read fixed and chunked bodies incrementally",
  "[features][streaming]"
) {
   transport::ServerConfig config{};
   config.port_               = 0;
   config.limits_.body_bytes_ = STREAM_BODY_LIMIT;
   auto server                = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request, transport::RequestStream& body) {
      return Promise<transport::HttpResponse>{
        [&body, path = std::string{request.Path()}]() -> Promise<transport::HttpResponse> {
           std::string all{};
           std::size_t chunks = 0;
           while (auto chunk = co_await body.Read()) {
              all.append(*chunk);
              ++chunks;
           }
           co_return transport::HttpResponse::Text(
             transport::Status::OK,
             path + "|" + std::to_string(all.size()) + "|" + std::to_string(chunks) + "|" + all
           );
        }
      };
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   std::string const payload(40'000, 'x');
   RawConnection     first{server->Port()};
   first.Send(
     "POST /upload HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: "
     + std::to_string(payload.size()) + "\r\n\r\n"
   );
   for (std::size_t offset = 0; offset < payload.size(); offset += UPLOAD_CHUNK_BYTES) {
      first.Send(std::string_view{payload}.substr(offset, UPLOAD_CHUNK_BYTES));
   }
   auto const fixed = first.ReadResponse();
   REQUIRE(fixed.starts_with("HTTP/1.1 200 OK"));
   auto const fixed_body = ResponseBody(fixed);
   REQUIRE(fixed_body.starts_with("/upload|40000|"));
   REQUIRE(fixed_body.ends_with("|" + payload));

   RawConnection chunked{server->Port()};
   chunked.Send(
     "POST /chunked HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
     "Transfer-Encoding: chunked\r\n\r\n"
     "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
   );
   auto const chunked_response = chunked.ReadResponse();
   auto const chunked_body     = ResponseBody(chunked_response);
   REQUIRE(chunked_body.starts_with("/chunked|11|"));
   REQUIRE(chunked_body.ends_with("|hello world"));
}

TEST_CASE(
  "Streaming handlers answer Expect, close early responses and enforce limits",
  "[features][streaming]"
) {
   transport::ServerConfig config{};
   config.port_               = 0;
   config.limits_.body_bytes_ = SMALL_STREAM_LIMIT;
   auto server                = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request, transport::RequestStream& body) {
      if (request.Path() == "/early") {
         return Promise<transport::HttpResponse>::Resolve(
           transport::HttpResponse::Text(transport::Status::OK, "early")
         );
      }
      return Promise<transport::HttpResponse>{
        [&body, path = std::string{request.Path()}]() -> Promise<transport::HttpResponse> {
           try {
              auto const all = co_await body.ReadAll();
              co_return transport::HttpResponse::Text(transport::Status::OK, path + "|" + all);
           } catch (transport::TransportError const& error) {
              if (error.Code() != transport::ErrorCode::TOO_LARGE) {
                 throw;
              }
              co_return transport::HttpResponse::Text(
                transport::Status::CONTENT_TOO_LARGE, "too big"
              );
           }
        }
      };
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection expect{server->Port()};
   expect.Send(
     "POST /upload HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
     "Expect: 100-continue\r\nContent-Length: 5\r\n\r\n"
   );
   auto const interim = expect.ReadRawUntil("\r\n\r\n");
   REQUIRE(interim == "HTTP/1.1 100 Continue\r\n\r\n");
   expect.Send("hello");
   REQUIRE(ResponseBody(expect.ReadResponse()) == "/upload|hello");

   RawConnection early{server->Port()};
   early.Send("POST /early HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n");
   auto const early_response = early.ReadResponse();
   REQUIRE(ResponseBody(early_response) == "early");
   REQUIRE(HeaderValue(early_response, "connection") == "close");

   RawConnection oversized{server->Port()};
   oversized.Send(
     "POST /upload HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
     "Transfer-Encoding: chunked\r\n\r\n"
     "7d0\r\n"
   );
   oversized.Send(std::string(OVERSIZED_CHUNK_BYTES, 'y') + "\r\n0\r\n\r\n");
   auto const too_large = oversized.ReadResponse();
   REQUIRE(too_large.starts_with("HTTP/1.1 413"));
}

TEST_CASE("Streaming handlers keep connections alive across requests", "[features][streaming]") {
   transport::ServerConfig config{};
   config.port_ = 0;
   auto server  = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&, transport::RequestStream& body) {
      return Promise<transport::HttpResponse>{[&body]() -> Promise<transport::HttpResponse> {
         auto const all = co_await body.ReadAll();
         co_return transport::HttpResponse::Text(transport::Status::OK, "got:" + all);
      }};
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection connection{server->Port()};
   connection.Send("POST /one HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc");
   REQUIRE(ResponseBody(connection.ReadResponse()) == "got:abc");
   connection.Send(
     "POST /two HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\ndef"
   );
   REQUIRE(ResponseBody(connection.ReadResponse()) == "got:def");
}

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
namespace {

/** @brief Identifier of the running test process, so parallel ctest shards do not share files. */
[[nodiscard]] int
ProcessId() noexcept {
#   ifdef _WIN32
   return _getpid();
#   else
   return static_cast<int>(getpid());
#   endif
}

/** @brief Process-wide counter keeping each test's temporary certificate names distinct. */
std::atomic<int>&
CertificateCounter() noexcept {
   static std::shared_ptr<std::atomic<int>> const COUNTER = std::make_shared<std::atomic<int>>(0);
   return *COUNTER;
}

struct TestCertificate {
   std::filesystem::path certificate_{};
   std::filesystem::path private_key_{};

   TestCertificate() {
      auto const directory = std::filesystem::temp_directory_path();
      auto const base      = "jspronet-test-" + std::to_string(ProcessId()) + "-"
                             + std::to_string(CertificateCounter().fetch_add(1));
      certificate_         = directory / (base + ".crt");
      private_key_         = directory / (base + ".key");

      EVP_PKEY* key = EVP_RSA_gen(2048);
      REQUIRE(key != nullptr);
      X509* cert = X509_new();
      REQUIRE(cert != nullptr);

      X509_set_version(cert, 2);
      ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
      constexpr long NOT_BEFORE_OFFSET_SECONDS = -3600;
      constexpr long SECONDS_PER_DAY           = 86'400L;
      constexpr long LIFETIME_DAYS             = 365;
      X509_gmtime_adj(X509_getm_notBefore(cert), NOT_BEFORE_OFFSET_SECONDS);
      X509_gmtime_adj(X509_getm_notAfter(cert), SECONDS_PER_DAY * LIFETIME_DAYS);
      X509_set_pubkey(cert, key);
      X509_NAME* name = X509_get_subject_name(cert);
      REQUIRE(
        X509_NAME_add_entry_by_txt(
          name,
          "CN",
          MBSTRING_ASC,
          BytePtr<unsigned char const>(static_cast<char const*>("localhost")),
          -1,
          -1,
          0
        )
        == 1
      );
      X509_set_issuer_name(cert, name);

      X509V3_CTX context{};
      X509V3_set_ctx_nodb(&context);
      X509V3_set_ctx(&context, cert, cert, nullptr, nullptr, 0);
      auto const add_extension = [&](int nid, char const* value) {
         X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, &context, nid, value);
         REQUIRE(extension != nullptr);
         REQUIRE(X509_add_ext(cert, extension, -1) == 1);
         X509_EXTENSION_free(extension);
      };
      add_extension(NID_basic_constraints, "critical,CA:TRUE");
      add_extension(NID_key_usage, "critical,digitalSignature,keyEncipherment,keyCertSign");
      add_extension(NID_ext_key_usage, "serverAuth");
      add_extension(NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");

      REQUIRE(X509_sign(cert, key, EVP_sha256()) > 0);

      BIO* cert_bio = BIO_new_file(certificate_.string().c_str(), "wb");
      REQUIRE(cert_bio != nullptr);
      REQUIRE(PEM_write_bio_X509(cert_bio, cert) == 1);
      REQUIRE(BIO_flush(cert_bio) == 1);
      BIO_free(cert_bio);

      BIO* key_bio = BIO_new_file(private_key_.string().c_str(), "wb");
      REQUIRE(key_bio != nullptr);
      REQUIRE(PEM_write_bio_PrivateKey(key_bio, key, nullptr, nullptr, 0, nullptr, nullptr) == 1);
      REQUIRE(BIO_flush(key_bio) == 1);
      BIO_free(key_bio);

      X509_free(cert);
      EVP_PKEY_free(key);
   }

   TestCertificate(TestCertificate const&)            = delete;
   TestCertificate& operator=(TestCertificate const&) = delete;
   TestCertificate(TestCertificate&&)                 = delete;
   TestCertificate& operator=(TestCertificate&&)      = delete;

   ~TestCertificate() {
      std::error_code error{};
      std::filesystem::remove(certificate_, error);
      std::filesystem::remove(private_key_, error);
   }
};

}  // namespace

TEST_CASE("OpenSSL TLS engines secure HTTPS and WSS connections", "[features][tls]") {
   TestCertificate certificate{};

   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   config.tls_                 = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = certificate.certificate_.string(),
       .private_key_file_       = certificate.private_key_.string(),
     }
   );
   REQUIRE(config.tls_);
   REQUIRE(config.tls_->Secured());

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "secure " + std::string{request.Path()}
      );
   });
   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        return Promise<void>{[raw = request.Raw(), socket]() -> Promise<void> {
           auto stream = co_await transport::WebSocketStream::Accept(socket, raw);
           while (auto message = co_await stream->Read()) {
              co_await stream->WriteText(*message);
           }
        }};
     }
   );
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"tls feature client"};
   transport::SocketReadiness readiness{pool};

   transport::HttpClientConfig client_config{};
   client_config.tls_ = transport::MakeOpenSslClientTlsEngine(
     transport::OpenSslClientConfig{.ca_file_ = certificate.certificate_.string()}
   );
   client_config.enable_http2_ = false;
   transport::HttpClient client{readiness, client_config};
   auto                  get = client.Get(
     transport::Url::Parse("https://localhost:" + std::to_string(server->Port()) + "/secret")
   );
   auto const response = ValueOf(get);
   REQUIRE(response.status_code_ == 200);
   REQUIRE(response.body_ == "secure /secret");
   REQUIRE(response.protocol_ == "http/1.1");

   transport::HttpClientConfig untrusted_config{};
   untrusted_config.tls_ = transport::MakeOpenSslClientTlsEngine(transport::OpenSslClientConfig{});
   untrusted_config.enable_http2_ = false;
   transport::HttpClient untrusted_client{readiness, untrusted_config};
   auto                  untrusted = untrusted_client.Get(
     transport::Url::Parse("https://localhost:" + std::to_string(server->Port()) + "/secret")
   );
   REQUIRE(ErrorOf(untrusted).Code() == transport::ErrorCode::TLS);

   transport::WebSocketClientOptions ws_options{};
   ws_options.tls_ = transport::MakeOpenSslClientTlsEngine(
     transport::OpenSslClientConfig{.ca_file_ = certificate.certificate_.string()}
   );
   auto connecting = transport::WebSocketClient::Connect(
     readiness,
     transport::Url::Parse("wss://localhost:" + std::to_string(server->Port()) + "/echo"),
     ws_options
   );
   auto stream = ValueOf(connecting);
   auto write  = stream->WriteText("hello over tls");
   static_cast<void>(ValueOf(write));
   auto read = stream->Read();
   auto echo = ValueOf(read);
   REQUIRE(echo.has_value());
   REQUIRE(echo.value_or(std::string{}) == "hello over tls");

   client.Stop();
   untrusted_client.Stop();
   stream->Stop();
}
#endif

#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL
namespace {

/** @brief Identifier of the running test process, so parallel ctest shards do not share files. */
[[nodiscard]] int
ProcessId() noexcept {
#   ifdef _WIN32
   return _getpid();
#   else
   return static_cast<int>(getpid());
#   endif
}

constexpr char const* SCHANNEL_TEST_CERTIFICATE = R"TESTCERT(-----BEGIN CERTIFICATE-----
MIIDTjCCAjagAwIBAgIUHGNMgSnu69SBBDblarR2hIroB0kwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxODIzMDUwNFoYDzIxMjYx
MTI0MjMwNTA0WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQClfJv9d0DHVzysHd1/5FIyO0Cjy9l+Xi1P7cTuAS8C
Q6uC2BANVVQbKKTlXqgCOOXkYn2JBOPOw/Pk/skAKXWQbWaOX2YNr5F4qchLHrKP
LHHPbzj8MoMbHHDMmituHSyqZjDCcCPBxplggpl9LZY3lIgf8/iXoHYYA6qXsowx
dUhxLHFYAI/WwcdsoXdLiJmKadaoKKVWLJvUeaXtqv4cY1LojVlNwlu2POBh51P5
AaEMWkBJE9eSiz0UwdJ1LrMAl5zvpcMonVaDOJgwcviCBNh7K+FdQMis26Lrv6J8
S4CB5FRSZY4r1tuz86AOeUrJiH8gh5AJ7WBgfka1DZDdAgMBAAGjgZUwgZIwHQYD
VR0OBBYEFLqh2017lmzDZTuV72EW5smeCaotMB8GA1UdIwQYMBaAFLqh2017lmzD
ZTuV72EW5smeCaotMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAPBgNVHRMB
Af8EBTADAQH/MA4GA1UdDwEB/wQEAwICpDATBgNVHSUEDDAKBggrBgEFBQcDATAN
BgkqhkiG9w0BAQsFAAOCAQEAeoLeNCxcBWOqzX9m1g+1IA7oZOhgowpGeQy/kUEV
40+yPr+uwUI5HU9Hqy7BwJkKLAvlQNVxQqN1ktNa+hvezugNqZwj3Zrf4Cxyp3hz
XEIkBZrFrqWzgEuVfDfFopIrp7342y1wKzlSRfihM+kZli3yqqYPilhg6aw9O0/h
wK9u3BvPrWfSoWWT/mpxGE1BP38sxK3aGEcu/6+APwPRYtmzL5VW0P1ysIcI0ymN
hFKUkR/zuQxXRtCGlpCEEIx4kQu/8RAkCwMvnl9A/qCeYQxrNdXhkHvzaFt16SC6
WF8Als6sCYVq/7I+wHyBqjjjL1bHJ0AjZ5Ws9XUGbwWE4g==
-----END CERTIFICATE-----
)TESTCERT";

constexpr char const* SCHANNEL_TEST_PFX_BASE64 =
  R"TESTPFX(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)TESTPFX";

struct SchannelTestFiles {
   std::filesystem::path pfx_{};
   std::filesystem::path ca_{};

   SchannelTestFiles() {
      auto const dir  = std::filesystem::temp_directory_path();
      auto const base = "jspronet-schannel-test-" + std::to_string(ProcessId()) + "-"
                        + std::to_string(Counter().fetch_add(1));
      pfx_            = dir / (base + ".pfx");
      ca_             = dir / (base + ".crt");

      {
         std::ofstream ca_file{ca_, std::ios::binary};
         REQUIRE(ca_file.good());
         ca_file << SCHANNEL_TEST_CERTIFICATE;
      }

      std::string base64{SCHANNEL_TEST_PFX_BASE64};
      DWORD       size = 0;
      REQUIRE(
        CryptStringToBinaryA(
          base64.c_str(),
          static_cast<DWORD>(base64.size()),
          CRYPT_STRING_BASE64,
          nullptr,
          &size,
          nullptr,
          nullptr
        )
        != FALSE
      );
      std::vector<BYTE> bytes(size);
      REQUIRE(
        CryptStringToBinaryA(
          base64.c_str(),
          static_cast<DWORD>(base64.size()),
          CRYPT_STRING_BASE64,
          bytes.data(),
          &size,
          nullptr,
          nullptr
        )
        != FALSE
      );
      std::ofstream pfx_file{pfx_, std::ios::binary};
      REQUIRE(pfx_file.good());
      pfx_file.write(BytePtr<char const>(bytes.data()), static_cast<std::streamsize>(size));
   }

   SchannelTestFiles(SchannelTestFiles const&)            = delete;
   SchannelTestFiles& operator=(SchannelTestFiles const&) = delete;
   SchannelTestFiles(SchannelTestFiles&&)                 = delete;
   SchannelTestFiles& operator=(SchannelTestFiles&&)      = delete;

   ~SchannelTestFiles() {
      std::error_code error{};
      std::filesystem::remove(pfx_, error);
      std::filesystem::remove(ca_, error);
   }

private:
   /** @brief Process-wide counter keeping each test's temporary file names distinct. */
   static std::atomic<int>& Counter() noexcept {
      static std::shared_ptr<std::atomic<int>> const COUNTER =
        std::make_shared<std::atomic<int>>(0);
      return *COUNTER;
   }
};

}  // namespace

TEST_CASE("Schannel TLS engines secure HTTPS and WSS connections", "[features][tls][schannel]") {
   SchannelTestFiles files{};

   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   config.tls_                 = transport::MakeSchannelTlsEngine(
     transport::SchannelServerConfig{
       .pfx_file_     = files.pfx_.string(),
       .pfx_password_ = "jspronet",
     }
   );
   REQUIRE(config.tls_);
   REQUIRE(config.tls_->Secured());

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "secure " + std::string{request.Path()}
      );
   });
   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        return Promise<void>{[raw = request.Raw(), socket]() -> Promise<void> {
           auto stream = co_await transport::WebSocketStream::Accept(socket, raw);
           while (auto message = co_await stream->Read()) {
              co_await stream->WriteText(*message);
           }
        }};
     }
   );
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"schannel feature client"};
   transport::SocketReadiness readiness{pool};

   transport::HttpClientConfig client_config{};
   client_config.tls_ = transport::MakeSchannelClientTlsEngine(
     transport::SchannelClientConfig{.ca_file_ = files.ca_.string()}
   );
   client_config.enable_http2_ = false;
   transport::HttpClient client{readiness, client_config};
   auto                  get = client.Get(
     transport::Url::Parse("https://localhost:" + std::to_string(server->Port()) + "/secret")
   );
   auto const response = ValueOf(get);
   REQUIRE(response.status_code_ == 200);
   REQUIRE(response.body_ == "secure /secret");
   REQUIRE(response.protocol_ == "http/1.1");

   transport::HttpClientConfig untrusted_config{};
   untrusted_config.tls_ =
     transport::MakeSchannelClientTlsEngine(transport::SchannelClientConfig{});
   untrusted_config.enable_http2_ = false;
   transport::HttpClient untrusted_client{readiness, untrusted_config};
   auto                  untrusted = untrusted_client.Get(
     transport::Url::Parse("https://localhost:" + std::to_string(server->Port()) + "/secret")
   );
   REQUIRE(ErrorOf(untrusted).Code() == transport::ErrorCode::TLS);

   transport::WebSocketClientOptions ws_options{};
   ws_options.tls_ = transport::MakeSchannelClientTlsEngine(
     transport::SchannelClientConfig{.ca_file_ = files.ca_.string()}
   );
   auto connecting = transport::WebSocketClient::Connect(
     readiness,
     transport::Url::Parse("wss://localhost:" + std::to_string(server->Port()) + "/echo"),
     ws_options
   );
   auto stream = ValueOf(connecting);
   auto write  = stream->WriteText("hello over schannel");
   static_cast<void>(ValueOf(write));
   auto read = stream->Read();
   auto echo = ValueOf(read);
   REQUIRE(echo.has_value());
   REQUIRE(*echo == "hello over schannel");

   client.Stop();
   untrusted_client.Stop();
   stream->Stop();
}
#endif

TEST_CASE("A server listens on an IPv6 address", "[features][ipv6]") {
   transport::ServerConfig config{};
   config.port_           = 0;
   config.listen_address_ = "::1";
   auto server            = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "v6 " + std::string{request.Path()}
      );
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection connection{"::1", server->Port()};
   connection.Send("GET /v6 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   auto const response = connection.ReadResponse();
   REQUIRE(response.starts_with("HTTP/1.1 200 OK"));
   REQUIRE(ResponseBody(response) == "v6 /v6");
}

TEST_CASE("A dual-stack IPv6 wildcard listener accepts IPv4 and IPv6", "[features][ipv6]") {
   transport::ServerConfig config{};
   config.port_           = 0;
   config.listen_address_ = "::";

   std::shared_ptr<transport::Server> server{};
   try {
      server = transport::Server::Create(config);
   } catch (std::exception const&) {
      SKIP("IPv6 is not available on this host");
   }

   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "ok " + std::string{request.Path()}
      );
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection v6{"::1", server->Port()};
   v6.Send("GET /v6 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(ResponseBody(v6.ReadResponse()) == "ok /v6");

   RawConnection v4{server->Port()};
   v4.Send("GET /v4 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(ResponseBody(v4.ReadResponse()) == "ok /v4");
}
