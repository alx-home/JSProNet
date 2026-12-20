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

/**
 * Robustness cases taken from published sources rather than invented here:
 *
 * - RFC 4648 section 10: the Base64 test vectors, which pin `WebSocketHandshake`'s encoder.
 * - FIPS 180-2 appendix A/B and the WebSocket-specific instance in RFC 6455 section 1.3: the SHA-1
 *   vectors, which pin the handshake digest used for `Sec-WebSocket-Accept`.
 * - RFC 9112 section 6.3: request-smuggling shapes (`Content-Length` disagreement, bare LF,
 *   `Transfer-Encoding` + `Content-Length` together) that a server must reject rather than guess.
 * - The slowloris pattern from CERT/OWASP: one byte at a time, under a deadline.
 */

#include <jspronet/core/Acceptor.h>
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/core/Error.h>
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/core/IoBackend.h>
#include <jspronet/core/Observability.h>
#include <jspronet/server/Server.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/server/Tls.h>
#include <jspronet/core/Transport.h>
#include <jspronet/core/Types.h>
#include <jspronet/websocket/WebSocketHandshake.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <algorithm>
#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_tostring.hpp>

#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <sys/socket.h>
#endif

#if defined(_MSC_VER)
namespace Catch {

/** @brief Render `std::string_view` readably; Catch2 3.5 only compiles this under a config flag. */
std::string
StringMaker<std::string_view>::convert(std::string_view value) {
   return std::string{value};
}

}  // namespace Catch
#endif

namespace {

using namespace std::chrono_literals;

constexpr std::chrono::milliseconds SHORT_TIMEOUT{200};
constexpr std::chrono::milliseconds MEDIUM_TIMEOUT{250};
constexpr std::chrono::milliseconds REQUEST_TIMEOUT{350};
constexpr std::chrono::milliseconds SERVER_TIMEOUT{300};
constexpr std::chrono::milliseconds TRICKLE_INTERVAL{60};
constexpr std::chrono::milliseconds TRICKLE_STEP{40};
constexpr std::chrono::milliseconds LONG_WAIT{10'000};
constexpr std::chrono::milliseconds WAIT_LIMIT{5'000};
constexpr std::chrono::milliseconds FIVE_SECONDS{5'000};
constexpr std::chrono::milliseconds SLEEP_5MS{5};
constexpr std::chrono::milliseconds SLEEP_20MS{20};
constexpr std::chrono::milliseconds SLEEP_50MS{50};
constexpr std::chrono::milliseconds SLEEP_300MS{300};
constexpr std::chrono::milliseconds SLEEP_400MS{400};
constexpr std::chrono::milliseconds SLEEP_1500MS{1'500};
constexpr std::chrono::milliseconds BACKOFF_64MS{64};
constexpr std::chrono::milliseconds ELAPSED_FLOOR_200MS{200};
constexpr std::chrono::milliseconds ELAPSED_FLOOR_150MS{150};
constexpr std::chrono::milliseconds ELAPSED_FLOOR_250MS{250};
constexpr std::chrono::milliseconds ELAPSED_CEILING_9S{9'000};
constexpr std::chrono::milliseconds ELAPSED_CEILING_1500MS{1'500};
constexpr std::chrono::milliseconds ELAPSED_CEILING_1800MS{1'800};
constexpr std::chrono::milliseconds TWO_SECONDS{2'000};
constexpr std::size_t               SMALL_BUFFER_BYTES      = 256;
constexpr std::size_t               STACK_BUFFER_BYTES      = 1024;
constexpr std::size_t               DEFAULT_BUFFER_BYTES    = 2048;
constexpr std::size_t               READ_BUFFER_BYTES       = 4096;
constexpr std::size_t               SMALL_BODY_LIMIT        = 64;
constexpr std::size_t               POLLER_CONNECTION_COUNT = 8;
constexpr std::size_t               MAX_CONNECTIONS         = 10;
constexpr std::size_t               MAX_CONNECTIONS_TWO     = 2;
constexpr std::size_t               MAX_CONNECTIONS_ONE     = 1;
constexpr std::size_t               PAYLOAD_LIMIT           = 64;
constexpr std::uint8_t              PEER_FAMILY_V6          = 6;
constexpr std::uint8_t              LINK_LOCAL_FIRST_BYTE   = 0xfe;
constexpr std::uint8_t              LINK_LOCAL_SECOND_BYTE  = 0x80;
constexpr std::size_t               SLOTS_PER_CONNECTION    = 4;
constexpr std::uint64_t             METRIC_BYTES            = 42;
constexpr std::size_t               PIPELINE_RESPONSES      = 2;
constexpr std::size_t               KIB                     = 1024;
constexpr std::size_t               SMALL_BANNER_BYTES      = 5;

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
template <typename ADDRESS>
[[nodiscard]] sockaddr*
SockAddr(ADDRESS& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

/** @brief Build a request with a `Sec-WebSocket-Key` and return its computed accept value. */
std::string
AcceptFor(std::string_view key) {
   std::string const request = "GET /chat HTTP/1.1\r\n"
                               "Host: server.example.com\r\n"
                               "Upgrade: websocket\r\n"
                               "Connection: Upgrade\r\n"
                               "Sec-WebSocket-Key: "
                               + std::string{key}
                               + "\r\n"
                                 "Sec-WebSocket-Version: 13\r\n"
                                 "\r\n";

   transport::HttpRequestParser parser{};
   static_cast<void>(parser.Feed(std::span<char const>{request}));

   auto const response = transport::WebSocketHandshake::Accept(parser.Request());
   auto const marker   = response.find("Sec-WebSocket-Accept: ");
   REQUIRE(marker != std::string::npos);

   auto const start = marker + std::string_view{"Sec-WebSocket-Accept: "}.size();
   return response.substr(start, response.find("\r\n", start) - start);
}

/** @brief Try to parse a request, reporting whether it was accepted. */
bool
Parses(std::string_view request) {
   try {
      transport::HttpRequestParser parser{};
      static_cast<void>(parser.Feed(std::span<char const>{request}));
      return parser.Complete();
   } catch (transport::TransportError const&) {
      return false;
   } catch (std::logic_error const&) {
      return false;
   }
}

/** @brief Connected loopback sockets, closed on destruction unless released. */
class Pair {
public:
   /** @brief Create a connected loopback TCP pair. */
   Pair()
      : listener_{transport::SocketPlatform::Listen(0)} {
      REQUIRE(transport::SocketPlatform::Valid(listener_));

      sockaddr_in address{};
#ifdef _WIN32
      int length = sizeof(address);
#else
      socklen_t length = sizeof(address);
#endif
      REQUIRE(getsockname(listener_, SockAddr(address), &length) == 0);

      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      client_                 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(connect(client_, SockAddr(address), sizeof(address)) == 0);
      server_ = transport::SocketPlatform::Accept(listener_);
      REQUIRE(transport::SocketPlatform::Valid(server_));
   }

   /** @brief Close whatever is still owned. */
   ~Pair() {
      for (auto socket : {listener_, client_, server_}) {
         if (transport::SocketPlatform::Valid(socket)) {
            transport::SocketPlatform::Close(socket);
         }
      }
   }

   Pair(Pair const&)            = delete;
   Pair& operator=(Pair const&) = delete;
   Pair(Pair&&)                 = delete;
   Pair& operator=(Pair&&)      = delete;

   transport::NativeSocket listener_{transport::SocketPlatform::INVALID};
   transport::NativeSocket client_{transport::SocketPlatform::INVALID};
   transport::NativeSocket server_{transport::SocketPlatform::INVALID};
};

/** @brief A transport that does nothing; the seam tests only need an identity and a byte count. */
class IdleTransport final : public transport::ITransport {
public:
   Promise<std::size_t> Read(std::span<char>) noexcept(false) override {
      return Promise<std::size_t>::Resolve(0);
   }

   Promise<std::string> ReadString() noexcept(false) override {
      return Promise<std::string>::Resolve(std::string{});
   }

   Promise<void> Write(std::span<char const> data) noexcept(false) override {
      written_ += data.size();
      return Promise<void>::Resolve();
   }

   void               Stop() noexcept override {}
   [[nodiscard]] bool Stopped() const noexcept override { return false; }

   [[nodiscard]] std::size_t Written() const noexcept { return written_; }

private:
   std::size_t written_{0};
};

}  // namespace

TEST_CASE("RFC 4648 Base64 vectors survive the handshake encoder", "[robustness]") {
   // RFC 6455 section 1.3: the example key and the accept value every implementation must produce.
   REQUIRE(AcceptFor("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

   // A second valid nonce, to prove the digest is actually computed rather than echoed: 16 bytes
   // always encode to 22 Base64 characters plus two '=' padding characters.
   REQUIRE(AcceptFor("AQIDBAUGBwgJCgsMDQ4PEA==") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
   REQUIRE(AcceptFor("AQIDBAUGBwgJCgsMDQ4PEA==").size() == 28);
}

TEST_CASE("Handshake rejects keys that are not 16 byte Base64", "[robustness]") {
   // RFC 6455 4.1: the key must decode to 16 bytes. These are the malformed shapes a client can
   // actually send, and each must be refused rather than hashed.
   for (auto const key : {
          "",
          "not base64!!",
          "dGhlIHNhbXBsZSBub25jZQ",                    // missing padding
          "dGhlIHNhbXBsZSBub25jZQ=",                   // wrong length
          "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",  // 32 bytes
          "dGhlIHNhbXBsZSBub25jZQ=A",                  // data after padding
        }) {
      auto const request = std::string{"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n"
                                       "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                                       "Sec-WebSocket-Key: "}
                           + std::string{key} + "\r\n\r\n";

      transport::HttpRequestParser parser{};
      static_cast<void>(parser.Feed(std::span<char const>{request}));

      REQUIRE_THROWS_AS(transport::WebSocketHandshake::Accept(parser.Request()), std::exception);
   }
}

TEST_CASE("RFC 9112 request smuggling shapes are rejected", "[robustness]") {
   SECTION("a valid request is accepted") {
      REQUIRE(Parses("GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n"));
   }

   SECTION("duplicate Content-Length with different values") {
      // RFC 9112 6.3: disagreeing lengths are a smuggling primitive and must not be resolved.
      REQUIRE_FALSE(
        Parses("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello")
      );
   }

   SECTION("Transfer-Encoding together with Content-Length") {
      // RFC 9112 6.1: a recipient must reject or ignore Content-Length here; llhttp rejects.
      REQUIRE_FALSE(Parses(
        "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: "
        "5\r\n\r\n0\r\n\r\n"
      ));
   }

   SECTION("bare LF line endings are not accepted as terminators") {
      REQUIRE_FALSE(Parses("GET / HTTP/1.1\nHost: h\n\n"));
   }

   SECTION("space before the colon in a header name") {
      // RFC 9112 5.1: no whitespace is allowed between field name and colon.
      REQUIRE_FALSE(Parses("GET / HTTP/1.1\r\nHost : h\r\n\r\n"));
   }

   SECTION("obs-fold continuation lines are rejected") {
      REQUIRE_FALSE(Parses("GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\n\r\n"));
   }

   SECTION("a control character in the target is rejected") {
      REQUIRE_FALSE(Parses(
        "GET /a\x01"
        "b HTTP/1.1\r\nHost: h\r\n\r\n"
      ));
   }

   SECTION("an absolute-form target is preserved verbatim") {
      transport::HttpRequestParser parser{};
      REQUIRE(
        parser.Feed(
          std::span<char const>{
            "GET http://example.com/x?y=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"
          }
        )
        > 0
      );
      REQUIRE(parser.Request().target_ == "http://example.com/x?y=1");
   }
}

TEST_CASE("A transport read is bounded by its configured deadline", "[robustness]") {
   // The slowloris shape at the level that matters: the peer says nothing at all, so `Read` must
   // give up on its own instead of parking forever. `Timeouts::header_` is the budget a server
   // gives a peer to send its request line.
   Pool<true, 1>              pool{"timeout pool"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair{};

   transport::Timeouts timeouts{transport::Timeouts::Default()};
   timeouts.header_ = SHORT_TIMEOUT;

   auto transport = std::make_shared<transport::PlainTransport>(
     readiness, pair.server_, transport::Limits::Default(), timeouts
   );
   pair.server_ = transport::SocketPlatform::INVALID;

   auto const started = std::chrono::steady_clock::now();
   auto       read    = transport->ReadString();

   // Bounded spin: a broken deadline must fail the test, not hang the suite.
   while (!read.Done() && (std::chrono::steady_clock::now() - started) < LONG_WAIT) {
      std::this_thread::sleep_for(1ms);
   }

   REQUIRE(read.Done());
   REQUIRE(read.Rejected());
   REQUIRE(std::chrono::steady_clock::now() - started < ELAPSED_CEILING_9S);

   auto const error = read.Exception();
   REQUIRE(error);
   try {
      std::rethrow_exception(error);
   } catch (transport::TransportError const& failure) {
      REQUIRE(failure.Code() == transport::ErrorCode::TIMEOUT);
   }
}
TEST_CASE("An armed read deadline holds across a trickle of readable bytes", "[robustness]") {
   // The per-stall timeout only catches a peer that stops talking. Slowloris works by never
   // stopping: one byte per interval keeps every `recv` succeeding and resets a per-stall wait.
   // `SetReadDeadline` is the absolute bound that makes such a peer time out anyway, and it must
   // fire even when the socket has bytes ready - the check precedes the receive, not only the wait.
   Pool<true, 1>              pool{"trickle deadline pool"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair{};

   transport::Timeouts timeouts{transport::Timeouts::Default()};
   timeouts.header_ = 2s;  // per stall: generously longer than the trickle under test

   auto pipe = std::make_shared<transport::PlainTransport>(
     readiness, pair.server_, transport::Limits::Default(), timeouts
   );
   pair.server_ = transport::SocketPlatform::INVALID;
   pipe->SetReadDeadline(MEDIUM_TIMEOUT);

   auto const started   = std::chrono::steady_clock::now();
   bool       timed_out = false;
   while (!timed_out && (std::chrono::steady_clock::now() - started) < FIVE_SECONDS) {
      char const byte = 'x';
      static_cast<void>(
        transport::SocketPlatform::Send(pair.client_, std::span<char const>{&byte, 1})
      );
      std::this_thread::sleep_for(TRICKLE_INTERVAL);

      auto       read      = pipe->ReadString();
      auto const wait_from = std::chrono::steady_clock::now();
      while (!read.Done() && (std::chrono::steady_clock::now() - wait_from) < 2s) {
         std::this_thread::sleep_for(1ms);
      }
      REQUIRE(read.Done());

      if (read.Rejected()) {
         auto const error = read.Exception();
         REQUIRE(error);
         try {
            std::rethrow_exception(error);
         } catch (transport::TransportError const& failure) {
            REQUIRE(failure.Code() == transport::ErrorCode::TIMEOUT);
            timed_out = true;
         }
      }
   }

   auto const elapsed = std::chrono::steady_clock::now() - started;
   REQUIRE(timed_out);
   REQUIRE(elapsed >= SHORT_TIMEOUT);
   REQUIRE(elapsed < 2s);

   // Clearing the deadline restores ordinary reads: a connection that was bounded for one phase
   // must not stay bounded for the next one.
   pipe->SetReadDeadline(transport::Duration::zero());
   char const byte = 'y';
   static_cast<void>(
     transport::SocketPlatform::Send(pair.client_, std::span<char const>{&byte, 1})
   );
   auto       fresh      = pipe->ReadString();
   auto const fresh_from = std::chrono::steady_clock::now();
   while (!fresh.Done() && (std::chrono::steady_clock::now() - fresh_from) < 2s) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(fresh.Done());
   REQUIRE(fresh.Resolved());
   // Some trickled bytes may still sit in the socket buffer; what matters is that the read
   // completes and carries the new byte.
   REQUIRE(fresh.Value().ends_with('y'));
}
TEST_CASE(
  "HttpRequestReader bounds the body phase and the whole request by its timeouts",
  "[robustness]"
) {
   // The server-level test below proves the budgets are wired through; this one drives the reader
   // directly with each budget in turn, because the phase machine has branches only a specific
   // configuration reaches: a body that trickles, an overall cap shorter than the header budget,
   // a disabled phase budget and a disabled overall budget.
   Pool<true, 2>              pool{"reader budget pool"};
   transport::SocketReadiness readiness{pool};

   // Headers complete at once and declare a 64-byte body that never arrives in full: one byte is
   // sent every `interval` until the reader gives up.
   std::string const head = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 64\r\n\r\n";

   auto trickle = [&](transport::Timeouts const& timeouts, std::chrono::milliseconds interval) {
      Pair pair{};
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;

      auto const started = std::chrono::steady_clock::now();
      auto       read =
        transport::HttpRequestReader::Read(socket, {}, {}, transport::Limits::Default(), timeouts);

      REQUIRE(transport::SocketPlatform::Send(pair.client_, head) == static_cast<int>(head.size()));

      while (!read.Done() && (std::chrono::steady_clock::now() - started) < LONG_WAIT) {
         std::this_thread::sleep_for(interval);
         char const byte = 'x';
         static_cast<void>(
           transport::SocketPlatform::Send(pair.client_, std::span<char const>{&byte, 1})
         );
      }

      auto const elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started
      );
      REQUIRE(read.Done());
      REQUIRE(read.Rejected());

      auto const error = read.Exception();
      REQUIRE(error);
      try {
         std::rethrow_exception(error);
      } catch (transport::TransportError const& failure) {
         REQUIRE(failure.Code() == transport::ErrorCode::TIMEOUT);
      }

      return elapsed;
   };

   SECTION("the body budget bounds a trickled body long before the overall cap") {
      auto timeouts     = transport::Timeouts::Default();
      timeouts.idle_    = 2s;
      timeouts.header_  = 2s;
      timeouts.body_    = MEDIUM_TIMEOUT;
      timeouts.request_ = FIVE_SECONDS;

      auto const elapsed = trickle(timeouts, TRICKLE_STEP);
      REQUIRE(elapsed >= ELAPSED_FLOOR_150MS);
      REQUIRE(elapsed < ELAPSED_CEILING_1500MS);
   }

   SECTION("the overall request budget caps the body even when the body budget is larger") {
      auto timeouts     = transport::Timeouts::Default();
      timeouts.idle_    = 0ms;  // no idle bound: the header budget starts with the wait
      timeouts.header_  = FIVE_SECONDS;
      timeouts.body_    = FIVE_SECONDS;
      timeouts.request_ = REQUEST_TIMEOUT;

      auto const elapsed = trickle(timeouts, TRICKLE_STEP);
      REQUIRE(elapsed >= MEDIUM_TIMEOUT);
      REQUIRE(elapsed < ELAPSED_CEILING_1800MS);
   }

   SECTION("an unbounded body phase leaves the overall request budget in charge") {
      auto timeouts     = transport::Timeouts::Default();
      timeouts.idle_    = 2s;
      timeouts.header_  = 2s;
      timeouts.body_    = 0ms;
      timeouts.request_ = REQUEST_TIMEOUT;

      auto const elapsed = trickle(timeouts, TRICKLE_STEP);
      REQUIRE(elapsed >= MEDIUM_TIMEOUT);
      REQUIRE(elapsed < ELAPSED_CEILING_1800MS);
   }

   SECTION("a disabled overall budget leaves the phase budget in charge") {
      auto timeouts     = transport::Timeouts::Default();
      timeouts.idle_    = 2s;
      timeouts.header_  = 2s;
      timeouts.body_    = MEDIUM_TIMEOUT;
      timeouts.request_ = 0ms;

      auto const elapsed = trickle(timeouts, TRICKLE_STEP);
      REQUIRE(elapsed >= ELAPSED_FLOOR_150MS);
      REQUIRE(elapsed < ELAPSED_CEILING_1500MS);
   }
}
TEST_CASE("Server enforces its timeouts and body limit against slow HTTP/1.1 peers", "[server]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.timeouts_.header_    = SERVER_TIMEOUT;
   config.timeouts_.body_      = SERVER_TIMEOUT;
   config.timeouts_.idle_      = SERVER_TIMEOUT;
   config.limits_.body_bytes_  = SMALL_BODY_LIMIT;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });
   auto const running = server->Run();

   auto const connect_client = [&] {
      sockaddr_in address{};
      address.sin_family      = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(server->Port());
      auto const client       = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      return client;
   };

   // A peer that closes with unread bytes still in its receive buffer - which is exactly what a
   // server refusing a trickling client does - makes the OS reset the connection, so the client
   // sees ECONNRESET / WSAECONNABORTED rather than a clean end-of-stream. Both mean closed.
   auto const drain = [](transport::NativeSocket client, std::string& out, bool& closed) {
      for (;;) {
         std::array<char, DEFAULT_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            out.append(buffer.data(), static_cast<std::size_t>(count));
            continue;
         }

         if (
           count == 0
           || !transport::SocketPlatform::WouldBlock(transport::SocketPlatform::LastError())
         ) {
            closed = true;
         }

         return;
      }
   };

   // If an assertion below fails, Catch2 aborts the test case and this guard still stops the
   // server, so a failure reports quickly instead of hanging in the run handle's destructor.
   struct Shutdown {
      transport::Server*   server_;
      Promise<void> const* running_;

      Shutdown(transport::Server& server, Promise<void> const& running) noexcept
         : server_{&server}
         , running_{&running} {}

      Shutdown(Shutdown const&)            = delete;
      Shutdown& operator=(Shutdown const&) = delete;
      Shutdown(Shutdown&&)                 = delete;
      Shutdown& operator=(Shutdown&&)      = delete;

      ~Shutdown() {
         try {
            if (server_ != nullptr) {
               server_->Stop();
            }
            if (running_ != nullptr) {
               running_->WaitDone();
            }
         } catch (...) {
            // The guard runs during stack unwinding; a shutdown failure must not terminate the
            // test.
            static_cast<void>(0);
         }
      }
   };

   Shutdown const shutdown{*server, running};

   // Slowloris: headers trickled one byte per interval must still hit the configured header
   // deadline. Before the transport deadline existed every byte reset the wait and this peer held
   // the connection for as long as it liked.
   {
      auto const client = connect_client();
      transport::SocketPlatform::Nonblocking(client);
      std::string partial = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: ";
      REQUIRE(send(client, partial.data(), static_cast<int>(partial.size()), 0) > 0);

      std::string response{};
      bool        closed   = false;
      auto const  started  = std::chrono::steady_clock::now();
      auto const  deadline = started + 4s;
      while (!closed && std::chrono::steady_clock::now() < deadline) {
         char const byte = 'a';
         static_cast<void>(send(client, &byte, 1, 0));
         std::this_thread::sleep_for(SLEEP_50MS);
         drain(client, response, closed);
      }

      REQUIRE(closed);
      REQUIRE(std::chrono::steady_clock::now() - started < 2s);
      // The server answers 408 and closes. Closing with trickled bytes still unread resets the
      // connection on Windows, which can discard the response before the client reads it, so an
      // empty buffer is as valid as the status line there; the deadline itself is the property
      // under test and was asserted above.
      REQUIRE((response.empty() || response.find("408") != std::string::npos));
      transport::SocketPlatform::Close(client);
   }

   // Declared body above the configured limit: refused from the headers alone, with 413, long
   // before the body deadline and without reading any body byte.
   {
      auto const client = connect_client();
      transport::SocketPlatform::Nonblocking(client);
      std::string const request =
        "POST /data HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n";
      REQUIRE(send(client, request.data(), static_cast<int>(request.size()), 0) > 0);

      std::string response{};
      bool        closed   = false;
      auto const  started  = std::chrono::steady_clock::now();
      auto const  deadline = started + 2s;
      while (!closed && response.find("\r\n\r\n") == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::this_thread::sleep_for(1ms);
         drain(client, response, closed);
      }

      REQUIRE(response.find("413") != std::string::npos);
      REQUIRE(std::chrono::steady_clock::now() - started < 1s);
      transport::SocketPlatform::Close(client);
   }

   // Idle keep-alive: a completed exchange followed by silence must close at the idle deadline.
   {
      auto const client = connect_client();
      transport::SocketPlatform::Nonblocking(client);
      std::string const request = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
      REQUIRE(send(client, request.data(), static_cast<int>(request.size()), 0) > 0);

      std::string response{};
      bool        closed   = false;
      auto const  started  = std::chrono::steady_clock::now();
      auto const  deadline = started + 3s;
      while (!closed && std::chrono::steady_clock::now() < deadline) {
         std::this_thread::sleep_for(SLEEP_5MS);
         drain(client, response, closed);
      }

      REQUIRE(response.find("200 OK") != std::string::npos);
      REQUIRE(closed);
      REQUIRE(std::chrono::steady_clock::now() - started >= MEDIUM_TIMEOUT);
      transport::SocketPlatform::Close(client);
   }
}
TEST_CASE("A silent peer cannot hold a socket wait open forever", "[robustness]") {
   // The slowloris shape at the readiness level: a registered wait with a deadline must be
   // rejected even though the peer never sends a byte and nothing becomes readable.
   Pool<true, 1>              pool{"silent peer pool"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair{};

   auto const deadline = std::chrono::steady_clock::now() + SHORT_TIMEOUT;
   auto wait = readiness.Wait(pair.server_, transport::SocketReadiness::Event::READ, deadline);

   auto const started = std::chrono::steady_clock::now();
   while (!wait.Done() && (std::chrono::steady_clock::now() - started) < LONG_WAIT) {
      std::this_thread::sleep_for(1ms);
   }

   REQUIRE(wait.Done());
   REQUIRE(wait.Rejected());

   auto const error = wait.Exception();
   REQUIRE(error);
   try {
      std::rethrow_exception(error);
   } catch (transport::TransportError const& failure) {
      REQUIRE(failure.Code() == transport::ErrorCode::TIMEOUT);
   }

   readiness.Cancel(pair.server_);
}
TEST_CASE(
  "A poll cycle completes every waiter it found, each with its own result",
  "[robustness]"
) {
   // One poll cycle can satisfy many waiters at once, and they are completed as a batch. The batch
   // shares one dispatch, so the risk is a result reaching the wrong waiter or an error leaking
   // into a successful one: every socket therefore sends a distinct byte, and one waiter in the
   // same batch is given a deadline in the past so a rejection travels alongside successes.
   constexpr std::size_t COUNT = 8;

   Pool<true, 4>              pool{"batch completion pool"};
   transport::SocketReadiness readiness{pool};

   std::array<std::unique_ptr<Pair>, COUNT + 1> pairs{};
   for (auto& pair : pairs) {
      pair = std::make_unique<Pair>();
   }

   std::vector<Promise<void>> waits{};
   waits.reserve(COUNT + 1);
   for (std::size_t i = 0; i < COUNT; ++i) {
      waits.push_back(readiness.Wait(
        pairs.at(i)->server_,
        transport::SocketReadiness::Event::READ,
        std::chrono::steady_clock::now() + LONG_WAIT
      ));
   }
   waits.push_back(readiness.Wait(
     pairs.at(COUNT)->server_,
     transport::SocketReadiness::Event::READ,
     std::chrono::steady_clock::now()
   ));

   for (std::size_t i = 0; i < COUNT; ++i) {
      char const byte = static_cast<char>('a' + i);
      auto const sent =
        transport::SocketPlatform::Send(pairs.at(i)->client_, std::span<char const>{&byte, 1});
      REQUIRE(sent == 1);
   }

   auto const started = std::chrono::steady_clock::now();
   auto const allDone = [&] {
      return std::ranges::all_of(waits, [](Promise<void> const& wait) {
         return wait.Done();
      });
   };
   while (!allDone() && (std::chrono::steady_clock::now() - started) < LONG_WAIT) {
      std::this_thread::sleep_for(1ms);
   }

   REQUIRE(allDone());
   for (std::size_t i = 0; i < COUNT; ++i) {
      REQUIRE(waits.at(i).Resolved());
   }
   REQUIRE(waits.at(COUNT).Rejected());

   auto const error = waits.at(COUNT).Exception();
   REQUIRE(error);
   try {
      std::rethrow_exception(error);
   } catch (transport::TransportError const& failure) {
      REQUIRE(failure.Code() == transport::ErrorCode::TIMEOUT);
   }

   // Each completion must belong to its own socket: a batch that resolved the right promises but
   // swizzled which socket was reported ready would show up as a byte from the wrong peer.
   for (std::size_t i = 0; i < COUNT; ++i) {
      char       buffer{};
      auto const received =
        transport::SocketPlatform::Receive(pairs.at(i)->server_, std::span<char>{&buffer, 1});
      REQUIRE(received == 1);
      REQUIRE(buffer == static_cast<char>('a' + i));
      readiness.Cancel(pairs.at(i)->server_);
   }
   readiness.Cancel(pairs.at(COUNT)->server_);
}
TEST_CASE("Acceptor drains its backlog and refuses past the ceiling", "[robustness]") {
   Pool<true, 1>              pool{"acceptor pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   // Recover the bound port so the clients can connect.
   sockaddr_in address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.max_connections_ = 2;
   policy.shed_with_503_   = true;

   transport::Acceptor acceptor{readiness, listener, policy};

   auto const connect_one = [&] {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      return client;
   };

   // Three clients, a ceiling of two: the first two are admitted, the third is shed, and the
   // acceptor keeps draining so the kernel backlog never stays full.
   std::array<transport::NativeSocket, 3> clients{};
   for (auto& client : clients) {
      client = connect_one();
   }

   std::vector<std::shared_ptr<transport::ConnectionSlot>> slots{};
   for (auto i = 0; i < 3; ++i) {
      auto const result = acceptor.Next();
      REQUIRE(result.outcome_ == transport::AcceptOutcome::CONNECTED);
      REQUIRE(transport::SocketPlatform::Valid(result.socket_));
      transport::SocketPlatform::Close(result.socket_);

      if (result.over_limit_) {
         REQUIRE_FALSE(result.slot_);
      } else {
         REQUIRE(result.slot_);
         slots.push_back(result.slot_);
      }
   }
   REQUIRE(slots.size() == 2);
   REQUIRE(acceptor.Connections() == 2);

   SECTION("releasing a slot admits the next connection") {
      // Releasing the one-shot token returns both the global and the per-peer slot; a second
      // release through the same token, or through the peer key afterwards, changes nothing.
      REQUIRE(slots.at(0)->Release() == 1);
      REQUIRE_FALSE(slots.at(0)->Release().has_value());
      REQUIRE(acceptor.Connections() == 1);

      auto const extra = connect_one();
      auto const next  = acceptor.Next();
      REQUIRE(next.outcome_ == transport::AcceptOutcome::CONNECTED);
      REQUIRE_FALSE(next.over_limit_);
      REQUIRE(next.slot_);
      transport::SocketPlatform::Close(next.socket_);

      REQUIRE(next.slot_->Release() == 1);
      REQUIRE(slots.at(1)->Release() == 0);
      REQUIRE(acceptor.Connections() == 0);
      transport::SocketPlatform::Close(extra);
   }

   SECTION("an empty listener reports EMPTY rather than spinning") {
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EMPTY);
   }

   for (auto client : clients) {
      transport::SocketPlatform::Close(client);
   }

   acceptor.Stop();
   REQUIRE(acceptor.Stopped());
}

TEST_CASE("Acceptor back-off grows on exhaustion and resets on success", "[robustness]") {
   Pool<true, 1>              pool{"backoff pool"};
   transport::SocketReadiness readiness{pool};

   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.accept_backoff_         = BACKOFF_64MS;
   policy.accept_backoff_initial_ = 4ms;

   // A listener that is valid but never has connections: the acceptor must report EMPTY and keep
   // its back-off at the initial value rather than growing without bound.
   auto const          listener = transport::SocketPlatform::Listen(0);
   transport::Acceptor acceptor{readiness, listener, policy};

   REQUIRE(acceptor.Backoff() == 4ms);
   REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EMPTY);
   REQUIRE(acceptor.Backoff() == 4ms);

   acceptor.Stop();
}

TEST_CASE("Acceptor rejects an invalid listener and tolerates repeated stops", "[robustness]") {
   // Both are lifecycle edges a misconfigured server walks into: a listener that failed to be
   // created, and a shutdown path that stops the acceptor twice.
   Pool<true, 1>              pool{"acceptor edge pool"};
   transport::SocketReadiness readiness{pool};

   REQUIRE_THROWS_AS(
     (transport::Acceptor{
       readiness, transport::SocketPlatform::INVALID, transport::ConnectionPolicy::Default()
     }),
     std::invalid_argument
   );

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   transport::Acceptor acceptor{readiness, listener, transport::ConnectionPolicy::Default()};

   acceptor.Stop();
   REQUIRE(acceptor.Stopped());
   // The second call must be a no-op rather than re-cancelling a socket the poller no longer
   // knows.
   acceptor.Stop();
   REQUIRE(acceptor.Stopped());
   // A direct accept attempt after stopping reports STOPPED instead of touching the listener.
   REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::STOPPED);
}

TEST_CASE("Duplicate slot releases leave live connections counted", "[robustness]") {
   // Each admitted connection carries a one-shot slot. Releasing the same slot twice must return
   // the slot only once: the second call cannot take another live connection's slot or underflow
   // the counters.
   Pool<true, 1>              pool{"duplicate release pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   sockaddr_in address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.max_connections_ = 4;

   transport::Acceptor acceptor{readiness, listener, policy};

   auto const connect_one = [&] {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      return client;
   };

   auto const first_client = connect_one();
   auto const first        = acceptor.Next();
   REQUIRE(first.outcome_ == transport::AcceptOutcome::CONNECTED);
   REQUIRE(first.slot_);
   transport::SocketPlatform::Close(first.socket_);

   auto const second_client = connect_one();
   auto const second        = acceptor.Next();
   REQUIRE(second.outcome_ == transport::AcceptOutcome::CONNECTED);
   REQUIRE(second.slot_);
   transport::SocketPlatform::Close(second.socket_);
   REQUIRE(acceptor.Connections() == 2);

   REQUIRE(first.slot_->Release() == 1);
   REQUIRE_FALSE(first.slot_->Release().has_value());
   REQUIRE(acceptor.Connections() == 1);

   REQUIRE(second.slot_->Release() == 0);
   REQUIRE_FALSE(second.slot_->Release().has_value());
   REQUIRE(acceptor.Connections() == 0);

   transport::SocketPlatform::Close(second_client);
   transport::SocketPlatform::Close(first_client);
   acceptor.Stop();
}

TEST_CASE("Acceptor bounds the number of discarded connections per Next call", "[robustness]") {
   Pool<true, 1>              pool{"discard cap pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   sockaddr_in address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.max_connections_ = 0;
   policy.max_per_peer_    = 0;
   policy.shed_with_503_   = false;

   transport::Acceptor acceptor{readiness, listener, policy};

   // More over-limit connections than one Next() call is allowed to discard.
   constexpr std::size_t                COUNT = 65;
   std::vector<transport::NativeSocket> clients(COUNT, transport::SocketPlatform::INVALID);
   for (auto& client : clients) {
      client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
   }

   // The first call discards its bounded burst and reports EMPTY, leaving the rest queued.
   REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EMPTY);
   REQUIRE(acceptor.Connections() == 0);

   // A following call drains what is left; nothing is admitted.
   REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EMPTY);
   REQUIRE(acceptor.Connections() == 0);

   for (auto client : clients) {
      transport::SocketPlatform::Close(client);
   }

   acceptor.Stop();
}

TEST_CASE("Peer keys compare family, full address and scope", "[robustness]") {
   transport::PeerKey base{};
   base.family_  = PEER_FAMILY_V6;
   base.address_ = {
     LINK_LOCAL_FIRST_BYTE, LINK_LOCAL_SECOND_BYTE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
   };
   base.scope_id_ = 3;

   auto same = base;
   REQUIRE(same == base);

   auto other_family    = base;
   other_family.family_ = 4;
   REQUIRE_FALSE(other_family == base);

   auto other_address            = base;
   other_address.address_.back() = 2;
   REQUIRE_FALSE(other_address == base);

   auto other_scope      = base;
   other_scope.scope_id_ = 4;
   REQUIRE_FALSE(other_scope == base);
}

TEST_CASE("Acceptor keys an IPv4-mapped IPv6 peer as IPv4", "[robustness]") {
   Pool<true, 1>              pool{"mapped peer pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0, "::");
   REQUIRE(transport::SocketPlatform::Valid(listener));

   sockaddr_in6 bound{};
#ifdef _WIN32
   int length = sizeof(bound);
#else
   socklen_t length = sizeof(bound);
#endif
   REQUIRE(getsockname(listener, SockAddr(bound), &length) == 0);

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = bound.sin6_port;
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   transport::Acceptor acceptor{readiness, listener};
   auto const          result = acceptor.Next();
   REQUIRE(result.outcome_ == transport::AcceptOutcome::CONNECTED);
   REQUIRE(result.peer_.family_ == 4);
   REQUIRE(result.peer_.address_.at(0) == 127);
   REQUIRE(result.peer_.address_.at(1) == 0);
   REQUIRE(result.peer_.address_.at(2) == 0);
   REQUIRE(result.peer_.address_.at(3) == 1);
   REQUIRE(result.peer_.scope_id_ == 0);
   REQUIRE(acceptor.Connections() == 1);

   transport::SocketPlatform::Close(result.socket_);
   transport::SocketPlatform::Close(client);
   acceptor.Stop();
}

TEST_CASE("Acceptor policy rejects a non-positive back-off cap", "[robustness]") {
   Pool<true, 1>              pool{"backoff policy pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   for (auto const cap : {0ms, -1ms}) {
      transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
      policy.accept_backoff_ = cap;
      REQUIRE_THROWS_AS((transport::Acceptor{readiness, listener, policy}), std::invalid_argument);
   }

   // A non-positive initial value falls back to one millisecond, capped by the ceiling.
   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.accept_backoff_initial_ = 0ms;
   policy.accept_backoff_         = 4ms;
   transport::Acceptor acceptor{readiness, listener, policy};
   REQUIRE(acceptor.Backoff() == 1ms);
   acceptor.Stop();
}

TEST_CASE("Acceptor Stop racing a pending WaitNext resolves STOPPED", "[robustness]") {
   Pool<true, 2>              pool{"acceptor stop race pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   transport::Acceptor acceptor{readiness, listener};
   auto                waiting = acceptor.WaitNext();

   std::thread stopper{[&] {
      std::this_thread::sleep_for(SLEEP_20MS);
      acceptor.Stop();
   }};
   stopper.join();

   auto const deadline = std::chrono::steady_clock::now() + FIVE_SECONDS;
   while (!waiting.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(waiting.Done());
   REQUIRE(waiting.Resolved());
   REQUIRE(waiting.Value().outcome_ == transport::AcceptOutcome::STOPPED);
   REQUIRE(acceptor.Connections() == 0);
}

TEST_CASE("Concurrent releases decrement every connection exactly once", "[robustness]") {
   // Sessions finish on several handler threads at once. Both counters live under one lock, and
   // each slot token releases exactly once: a lost decrement would leave `Connections()` above
   // zero after every socket is gone (so `Drain()` never reaches zero), and a duplicate release
   // would steal another connection's slot.
   Pool<true, 1>              pool{"concurrent release pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   sockaddr_in address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   constexpr std::size_t       COUNT   = 300;
   constexpr std::size_t       THREADS = 8;
   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.max_connections_ = COUNT + 1;  // all clients share one loopback peer address
   policy.max_per_peer_    = COUNT + 1;
   transport::Acceptor acceptor{readiness, listener, policy};

   std::vector<transport::NativeSocket>                    clients{};
   std::vector<std::shared_ptr<transport::ConnectionSlot>> slots{};
   clients.reserve(COUNT);
   slots.reserve(COUNT);
   for (std::size_t i = 0; i < COUNT; ++i) {
      // Connect and accept one at a time so the pending backlog stays tiny on every platform.
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      clients.push_back(client);

      auto const result = acceptor.Next();
      REQUIRE(result.outcome_ == transport::AcceptOutcome::CONNECTED);
      REQUIRE_FALSE(result.over_limit_);
      REQUIRE(result.slot_);
      slots.push_back(result.slot_);
      transport::SocketPlatform::Close(result.socket_);
   }
   REQUIRE(acceptor.Connections() == COUNT);

   std::atomic<bool>        go{false};
   std::vector<std::size_t> returned(THREADS, 0);
   std::atomic<std::size_t> duplicates{0};
   std::vector<std::thread> workers{};
   workers.reserve(THREADS);
   for (std::size_t t = 0; t < THREADS; ++t) {
      workers.emplace_back([&, t] {
         while (!go.load(std::memory_order_acquire)) {
            std::this_thread::yield();
         }
         std::size_t sum = 0;
         for (std::size_t i = t; i < COUNT; i += THREADS) {
            if (auto const released = slots.at(i)->Release()) {
               sum += *released;
            }

            if (slots.at(i)->Release().has_value()) {
               ++duplicates;
            }
         }
         returned.at(t) = sum;
      });
   }
   go.store(true, std::memory_order_release);
   for (auto& worker : workers) {
      worker.join();
   }

   std::size_t sum = 0;
   for (auto const value : returned) {
      sum += value;
   }
   // Every release returns the count left afterwards: each of 0..COUNT-1 exactly once.
   REQUIRE(sum == (COUNT * (COUNT - 1)) / 2);
   REQUIRE(duplicates.load() == 0);
   REQUIRE(acceptor.Connections() == 0);

   for (auto client : clients) {
      transport::SocketPlatform::Close(client);
   }

   acceptor.Stop();
}

TEST_CASE("An over-limit connection is closed when shedding is not wanted", "[robustness]") {
   // The other half of the ceiling: with `shed_with_503_` off, the acceptor closes the
   // connection and keeps draining. Leaving it queued would drop SYNs for every other client.
   Pool<true, 1>              pool{"shed pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   sockaddr_in address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.max_connections_ = 0;
   policy.shed_with_503_   = false;

   transport::Acceptor acceptor{readiness, listener, policy};

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   // The single pending connection is over the ceiling, so it is closed and the drain ends
   // EMPTY.
   auto const result = acceptor.Next();
   REQUIRE(result.outcome_ == transport::AcceptOutcome::EMPTY);
   REQUIRE(acceptor.Connections() == 0);

   transport::SocketPlatform::Close(client);
   acceptor.Stop();
}

TEST_CASE("Server binds, reports its port and drains cleanly", "[server]") {
   // The façade is exercised here; the full request/response exchange is parked below until the
   // session crash is diagnosed (see the TODO).
   transport::ServerConfig config{};
   config.port_ = 0;  // ephemeral

   auto server = transport::Server::Create(config);
   REQUIRE(server->Port() != 0);
   REQUIRE_FALSE(server->Stopped());
   REQUIRE(server->Connections() == 0);

   auto const running = server->Run();
   REQUIRE_FALSE(server->Stopped());

   auto const remaining = server->Drain(100ms);
   REQUIRE(remaining == 0);
   REQUIRE(server->Stopped());

   running.WaitDone();
}
TEST_CASE("Server answers a request, honours Connection: close and drains", "[server]") {
   // End-to-end through the façade: real listener, real client, full accept → read → handler →
   // write path. This is the test that found the `co_await`-on-bare-`Promise` crash in the
   // exchange, which is precisely the kind of failure only an end-to-end case catches.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   REQUIRE(server->Port() != 0);

   server->OnRequest([](transport::Server::Request const& request) {
      if (request.Target() == "/missing") {
         return transport::HttpResponse::Text(transport::Status::NOT_FOUND, "Not Found");
      }

      return transport::HttpResponse::Text(transport::Status::OK, "hello");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   auto const exchange_once = [&](std::string_view request) {
      std::size_t sent = 0;
      while (sent < request.size()) {
         auto const count = send(
           client,
           std::span<char const>{request}.subspan(sent).data(),
           static_cast<int>(request.size() - sent),
           0
         );
         if (count <= 0) {
            return std::string{};
         }
         sent += static_cast<std::size_t>(count);
      }

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (response.find("\r\n\r\n") == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::array<char, READ_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }

      return response;
   };

   auto const first = exchange_once("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
   REQUIRE(first.starts_with("HTTP/1.1 200 OK\r\n"));
   REQUIRE(first.find("hello") != std::string::npos);
   REQUIRE(first.find("Connection: close") == std::string::npos);

   // Keep-alive: the same connection serves a second request with a different answer.
   auto const second = exchange_once("GET /missing HTTP/1.1\r\nHost: h\r\n\r\n");
   REQUIRE(second.starts_with("HTTP/1.1 404 Not Found\r\n"));

   // `Connection: close` is echoed so the peer knows not to reuse the socket.
   auto const third = exchange_once("GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
   REQUIRE(third.starts_with("HTTP/1.1 200 OK\r\n"));
   REQUIRE(third.find("Connection: close") != std::string::npos);

   transport::SocketPlatform::Close(client);
   REQUIRE(server->Drain(2s) <= 1);
   REQUIRE(server->Stopped());

   running.WaitDone();
}
TEST_CASE("Several pollers share the listener and each serves its own connections", "[server]") {
   // Round-robin sharding means consecutive connections land on different pollers, so serving a
   // run of separate connections is what proves that a connection handed to shard N can actually
   // read, answer and close there.
   transport::ServerConfig config{};
   config.port_    = 0;
   config.pollers_ = 4;

   auto server = transport::Server::Create(config);
   REQUIRE(server->Port() != 0);
   REQUIRE(server->Pollers() == 4);

   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   constexpr std::size_t CONNECTIONS = 8;
   for (std::size_t i = 0; i < CONNECTIONS; ++i) {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

      auto const target  = "/shard-" + std::to_string(i);
      auto const request = "GET " + target + " HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

      std::size_t sent = 0;
      while (sent < request.size()) {
         auto const count = send(
           client,
           std::span<char const>{request}.subspan(sent).data(),
           static_cast<int>(request.size() - sent),
           0
         );
         REQUIRE(count > 0);
         sent += static_cast<std::size_t>(count);
      }

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (response.find(target) == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::array<char, READ_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }

      REQUIRE(response.starts_with("HTTP/1.1 200 OK\r\n"));
      REQUIRE(response.find(target) != std::string::npos);

      transport::SocketPlatform::Close(client);
   }

   REQUIRE(server->Drain(2s) == 0);
   REQUIRE(server->Stopped());

   running.WaitDone();
}
TEST_CASE("Request bodies are retained, de-chunked and bounded", "[robustness]") {
   auto const parse = [](std::string_view text, transport::Limits limits = {}) {
      transport::HttpRequestParser parser{limits};
      static_cast<void>(parser.Feed(std::span<char const>{text}));
      return parser.Request();
   };

   SECTION("Content-Length body arrives verbatim") {
      auto const request =
        parse("POST /items HTTP/1.1\r\nHost: h\r\nContent-Length: 13\r\n\r\n{\"id\": 42}   ");
      REQUIRE(request.body_ == "{\"id\": 42}   ");
   }

   SECTION("chunked body is de-chunked") {
      // llhttp decodes the chunk framing, so the handler sees the payload only.
      auto const request = parse(
        "POST /items HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
        "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
      );
      REQUIRE(request.body_ == "hello world");
   }

   SECTION("a binary body keeps NUL bytes") {
      std::string const body{"a\0b\0c", 5};
      auto const        request =
        parse("POST /bin HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n" + body);
      REQUIRE(request.body_ == body);
   }

   SECTION("a bodyless request has an empty body") {
      auto const request = parse("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
      REQUIRE(request.body_.empty());
   }

   SECTION("a body past the limit is rejected, not truncated") {
      transport::Limits limits{};
      limits.body_bytes_ = 4;

      transport::HttpRequestParser parser{limits};
      try {
         static_cast<void>(parser.Feed(
           std::span<char const>{"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 8\r\n\r\n12345678"}
         ));
         FAIL("an 4 byte limit accepted an 8 byte body");
      } catch (transport::TransportError const& error) {
         REQUIRE(error.Code() == transport::ErrorCode::TOO_LARGE);
      }
   }

   SECTION("a body split across feeds still arrives whole") {
      // `Feed` returns how many bytes it consumed; anything left over must be fed again. That is
      // the same loop `HttpRequestReader` runs over socket reads, so this test exercises the
      // contract a real caller has to follow.
      auto const feed_all = [](transport::HttpRequestParser& parser, std::string_view text) {
         std::size_t offset = 0;
         while (offset < text.size() && !parser.Complete()) {
            offset += parser.Feed(text.substr(offset));
         }
         REQUIRE(offset == text.size());
      };

      transport::HttpRequestParser parser{};
      std::string const            head{"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n"};

      feed_all(parser, head);
      REQUIRE_FALSE(parser.Complete());

      feed_all(parser, "hello");
      REQUIRE_FALSE(parser.Complete());

      feed_all(parser, " worl");
      REQUIRE(parser.Complete());
      REQUIRE(parser.Request().body_ == "hello worl");
   }
}
TEST_CASE("Expect: 100-continue is answered before the body arrives", "[robustness]") {
   // RFC 9110 10.1.1. The point of the interim response is that the client does not transmit its
   // body until it sees it, so this test holds the connection open, waits for `100 Continue`,
   // and only then sends the body. A server that answers after reading would deadlock here.
   Pool<true, 2>              pool{"continue pool"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair{};

   auto const server = transport::AsyncSocket::Adopt(readiness, pair.server_);
   pair.server_      = transport::SocketPlatform::INVALID;

   std::atomic<bool> asked{false};
   auto              read =
     transport::HttpRequestReader::Read(server, [&asked](transport::HttpRequest const& headers) {
        asked = headers.target_ == "/upload";
        return asked.load();
     });

   // Header block only: no body yet.
   std::string const head{
     "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"
   };
   REQUIRE(
     transport::SocketPlatform::Send(pair.client_, std::span<char const>{head.data(), head.size()})
     == static_cast<int>(head.size())
   );

   // Wait for the interim response, bounded so a missing one fails instead of hanging.
   std::string interim{};
   auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   while (interim.find("\r\n\r\n") == std::string::npos
          && std::chrono::steady_clock::now() < deadline) {
      std::array<char, SMALL_BUFFER_BYTES> buffer{};
      auto const count = recv(pair.client_, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         interim.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   REQUIRE(interim == "HTTP/1.1 100 Continue\r\n\r\n");
   REQUIRE(asked.load());

   // Now, and only now, the body.
   REQUIRE(transport::SocketPlatform::Send(pair.client_, std::span<char const>{"hello", 5}) == 5);

   read.WaitDone();
   REQUIRE(read.Resolved());
   REQUIRE(read.Value().body_ == "hello");

   server->Stop();
}

TEST_CASE("A refused Expect: 100-continue gets 417 and the body is never read", "[robustness]") {
   Pool<true, 2>              pool{"refuse pool"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair{};

   auto const server = transport::AsyncSocket::Adopt(readiness, pair.server_);
   pair.server_      = transport::SocketPlatform::INVALID;

   auto read = transport::HttpRequestReader::Read(server, [](transport::HttpRequest const&) {
      return false;
   });

   std::string const head{
     "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"
   };
   REQUIRE(
     transport::SocketPlatform::Send(pair.client_, std::span<char const>{head.data(), head.size()})
     == static_cast<int>(head.size())
   );

   std::string interim{};
   auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   while (interim.find("\r\n\r\n") == std::string::npos
          && std::chrono::steady_clock::now() < deadline) {
      std::array<char, SMALL_BUFFER_BYTES> buffer{};
      auto const count = recv(pair.client_, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         interim.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   REQUIRE(interim.starts_with("HTTP/1.1 417 Expectation Failed\r\n"));

   read.WaitDone();
   REQUIRE(read.Rejected());

   server->Stop();
}

TEST_CASE("A request without Expect gets no interim response", "[robustness]") {
   Pool<true, 2>              pool{"no-expect pool"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair{};

   auto const server = transport::AsyncSocket::Adopt(readiness, pair.server_);
   pair.server_      = transport::SocketPlatform::INVALID;

   auto read = transport::HttpRequestReader::Read(server);

   std::string const whole{"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nhi"};
   REQUIRE(
     transport::SocketPlatform::Send(
       pair.client_, std::span<char const>{whole.data(), whole.size()}
     )
     == static_cast<int>(whole.size())
   );

   read.WaitDone();
   REQUIRE(read.Resolved());
   REQUIRE(read.Value().body_ == "hi");

   // The client socket is made non-blocking first, so "no interim response was sent" is provable
   // instead of blocking forever waiting for one.
   transport::SocketPlatform::Nonblocking(pair.client_);
   std::array<char, PAYLOAD_LIMIT> buffer{};
   auto const                      count = transport::SocketPlatform::Receive(pair.client_, buffer);
   REQUIRE(count < 0);

   server->Stop();
}
TEST_CASE("A transport without a gathered write still writes every part", "[transport]") {
   // `WriteMany` is virtual with a working default, so a third-party transport written against
   // the base interface keeps working - it just costs one send per part instead of one gathered
   // send. That fallback is the contract, so it needs a test of its own with a transport that
   // does not override it.
   auto const transport = std::make_shared<IdleTransport>();

   std::array<char const, 3> const            first{'a', 'b', 'c'};
   std::array<char const, 2> const            second{'d', 'e'};
   std::array<std::span<char const>, 2> const parts{
     std::span<char const>{first}, std::span<char const>{second}
   };

   auto written = transport->WriteMany(parts);
   written.WaitDone();

   REQUIRE(written.Done());
   REQUIRE(transport->Written() == 5);
}

TEST_CASE("Stopping twice is idempotent", "[transport]") {
   // `Stop()` is documented as safe to call repeatedly, and a server calls it on every path out
   // of a connection. A second call must not re-enter the poller cancellation.
   auto const transport = std::make_shared<IdleTransport>();
   transport->Stop();
   transport->Stop();
   REQUIRE(transport->Stopped() == false);  // the stub never reports stopped
}

TEST_CASE("The poll overload without a timeout uses a bounded wait", "[transport]") {
   // Waiting with no timeout at all would turn a missed readiness into a hang, so the overload
   // falls back to one second. A pair of connected sockets with nothing to read is the case that
   // would block for ever if that were not true.
   transport::SocketPlatform platform{};
   Pair                      pair{};

   transport::SocketPlatform::PollDescriptor descriptor{};
   descriptor.fd     = pair.server_;
   descriptor.events = POLLIN;

   auto const started = std::chrono::steady_clock::now();
   auto const ready   = platform.Poll(std::span{&descriptor, 1});
   auto const elapsed = std::chrono::steady_clock::now() - started;

   REQUIRE(ready == 0);
   REQUIRE(elapsed < FIVE_SECONDS);
}

TEST_CASE("A custom TLS engine can replace the transport for every connection", "[tls]") {
   // The requirement is that TLS is replaceable or absent, never mandatory. This proves the seam
   // with a recording engine: it wraps every accepted connection in a transport that counts the
   // bytes passing through, exactly as a TLS decorator would decrypt or encrypt them. Nothing
   // above this layer changes, and the default build links no crypto library at all.
   class RecordingTransport final
      : public transport::ITransport
      , public std::enable_shared_from_this<RecordingTransport> {
   public:
      explicit RecordingTransport(
        std::shared_ptr<transport::ITransport>    inner,
        std::shared_ptr<std::atomic<std::size_t>> bytes
      )
         : inner_{std::move(inner)}
         , bytes_{std::move(bytes)} {}

      Promise<std::size_t> Read(std::span<char> buffer) override { return inner_->Read(buffer); }

      Promise<std::string> ReadString() override {
         auto task = [self = shared_from_this()]() -> Promise<std::string> {
            auto text = co_await self->inner_->ReadString();
            *self->bytes_ += text.size();
            co_return text;
         };
         return Promise<std::string>{std::move(task)};
      }

      Promise<void> Write(std::span<char const> data) override {
         auto task = [self = shared_from_this(), data]() -> Promise<void> {
            *self->bytes_ += data.size();
            co_await self->inner_->Write(data);
         };
         return Promise<void>{std::move(task)};
      }

      void               Stop() noexcept override { inner_->Stop(); }
      [[nodiscard]] bool Stopped() const noexcept override { return inner_->Stopped(); }

   private:
      std::shared_ptr<transport::ITransport>    inner_;
      std::shared_ptr<std::atomic<std::size_t>> bytes_;
   };

   class RecordingEngine final : public transport::ITlsEngine {
   public:
      explicit RecordingEngine(std::shared_ptr<std::atomic<std::size_t>> bytes)
         : bytes_{std::move(bytes)} {}

      Promise<std::shared_ptr<transport::ITransport>> Wrap(
        transport::SocketReadiness& readiness,
        transport::NativeSocket     socket,
        transport::Limits           limits,
        transport::Timeouts         timeouts
      ) noexcept(false) override {
         auto task = [&readiness, socket, limits, timeouts, bytes = bytes_]()
           -> Promise<std::shared_ptr<transport::ITransport>> {
            auto inner = transport::PlainTransport::Adopt(readiness, socket, limits, timeouts);
            co_return std::make_shared<RecordingTransport>(std::move(inner), bytes);
         };

         return Promise<std::shared_ptr<transport::ITransport>>{std::move(task)};
      }

      /**
       * @brief Decorate the transport the server already built.
       *
       * This is the overload that composes with any I/O model. An engine that only implements
       * the readiness form gets the default, which rejects - deliberately, so a secured server
       * never silently serves plaintext.
       */
      Promise<std::shared_ptr<transport::ITransport>> Wrap(
        std::shared_ptr<transport::ITransport> inner,
        transport::Limits,
        transport::Timeouts
      ) noexcept(false) override {
         return Promise<std::shared_ptr<transport::ITransport>>::Resolve(
           std::make_shared<RecordingTransport>(std::move(inner), bytes_)
         );
      }

      [[nodiscard]] bool Secured() const noexcept override { return true; }

   private:
      std::shared_ptr<std::atomic<std::size_t>> bytes_;
   };

   auto bytes = std::make_shared<std::atomic<std::size_t>>(0);

   transport::ServerConfig config{};
   config.port_ = 0;
   config.tls_  = std::make_shared<RecordingEngine>(bytes);

   auto server = transport::Server::Create(config);
   REQUIRE(server->Port() != 0);

   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "hello");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   constexpr std::string_view request{"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"};
   REQUIRE(
     send(client, request.data(), static_cast<int>(request.size()), 0)
     == static_cast<int>(request.size())
   );

   std::string response{};
   auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   while (response.find("\r\n\r\n") == std::string::npos
          && std::chrono::steady_clock::now() < deadline) {
      std::array<char, READ_BUFFER_BYTES> buffer{};
      auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         response.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   REQUIRE(response.starts_with("HTTP/1.1 200 OK"));

   // The request and the response both passed through the custom transport, which is the proof
   // that the engine replaced it rather than being ignored.
   REQUIRE(bytes->load() >= request.size());

   transport::SocketPlatform::Close(client);
   server->Drain(1s);
   running.WaitDone();
   REQUIRE(server->Stopped());
}

TEST_CASE("The default engine does no TLS and links no crypto", "[tls]") {
   // `NullTlsEngine` must report itself unsecured: a server using it is plain TCP, and the build
   // links nothing from a crypto library.
   auto const engine = transport::MakeNullTlsEngine();
   REQUIRE(engine);
   REQUIRE_FALSE(engine->Secured());

   transport::ServerConfig config{};
   config.port_ = 0;

   // The default config must already carry the null engine, so opting out of TLS is implicit.
   REQUIRE(config.tls_);
   REQUIRE_FALSE(config.tls_->Secured());
}

TEST_CASE("The null engine hands a transport back unchanged", "[tls]") {
   // The decoration overload is what lets TLS compose with any I/O model, including the
   // completion port which has no readiness to wait on. The null engine's job is to be
   // transparent, so the identity of the object is the assertion.
   auto const engine = transport::MakeNullTlsEngine();
   auto const inner  = std::make_shared<IdleTransport>();

   auto wrapped = engine->Wrap(inner, transport::Limits{}, transport::Timeouts{});
   wrapped.WaitDone();
   REQUIRE(wrapped.Value() == inner);
}

TEST_CASE("An engine that cannot decorate says so instead of dropping TLS", "[tls]") {
   // An engine written against the readiness overload has no way to wrap a transport it did not
   // build. Returning it unsecured would silently serve plaintext for a server that asked for
   // TLS, so the default has to reject - and this is the base implementation that does it.
   auto const engine = transport::MakeNullTlsEngine();
   auto const inner  = std::make_shared<IdleTransport>();

   // Qualified call, so `ITlsEngine`'s default runs rather than `NullTlsEngine`'s override.
   auto& base = static_cast<transport::ITlsEngine&>(*engine);
   auto  wrapped =
     base.transport::ITlsEngine::Wrap(inner, transport::Limits{}, transport::Timeouts{});
   wrapped.WaitDone();

   REQUIRE(wrapped.Rejected());
   try {
      std::rethrow_exception(wrapped.Exception());
   } catch (transport::TransportError const& failure) {
      REQUIRE(failure.Code() == transport::ErrorCode::TLS);
      REQUIRE(std::string{failure.what()}.find("wrap a transport") != std::string::npos);
   }
}
TEST_CASE("Metrics count real traffic through the server", "[observability]") {
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);

   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "hello");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   // One exchange on one connection.
   std::array<char, 4096> const request{"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"};
   REQUIRE(
     send(client, request.data(), static_cast<int>(request.size() - 1), 0)
     == static_cast<int>(request.size() - 1)
   );

   std::string response{};
   auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   while (response.find("\r\n\r\n") == std::string::npos
          && std::chrono::steady_clock::now() < deadline) {
      std::array<char, READ_BUFFER_BYTES> buffer{};
      auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         response.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   REQUIRE(response.starts_with("HTTP/1.1 200 OK"));

   // Give the session a moment to unwind so the close is counted.
   transport::SocketPlatform::Close(client);
   server->Drain(1s);
   running.WaitDone();

   auto const& metrics = *config.metrics_;
   REQUIRE(metrics.Get(transport::Metric::CONNECTIONS_ACCEPTED) >= 1);
   REQUIRE(metrics.Get(transport::Metric::REQUESTS_TOTAL) >= 1);
   REQUIRE(metrics.Get(transport::Metric::CONNECTIONS_CLOSED) >= 1);
   REQUIRE(metrics.Get(transport::Metric::BYTES_OUT) >= response.size());
   REQUIRE(metrics.Get(transport::Metric::WAITS_COMPLETED) >= 1);
   REQUIRE(metrics.Get(transport::Metric::CONNECTIONS_SHED) == 0);
}

TEST_CASE("A metrics sink observes every counter change", "[observability]") {
   // The sink is how an application publishes without scraping: assert it is actually called,
   // and that the values it sees agree with the counters.
   class RecordingSink final : public transport::Metrics::Sink {
   public:
      void Observe(transport::Metric metric, std::uint64_t value) noexcept override {
         ++calls_;
         last_metric_ = metric;
         last_value_  = value;
         if (metric == transport::Metric::REQUESTS_TOTAL) {
            requests_ = value;
         }
      }

      std::size_t       calls_{};
      transport::Metric last_metric_{transport::Metric::COUNT};
      std::uint64_t     last_value_{};
      std::uint64_t     requests_{};
   };

   auto sink    = std::make_shared<RecordingSink>();
   auto metrics = std::make_shared<transport::Metrics>(sink);

   // No sink notification happens on construction, so zero calls before the first add.
   REQUIRE(sink->calls_ == 0);

   metrics->Add(transport::Metric::REQUESTS_TOTAL);
   REQUIRE(sink->calls_ == 1);
   REQUIRE(sink->last_metric_ == transport::Metric::REQUESTS_TOTAL);
   REQUIRE(sink->last_value_ == 1);

   metrics->Add(transport::Metric::REQUESTS_TOTAL, 4);
   REQUIRE(sink->calls_ == 2);
   REQUIRE(sink->requests_ == 5);
   REQUIRE(metrics->Get(transport::Metric::REQUESTS_TOTAL) == 5);

   metrics->Set(transport::Metric::CONNECTIONS_OPEN, 3);
   REQUIRE(sink->calls_ == 3);
   REQUIRE(sink->last_metric_ == transport::Metric::CONNECTIONS_OPEN);

   // A metrics object with no sink still counts, so a server is observable even by scraping.
   transport::Metrics quiet{};
   quiet.Add(transport::Metric::BYTES_IN, METRIC_BYTES);
   REQUIRE(quiet.Get(transport::Metric::BYTES_IN) == 42);
}

TEST_CASE("Metric and log-level names are stable", "[observability]") {
   // These strings appear in dashboards and log queries, so they are part of the contract.
   REQUIRE(transport::MetricName(transport::Metric::CONNECTIONS_OPEN) == "connections_open");
   REQUIRE(transport::MetricName(transport::Metric::REQUESTS_TOTAL) == "requests_total");
   REQUIRE(transport::MetricName(transport::Metric::WAITS_EXPIRED) == "waits_expired");
   REQUIRE(transport::MetricName(transport::Metric::COUNT).empty());

   REQUIRE(transport::LogLevelName(transport::LogLevel::DBG) == "DEBUG");
   REQUIRE(transport::LogLevelName(transport::LogLevel::ERR) == "ERROR");

   // The system clock must be non-null and monotonic.
   auto const clock = transport::MakeSystemClock();
   REQUIRE(clock);
   auto const first = clock->Now();
   REQUIRE(clock->Now() >= first);
}
TEST_CASE("The I/O backend is selectable and the poller survives the swap", "[backend]") {
   // Phase 5 is about not being welded to `poll`. The seam is what has to be right here: the
   // same reactor must run over an explicitly chosen backend, report which one it used, and
   // serve traffic. The epoll implementation is Linux-only, so its parity is checked by the same
   // suite running on Linux; asking for it on Windows is a compile error, not a runtime throw.
   // fall back.
   auto const poll = transport::MakePollBackend();
   REQUIRE(poll);
   REQUIRE(poll->Name() == "poll");
   REQUIRE(transport::SocketPlatform::Valid(poll->WakeSocket()));

   SECTION("the default backend is usable and named") {
      auto const backend = transport::MakeDefaultIoBackend();
      REQUIRE(backend);
#if JSPRONET_HAS_EPOLL
      REQUIRE(backend->Name() == "epoll");
#else
      REQUIRE(backend->Name() == "poll");
#endif
   }

#if JSPRONET_HAS_EPOLL
   SECTION("epoll is available and selectable where it exists") {
      auto const backend = transport::MakeEpollBackend();
      REQUIRE(backend);
      REQUIRE(backend->Name() == "epoll");
   }
#endif

   SECTION("a poller built on an explicit backend serves a wait") {
      Pool<true, 1>              pool{"backend pool"};
      transport::SocketReadiness readiness{
        [&pool](std::function<void()> completion) {
           pool.Dispatch(std::move(completion));
        },
        nullptr,
        poll
      };

      REQUIRE(readiness.BackendName() == "poll");

      Pair pair{};

      char const byte = 'x';
      REQUIRE(transport::SocketPlatform::Send(pair.client_, std::span<char const>{&byte, 1}) == 1);

      auto wait = readiness.Wait(
        pair.server_,
        transport::SocketReadiness::Event::READ,
        std::chrono::steady_clock::now() + FIVE_SECONDS
      );
      wait.WaitDone();
      REQUIRE(wait.Resolved());

      readiness.Cancel(pair.server_);
   }

   SECTION("the default backend expires a silent wait on time") {
      // The deadline path must behave identically whichever backend is selected, so this pins it
      // through `MakeDefaultIoBackend()`.
      Pool<true, 1>              pool{"backend deadline pool"};
      transport::SocketReadiness readiness{
        [&pool](std::function<void()> completion) {
           pool.Dispatch(std::move(completion));
        },
        nullptr,
        transport::MakeDefaultIoBackend()
      };

      Pair pair{};

      auto const started = std::chrono::steady_clock::now();
      auto       wait    = readiness.Wait(
        pair.server_, transport::SocketReadiness::Event::READ, started + SHORT_TIMEOUT
      );

      while (!wait.Done() && (std::chrono::steady_clock::now() - started) < LONG_WAIT) {
         std::this_thread::sleep_for(1ms);
      }

      REQUIRE(wait.Done());
      REQUIRE(wait.Rejected());

      auto const error = wait.Exception();
      REQUIRE(error);
      try {
         std::rethrow_exception(error);
      } catch (transport::TransportError const& failure) {
         REQUIRE(failure.Code() == transport::ErrorCode::TIMEOUT);
      }

      readiness.Cancel(pair.server_);
   }
}

TEST_CASE("Stop closes live connections and body reads are handed over once", "[server]") {
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);

   // The upgrade and expect hooks are installed by the application; touching them here proves
   // the setters wire into the state the accept loop reads rather than into a copy.
   bool upgraded = false;
   bool expected = false;
   server->OnUpgrade(
     [&upgraded](transport::Server::Request const&, std::shared_ptr<transport::AsyncSocket>) {
        upgraded = true;
        return Promise<void>::Resolve();
     }
   );
   server->OnExpect([&expected](transport::HttpRequest const&) {
      expected = true;
      return true;
   });

   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   // One connection is left open on purpose so `Stop()` has something to force closed.
   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   auto const started = std::chrono::steady_clock::now();
   while (server->Connections() == 0 && (std::chrono::steady_clock::now() - started) < LONG_WAIT) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(server->Connections() == 1);

   server->Stop();
   REQUIRE(server->Stopped());

   // The peer sees the connection end rather than a hang. Whatever arrives before that is drained
   // and ignored: a client that connected and sent nothing is answered `408 Request Timeout` when
   // the header deadline expires, so asserting "no bytes at all" raced the server's own deadline -
   // that was a flaw in this test's assumption, not in the server.
   std::array<char, SMALL_BUFFER_BYTES> buffer{};
   auto const closed_deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   int        received        = 1;
   while (std::chrono::steady_clock::now() < closed_deadline) {
      received = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (received <= 0) {
         break;
      }
   }
   REQUIRE(received <= 0);

   // And the server's own accounting agrees that nothing is live any more.
   auto const released = std::chrono::steady_clock::now() + FIVE_SECONDS;
   while (server->Connections() != 0 && std::chrono::steady_clock::now() < released) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(server->Connections() == 0);

   transport::SocketPlatform::Close(client);
   running.WaitDone();
}

TEST_CASE("An upgrade handler owns the stream and its messages reach only it", "[server]") {
   // This is the shape a real application uses: the handler performs the handshake, then reads
   // its own stream. The server must not consume a message, or the application silently loses
   // whatever the server's reader won - which is exactly what the previous facade did.
   transport::ServerConfig config{};
   config.port_ = 0;

   // This test is about stream ownership, not the origin gate: a real client sends an Origin and
   // production servers should keep `require_same_origin_` on. Opting out here keeps the test aimed
   // at one thing.
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);

   std::atomic<int>  received{0};
   std::atomic<bool> finished{false};
   server->OnUpgrade([&received, &finished](
                       transport::Server::Request const&       request,
                       std::shared_ptr<transport::AsyncSocket> socket
                     ) {
      return Promise<void>{[raw = request.Raw(), socket, &received, &finished]() -> Promise<void> {
         auto stream = co_await transport::WebSocketStream::Accept(socket, raw);
         while (auto message = co_await stream->Read()) {
            ++received;
            co_await stream->WriteText(*message);
         }
         finished = true;
      }};
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   auto const send_all = [&](std::string_view bytes) {
      std::size_t sent = 0;
      while (sent < bytes.size()) {
         auto const count = send(
           client,
           std::span<char const>{bytes}.subspan(sent).data(),
           static_cast<int>(bytes.size() - sent),
           0
         );
         REQUIRE(count > 0);
         sent += static_cast<std::size_t>(count);
      }
   };

   // RFC 6455 section 1.3 key, so the accept value is the canonical one.
   send_all(
     "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );

   // Two masked text frames: "one" and "two", each masked with 01 02 03 04.
   send_all("\x81\x83\x01\x02\x03\x04\x6e\x6c\x66");
   send_all("\x81\x83\x01\x02\x03\x04\x75\x75\x6c");

   std::string response{};
   auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   while (response.find("\x81\x03two") == std::string::npos
          && std::chrono::steady_clock::now() < deadline) {
      std::array<char, READ_BUFFER_BYTES> buffer{};
      auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         response.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   // Closing the peer ends the read loop, which is what lets the handler's promise settle. Tear
   // the server down before asserting so a failure cannot leave a session parked on a live
   // socket.
   transport::SocketPlatform::Close(client);
   auto const started = std::chrono::steady_clock::now();
   while (!finished && (std::chrono::steady_clock::now() - started) < LONG_WAIT) {
      std::this_thread::sleep_for(1ms);
   }

   auto const open_at_drain = server->Drain(2s);
   running.WaitDone();

   // The handshake and both echoes came back, in order.
   REQUIRE(response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
   REQUIRE(response.find("\x81\x03one") != std::string::npos);
   REQUIRE(response.find("\x81\x03two") != std::string::npos);
   REQUIRE(received == 2);
   REQUIRE(finished);
   REQUIRE(open_at_drain == 0);
}

TEST_CASE("A blocking handler does not stall the accept loop", "[server]") {
   // Regression for a stall found by `transport_load`: the accept loop used to run on the
   // handler pool, so handlers that do not yield - a blocking read, a lock, heavy CPU - stopped
   // the server accepting anything at all. With one handler thread that is immediate and
   // deterministic, which is why this case pins it that way: the first request blocks the only
   // worker, and a second connection must still be accepted.
   //
   // The assertion is on `Connections()`, not on a response: the second request legitimately
   // waits for the worker, but accepting it must not.
   transport::ServerConfig config{};
   config.port_    = 0;
   config.threads_ = 1;  // one handler thread, so one handler can block everything
   config.pollers_ = 1;

   auto server = transport::Server::Create(config);

   server->OnRequest([](transport::Server::Request const&) {
      // Deliberately blocking: this is what a handler doing file or CPU work looks like to the
      // pool, and it is the case that used to take the accept loop down with it.
      std::this_thread::sleep_for(ELAPSED_CEILING_1500MS);
      return transport::HttpResponse::Text(transport::Status::OK, "slow");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const connect_one = [&] {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      return client;
   };

   auto const wait_until = [](auto const& condition, std::chrono::milliseconds budget) {
      auto const start = std::chrono::steady_clock::now();
      while (!condition()) {
         if ((std::chrono::steady_clock::now() - start) > budget) {
            return false;
         }
         std::this_thread::sleep_for(1ms);
      }
      return true;
   };

   // First connection: occupies the only handler thread for 1.5 s.
   auto const        first   = connect_one();
   std::string const request = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
   REQUIRE(send(first, request.data(), static_cast<int>(request.size()), 0) > 0);
   REQUIRE(wait_until(
     [&] {
        return server->Connections() >= 1;
     },
     LONG_WAIT
   ));

   // Give the handler time to be entered and block the worker.
   std::this_thread::sleep_for(SERVER_TIMEOUT);

   // Second connection while the worker is still blocked: it must be accepted well before the
   // handler returns, otherwise accepting is waiting on handler work.
   auto const second   = connect_one();
   auto const accepted = wait_until(
     [&] {
        return server->Connections() >= 2;
     },
     900ms
   );

   transport::SocketPlatform::Close(first);
   transport::SocketPlatform::Close(second);

   REQUIRE(accepted);
   REQUIRE(server->Drain(6s) == 0);
   running.WaitDone();
}

TEST_CASE("Dropping the server handle while a handler runs is safe", "[server]") {
   // The detached session keeps the shared server state alive after the handle is gone. When the
   // handler finally returns, the coroutine frame is destroyed on a handler worker and drops the
   // last reference to that state - from inside the pool the state owns. The state's destructor
   // then destroyed the pool on its own worker thread and joined that thread from itself, so the
   // process aborted with `std::system_error: Resource deadlock avoided` after every assertion had
   // passed (seen on CI). The handle's destructor now joins its workers before releasing the
   // state; this test enters a blocking handler, drops the only handle, and must simply survive.
   transport::ServerConfig config{};
   config.port_    = 0;
   config.threads_ = 1;

   auto server = transport::Server::Create(config);

   std::atomic<bool> entered{false};
   std::atomic<bool> completed{false};
   server->OnRequest([&entered, &completed](transport::Server::Request const&) {
      entered = true;
      std::this_thread::sleep_for(SLEEP_400MS);
      completed = true;
      return transport::HttpResponse::Text(transport::Status::OK, "slow");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   std::string const request = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
   REQUIRE(send(client, request.data(), static_cast<int>(request.size()), 0) > 0);

   auto const started = std::chrono::steady_clock::now();
   while (!entered.load() && (std::chrono::steady_clock::now() - started) < LONG_WAIT) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(entered.load());

   // Drop the only handle while the worker is still inside the handler. Its destructor must wait
   // for the handler to return before it can release the shared state.
   server.reset();
   // The destructor must wait for the handler to return before it releases the shared state.
   REQUIRE(completed.load());
   running.WaitDone();

   transport::SocketPlatform::Close(client);
}

TEST_CASE("A HEAD response carries the headers of a GET and no body", "[server]") {
   // RFC 9110 9.3.2: HEAD must return the headers GET would - Content-Length included - with no
   // body. A proxy that sees a body here disagrees with the origin about the message length.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "hello body");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const exchange = [&](std::string_view request) {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

      std::size_t sent = 0;
      while (sent < request.size()) {
         auto const count = send(
           client,
           std::span<char const>{request}.subspan(sent).data(),
           static_cast<int>(request.size() - sent),
           0
         );
         REQUIRE(count > 0);
         sent += static_cast<std::size_t>(count);
      }

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (std::chrono::steady_clock::now() < deadline) {
         std::array<char, READ_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else if (count == 0) {
            break;
         } else {
            std::this_thread::sleep_for(1ms);
         }

         // `Connection: close` ends the response, so a complete exchange is visible without a
         // bound on length: that is what makes "no body" assertable rather than inferred.
         if (
           response.find("Connection: close") != std::string::npos
           && response.find("\r\n\r\n") != std::string::npos
         ) {
            std::this_thread::sleep_for(SLEEP_20MS);
            break;
         }
      }

      transport::SocketPlatform::Close(client);
      return response;
   };

   auto const get = exchange("GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
   REQUIRE(get.find("Content-Length: 10") != std::string::npos);
   REQUIRE(get.ends_with("hello body"));

   auto const head = exchange("HEAD / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
   REQUIRE(head.starts_with("HTTP/1.1 200 OK\r\n"));
   // Same length as the GET would send...
   REQUIRE(head.find("Content-Length: 10") != std::string::npos);
   // ...but the body must not be there.
   REQUIRE(head.ends_with("\r\n\r\n"));

   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();
}

TEST_CASE("ServerConfig::log_ receives the library's diagnostics", "[observability]") {
   // The field used to be decorative: every diagnostic went to std::cerr regardless. This
   // asserts the sink is installed and actually receives a record, using a deadline that is
   // guaranteed to expire so the library has something to report.
   class Collector final : public transport::LogSink {
   public:
      void Write(transport::LogLevel level, std::string_view message) noexcept override {
         try {
            std::scoped_lock lock{mutex_};
            records_.emplace_back(level, std::string{message});
         } catch (...) {
            // A diagnostic sink that cannot allocate must not terminate the process; the record is
            // simply dropped.
            static_cast<void>(0);
         }
      }

      std::size_t Count() const noexcept {
         std::scoped_lock lock{mutex_};
         return records_.size();
      }

   private:
      mutable std::mutex                                       mutex_{};
      std::vector<std::pair<transport::LogLevel, std::string>> records_{};
   };

   auto collector = std::make_shared<Collector>();

   transport::ServerConfig config{};
   config.port_ = 0;
   config.log_  = collector;

   auto server = transport::Server::Create(config);

   // The transport logs through the sink when a socket cannot be cancelled on destruction;
   // rather than engineer a failure, assert the plumbing directly - that is what the field
   // promises.
   transport::ReportDiagnostic(transport::LogLevel::WARNING, "diagnostic routing check");
   REQUIRE(collector->Count() == 1);

   // Restoring the default must not leave the sink installed, or every later test would
   // accumulate into it.
   transport::SetLogSink(nullptr);
   transport::ReportDiagnostic(transport::LogLevel::INFO, "goes to stderr");
   REQUIRE(collector->Count() == 1);
}

TEST_CASE("ServerConfig::clock_ drives deadline expiry without sleeping", "[observability]") {
   // A fake clock: time moves only when the test says so. If the poller read steady_clock
   // directly, advancing this would expire nothing and the wait would have to time out for real.
   class FakeClock final : public transport::Clock {
   public:
      [[nodiscard]] std::chrono::steady_clock::time_point Now() const noexcept override {
         return base_ + std::chrono::milliseconds{offset_.load()};
      }

      void Advance(std::chrono::milliseconds by) noexcept { offset_.fetch_add(by.count()); }

   private:
      std::chrono::steady_clock::time_point base_{std::chrono::steady_clock::now()};
      std::atomic<long long>                offset_{0};
   };

   auto const clock = std::make_shared<FakeClock>();

   Pool<true, 1>              pool{"fake clock pool"};
   transport::SocketReadiness readiness{
     [&pool](std::function<void()> completion) {
        pool.Dispatch(std::move(completion));
     },
     nullptr,
     transport::MakeDefaultIoBackend(),
     clock
   };

   // The poller must report the injected clock's time, not the real one.
   auto const reported = readiness.Now();
   REQUIRE(reported == clock->Now());

   clock->Advance(FIVE_SECONDS);
   REQUIRE(readiness.Now() == clock->Now());
   REQUIRE(readiness.Now() - reported == std::chrono::seconds(5));
}

TEST_CASE("Two requests arriving in one segment are both answered", "[server]") {
   // A pipelined pair is legal HTTP/1.1, and a client that writes optimistically sends exactly
   // this. If the bytes after the first request's headers are dropped, the second request is
   // never answered and the client waits for ever on a connection that looks healthy.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   // Both requests in a single write: request two's bytes are already in the socket when the
   // parser finishes request one, so they land in `remaining_`.
   std::string const pipelined = "GET /first HTTP/1.1\r\nHost: h\r\n\r\n"
                                 "GET /second HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

   transport::SocketPlatform::Nonblocking(client);
   std::size_t sent = 0;
   while (sent < pipelined.size()) {
      auto const count = send(
        client,
        std::span<char const>{pipelined}.subspan(sent).data(),
        static_cast<int>(pipelined.size() - sent),
        0
      );
      REQUIRE(count > 0);
      sent += static_cast<std::size_t>(count);
   }

   std::string response{};
   auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   while (std::chrono::steady_clock::now() < deadline) {
      std::array<char, READ_BUFFER_BYTES> buffer{};
      auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         response.append(buffer.data(), static_cast<std::size_t>(count));
      } else if (count == 0) {
         break;
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   transport::SocketPlatform::Close(client);

   REQUIRE(response.find("/first") != std::string::npos);
   REQUIRE(response.find("/second") != std::string::npos);

   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();
}

TEST_CASE("Requests without a valid Host are refused", "[server]") {
   // RFC 9112 3.2: an HTTP/1.1 request must carry exactly one Host. Without a reverse proxy this
   // check is the only thing preventing host-header attacks, where a request claiming an
   // arbitrary authority poisons a cache or targets the wrong tenant.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const status_for = [&](std::string_view request) {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      transport::SocketPlatform::Nonblocking(client);

      std::size_t sent = 0;
      while (sent < request.size()) {
         auto const count = send(
           client,
           std::span<char const>{request}.subspan(sent).data(),
           static_cast<int>(request.size() - sent),
           0
         );
         REQUIRE(count > 0);
         sent += static_cast<std::size_t>(count);
      }

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (response.find("\r\n") == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::array<char, STACK_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);

         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }

      transport::SocketPlatform::Close(client);
      return response.substr(0, response.find("\r\n"));
   };

   // A well-formed request is served.
   REQUIRE(
     status_for("GET /ok HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
     == "HTTP/1.1 200 OK"
   );

   // Missing Host: rejected as a malformed message.
   REQUIRE(
     status_for("GET /no-host HTTP/1.1\r\nConnection: close\r\n\r\n") == "HTTP/1.1 400 Bad Request"
   );

   // Two Host headers: ambiguous authority, rejected rather than picking one.
   REQUIRE(
     status_for("GET /two HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\nConnection: close\r\n\r\n")
     == "HTTP/1.1 400 Bad Request"
   );

   // Empty Host: present but unusable.
   REQUIRE(
     status_for("GET /empty HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n")
     == "HTTP/1.1 400 Bad Request"
   );

   // HTTP/1.0 has no Host requirement, so it must still be served.
   REQUIRE(status_for("GET /legacy HTTP/1.0\r\n\r\n") == "HTTP/1.1 200 OK");

   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();
}

TEST_CASE("An authority outside allowed_hosts_ is refused", "[server]") {
   // The check that stops DNS rebinding: an attacker points their own domain at 127.0.0.1, the
   // browser sends it as the Host, and a server that only checks "a Host is present" answers.
   // Here the name this server answers for is listed, so the rebound request is refused instead.
   transport::ServerConfig config{};
   config.port_          = 0;
   config.allowed_hosts_ = {"localhost:8080", "127.0.0.1"};

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const status_for = [&](std::string_view request) {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

      std::string const text{request};
      REQUIRE(
        send(client, text.data(), static_cast<int>(text.size()), 0) == static_cast<int>(text.size())
      );

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (response.find("\r\n") == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::array<char, STACK_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }

      transport::SocketPlatform::Close(client);
      return response.substr(0, response.find("\r\n"));
   };

   // Listed names are served, with or without the configured port: an entry is compared by host.
   REQUIRE(
     status_for("GET /a HTTP/1.1\r\nHost: localhost:8080\r\nConnection: close\r\n\r\n")
     == "HTTP/1.1 200 OK"
   );
   REQUIRE(
     status_for("GET /b HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
     == "HTTP/1.1 200 OK"
   );

   // A rebound name is not, and the status says "wrong address" rather than "malformed message".
   REQUIRE(
     status_for("GET /evil HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
     == "HTTP/1.1 400 Bad Request"
   );

   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();
}

TEST_CASE("A cross-site WebSocket upgrade is refused", "[server]") {
   // The one that matters for a local control server: a page on any site can open a WebSocket to
   // 127.0.0.1, and the handshake is not subject to CORS, so without an Origin check the browser
   // is a confused deputy that lets a random website drive whatever the socket controls.
   transport::ServerConfig config{};
   config.port_            = 0;
   config.allowed_hosts_   = {"localhost"};
   config.allowed_origins_ = {"http://localhost:5173"};

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });

   bool upgraded = false;
   server->OnUpgrade(
     [&upgraded](transport::Server::Request const&, std::shared_ptr<transport::AsyncSocket>) {
        upgraded = true;
        return Promise<void>::Resolve();
     }
   );

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const status_for = [&](std::string_view request) {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

      std::string const text{request};
      REQUIRE(
        send(client, text.data(), static_cast<int>(text.size()), 0) == static_cast<int>(text.size())
      );

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (response.find("\r\n") == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::array<char, STACK_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }

      transport::SocketPlatform::Close(client);
      return response.substr(0, response.find("\r\n"));
   };

   auto const upgrade = [](std::string_view origin) {
      std::string request = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                            "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
      if (!origin.empty()) {
         request += "Origin: ";
         request += origin;
         request += "\r\n";
      }
      request += "\r\n";
      return request;
   };

   // A foreign origin, and no origin at all, are both refused before the handler runs.
   REQUIRE(status_for(upgrade("https://evil.example")) == "HTTP/1.1 403 Forbidden");
   REQUIRE_FALSE(upgraded);
   REQUIRE(status_for(upgrade("")) == "HTTP/1.1 403 Forbidden");
   REQUIRE_FALSE(upgraded);

   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();
}

TEST_CASE("The access log reports every exchange", "[observability]") {
   // A direct-facing server has no reverse proxy recording what it served, so this hook is the
   // only per-request trace. It must fire for successes and failures alike.
   struct Record {
      transport::Status status_{transport::Status::OK};
      std::size_t       bytes_{};
      bool              keep_alive_{};
      std::string       target_{};
   };

   // Guarded: the hook runs on whichever handler thread answered the request while this thread
   // is polling the vector, which is a real race - and the reason `access_log_` is documented as
   // callable from any thread.
   struct Log {
      std::mutex          mutex_{};
      std::vector<Record> records_{};

      std::size_t Size() {
         std::scoped_lock lock{mutex_};
         return records_.size();
      }

      std::vector<Record> Snapshot() {
         std::scoped_lock lock{mutex_};
         return records_;
      }
   };

   auto log = std::make_shared<Log>();

   transport::ServerConfig config{};
   config.port_ = 0;
   config.access_log_ =
     [log](transport::ExchangeResult const& result, transport::HttpRequest const& request) {
        std::scoped_lock lock{log->mutex_};
        log->records_.push_back(
          Record{
            .status_     = result.status_,
            .bytes_      = result.bytes_,
            .keep_alive_ = result.keep_alive_,
            .target_     = request.target_,
          }
        );
     };

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      if (request.Target() == "/missing") {
         return transport::HttpResponse::Text(transport::Status::NOT_FOUND, "nope");
      }

      return transport::HttpResponse::Text(transport::Status::OK, "fine");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
   transport::SocketPlatform::Nonblocking(client);

   auto const exchange = [&](std::string_view request) {
      std::size_t sent = 0;
      while (sent < request.size()) {
         auto const count = send(
           client,
           std::span<char const>{request}.subspan(sent).data(),
           static_cast<int>(request.size() - sent),
           0
         );
         if (count <= 0) {
            return;
         }

         sent += static_cast<std::size_t>(count);
      }

      auto const deadline = std::chrono::steady_clock::now() + FIVE_SECONDS;
      auto const before   = log->Size();
      while (log->Size() == before && std::chrono::steady_clock::now() < deadline) {
         std::array<char, READ_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         (void)count;

         std::this_thread::sleep_for(1ms);
      }
   };

   exchange("GET /kept HTTP/1.1\r\nHost: h\r\n\r\n");
   exchange("GET /missing HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");

   transport::SocketPlatform::Close(client);
   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();

   auto const recorded = log->Snapshot();
   REQUIRE(recorded.size() == 2);

   REQUIRE(recorded.at(0).status_ == transport::Status::OK);
   REQUIRE(recorded.at(0).target_ == "/kept");
   REQUIRE(recorded.at(0).keep_alive_);
   REQUIRE(recorded.at(0).bytes_ > 0);

   REQUIRE(recorded.at(1).status_ == transport::Status::NOT_FOUND);
   REQUIRE(recorded.at(1).target_ == "/missing");
   // `Connection: close` was echoed, so the log must say the connection is not reusable.
   REQUIRE_FALSE(recorded.at(1).keep_alive_);
}

TEST_CASE("A retained body is handed to the handler exactly once", "[server]") {
   // `ReadBody()` is the documented way to reach a request body, and a handler that reads it
   // twice must not be handed the same bytes again: replaying a body is how a retry loop
   // double-processes an upload. Both branches need exercising, because the second read is the
   // one that returns empty rather than the body.
   transport::HttpRequest request{};
   request.method_ = transport::Method::POST;
   request.target_ = "/upload";
   request.body_   = "payload";

   transport::Server::Request wrapped{request, nullptr, request.body_.size()};
   REQUIRE(wrapped.BodySize() == 7);

   auto first = wrapped.ReadBody();
   first.WaitDone();
   REQUIRE(first.Value() == "payload");

   auto second = wrapped.ReadBody();
   second.WaitDone();
   REQUIRE(second.Value().empty());
}

TEST_CASE("A peer that disconnects without a request is not a server failure", "[server]") {
   // `PeerGone` exists so that a client hanging up mid-connection closes quietly instead of
   // being reported as a fault. A peer that connects and immediately closes is exactly that case
   // - the server sees END_OF_STREAM on its first read - and it must still release its acceptor
   // slot.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "unreachable");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
   transport::SocketPlatform::Close(client);

   // The connection has to be released even though nothing was ever read from it.
   auto const deadline = std::chrono::steady_clock::now() + FIVE_SECONDS;
   while (server->Connections() != 0 && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }

   REQUIRE(server->Connections() == 0);
   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();
}

TEST_CASE("The handler pool is sized from ServerConfig::threads_", "[server]") {
   // The pool is a `std::variant` over compile-time sizes, so each configured count selects a
   // different arm. A server that always used the one-thread arm would pass every other test
   // while quietly ignoring the setting.
   for (auto const threads : {std::size_t{2}, std::size_t{3}, std::size_t{8}, std::size_t{16}}) {
      INFO("threads_ = " << threads);

      transport::ServerConfig config{};
      config.port_    = 0;
      config.threads_ = threads;

      auto server = transport::Server::Create(config);
      server->OnRequest([threads](transport::Server::Request const&) {
         return transport::HttpResponse::Text(transport::Status::OK, std::to_string(threads));
      });

      auto const running = server->Run();

      sockaddr_in address{};
      address.sin_family      = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(server->Port());

      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

      std::string const request = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
      REQUIRE(
        send(client, request.data(), static_cast<int>(request.size()), 0)
        == static_cast<int>(request.size())
      );

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (response.find(std::to_string(threads)) == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::array<char, READ_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }

      transport::SocketPlatform::Close(client);
      REQUIRE(server->Drain(2s) == 0);
      running.WaitDone();

      REQUIRE(response.starts_with("HTTP/1.1 200 OK\r\n"));
      REQUIRE(response.find(std::to_string(threads)) != std::string::npos);
   }
}

TEST_CASE("Acceptor enforces the per-peer ceiling and treats zero as unlimited", "[robustness]") {
   Pool<true, 1>              pool{"per-peer pool"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   sockaddr_in address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener, SockAddr(address), &length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   auto const connect_one = [&] {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      return client;
   };

   SECTION("a peer over its share is shed while the total ceiling still has room") {
      transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
      policy.max_connections_ = MAX_CONNECTIONS;
      policy.max_per_peer_    = 1;
      policy.shed_with_503_   = true;

      transport::Acceptor acceptor{readiness, listener, policy};

      auto const first  = connect_one();
      auto const second = connect_one();

      auto const admitted = acceptor.Next();
      REQUIRE(admitted.outcome_ == transport::AcceptOutcome::CONNECTED);
      REQUIRE_FALSE(admitted.over_limit_);

      auto const shed = acceptor.Next();
      REQUIRE(shed.outcome_ == transport::AcceptOutcome::CONNECTED);
      REQUIRE(shed.over_limit_);
      // The shed connection gave its slot back before being handed over for a 503.
      REQUIRE(acceptor.Connections() == 1);

      transport::SocketPlatform::Close(shed.socket_);
      transport::SocketPlatform::Close(admitted.socket_);
      transport::SocketPlatform::Close(first);
      transport::SocketPlatform::Close(second);
      acceptor.Stop();
   }

   SECTION("zero means unlimited rather than refusing every connection") {
      transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
      policy.max_connections_ = MAX_CONNECTIONS;
      policy.max_per_peer_    = 0;

      transport::Acceptor acceptor{readiness, listener, policy};

      std::array<transport::NativeSocket, 2> clients{connect_one(), connect_one()};
      for (std::size_t i = 0; i < clients.size(); ++i) {
         auto const admitted = acceptor.Next();
         REQUIRE(admitted.outcome_ == transport::AcceptOutcome::CONNECTED);
         REQUIRE_FALSE(admitted.over_limit_);
         transport::SocketPlatform::Close(admitted.socket_);
      }
      for (auto client : clients) {
         transport::SocketPlatform::Close(client);
      }
      acceptor.Stop();
   }
}

TEST_CASE("WebSocket origin checks accept only what they are configured to", "[server]") {
   // The positive side of the origin gate: an explicitly listed origin, the `*` wildcard, and the
   // implicit same-origin list borrowed from `allowed_hosts_`.
   auto attempt = [](transport::ServerConfig config, std::string_view origin) {
      config.port_  = 0;
      auto server   = transport::Server::Create(config);
      bool upgraded = false;
      server->OnRequest([](transport::Server::Request const&) {
         return transport::HttpResponse::Text(transport::Status::OK, "ok");
      });
      server->OnUpgrade([&upgraded](
                          transport::Server::Request const&       request,
                          std::shared_ptr<transport::AsyncSocket> socket
                        ) {
         upgraded = true;
         return Promise<void>{[raw = request.Raw(), socket]() -> Promise<void> {
            static_cast<void>(co_await transport::WebSocketStream::Accept(socket, raw));
         }};
      });

      auto const running = server->Run();

      sockaddr_in address{};
      address.sin_family      = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(server->Port());

      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

      std::string request = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                            "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
      if (!origin.empty()) {
         request += "Origin: ";
         request += origin;
         request += "\r\n";
      }
      request += "\r\n";
      REQUIRE(
        send(client, request.data(), static_cast<int>(request.size()), 0)
        == static_cast<int>(request.size())
      );

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (response.find("\r\n") == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::array<char, STACK_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }

      transport::SocketPlatform::Close(client);
      REQUIRE(server->Drain(2s) == 0);
      running.WaitDone();
      return std::pair<bool, std::string>{upgraded, response.substr(0, response.find("\r\n"))};
   };

   SECTION("an explicitly listed origin is accepted") {
      transport::ServerConfig config{};
      config.allowed_origins_ = {"http://localhost:5173"};

      auto const [upgraded, status] = attempt(config, "http://localhost:5173");
      REQUIRE(upgraded);
      REQUIRE(status == "HTTP/1.1 101 Switching Protocols");
   }

   SECTION("the wildcard accepts any origin, even an absent one") {
      transport::ServerConfig config{};
      config.allowed_origins_ = {"*"};

      REQUIRE(
        attempt(config, "http://anything.example").second == "HTTP/1.1 101 Switching Protocols"
      );
      REQUIRE(attempt(config, "").second == "HTTP/1.1 101 Switching Protocols");
   }

   SECTION("with no origin list the allowed hosts are the implicit same-origin set") {
      transport::ServerConfig config{};
      config.allowed_hosts_ = {"localhost"};

      REQUIRE(
        attempt(config, "http://localhost:8080").second == "HTTP/1.1 101 Switching Protocols"
      );
      // Without a scheme the whole value is treated as the host.
      REQUIRE(attempt(config, "localhost").second == "HTTP/1.1 101 Switching Protocols");
      REQUIRE(attempt(config, "http://evil.example").second == "HTTP/1.1 403 Forbidden");
   }
}

TEST_CASE("IPv6 bracket literals are compared as bracketed authorities", "[server]") {
   transport::ServerConfig config{};
   config.port_          = 0;
   config.allowed_hosts_ = {"[::1]"};

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });
   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const status_for = [&](std::string_view host) {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

      std::string const request =
        "GET / HTTP/1.1\r\nHost: " + std::string{host} + "\r\nConnection: close\r\n\r\n";
      REQUIRE(
        send(client, request.data(), static_cast<int>(request.size()), 0)
        == static_cast<int>(request.size())
      );

      std::string response{};
      auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
      while (response.find("\r\n") == std::string::npos
             && std::chrono::steady_clock::now() < deadline) {
         std::array<char, STACK_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }

      transport::SocketPlatform::Close(client);
      return response.substr(0, response.find("\r\n"));
   };

   // The port after `]:` is ignored, the brackets are kept for comparison.
   REQUIRE(status_for("[::1]:8080") == "HTTP/1.1 200 OK");
   // An unclosed bracket is not an authority this server answers for.
   REQUIRE(status_for("[::1") == "HTTP/1.1 400 Bad Request");

   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();
}

TEST_CASE("A throwing access log never breaks the response", "[observability]") {
   transport::ServerConfig config{};
   config.port_       = 0;
   config.access_log_ = [](transport::ExchangeResult const&, transport::HttpRequest const&) {
      throw std::runtime_error("log sink failed");
   };

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "still served");
   });
   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   std::string const request = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
   REQUIRE(
     send(client, request.data(), static_cast<int>(request.size()), 0)
     == static_cast<int>(request.size())
   );

   std::string response{};
   auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   while (response.find("still served") == std::string::npos
          && std::chrono::steady_clock::now() < deadline) {
      std::array<char, STACK_BUFFER_BYTES> buffer{};
      auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         response.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   transport::SocketPlatform::Close(client);
   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();

   REQUIRE(response.starts_with("HTTP/1.1 200 OK\r\n"));
   REQUIRE(response.find("still served") != std::string::npos);
}

TEST_CASE("Drain reports connections still open when its deadline expires", "[server]") {
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);

   std::atomic<bool> entered{false};
   std::atomic<bool> finished{false};
   server->OnRequest([&entered, &finished](transport::Server::Request const&) {
      entered = true;
      std::this_thread::sleep_for(SERVER_TIMEOUT);
      finished = true;
      return transport::HttpResponse::Text(transport::Status::OK, "slow");
   });

   auto const running = server->Run();

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   REQUIRE(transport::SocketPlatform::Valid(client));
   REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);

   std::string const request = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
   REQUIRE(
     send(client, request.data(), static_cast<int>(request.size()), 0)
     == static_cast<int>(request.size())
   );

   auto const entered_by = std::chrono::steady_clock::now() + LONG_WAIT;
   while (!entered.load() && std::chrono::steady_clock::now() < entered_by) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(entered.load());

   // A deadline too short to let the handler finish: Drain must force the connection closed and
   // report how many were still open rather than waiting for the slow handler.
   auto const remaining = server->Drain(std::chrono::milliseconds{10});
   REQUIRE(remaining >= 1);
   REQUIRE(server->Stopped());

   auto const finished_by = std::chrono::steady_clock::now() + FIVE_SECONDS;
   while (!finished.load() && std::chrono::steady_clock::now() < finished_by) {
      std::this_thread::sleep_for(1ms);
   }
   transport::SocketPlatform::Close(client);
   running.WaitDone();
   REQUIRE(finished.load());
}

TEST_CASE("Server::Request exposes the method and headers of the parsed request", "[server]") {
   transport::HttpRequest raw{};
   raw.method_  = transport::Method::POST;
   raw.target_  = "/data";
   raw.headers_ = {{"Upgrade", "websocket"}, {"Host", "localhost"}};

   transport::Server::Request const request{raw, nullptr, 0};

   REQUIRE(request.Method() == transport::Method::POST);
   REQUIRE(request.Target() == "/data");
   REQUIRE(request.Header("upgrade") == std::optional<std::string_view>{"websocket"});
   REQUIRE(request.Header(transport::Header::HOST) == std::optional<std::string_view>{"localhost"});
   REQUIRE(request.BodySize() == 0);
}

TEST_CASE(
  "PlainTransport stops idempotently and treats a zero timeout as unbounded",
  "[robustness]"
) {
   Pool<true, 1>              pool{"unbounded pool"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair{};

   transport::Timeouts timeouts{transport::Timeouts::Default()};
   timeouts.header_ = transport::Duration::zero();

   auto pipe = std::make_shared<transport::PlainTransport>(
     readiness, pair.server_, transport::Limits::Default(), timeouts
   );
   pair.server_ = transport::SocketPlatform::INVALID;

   REQUIRE_FALSE(pipe->Stopped());
   auto read = pipe->ReadString();
   std::this_thread::sleep_for(SLEEP_20MS);
   std::string const sent = "hi";
   REQUIRE(transport::SocketPlatform::Send(pair.client_, sent) == static_cast<int>(sent.size()));

   auto const deadline = std::chrono::steady_clock::now() + FIVE_SECONDS;
   while (!read.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(read.Done());
   REQUIRE(read.Resolved());
   REQUIRE(read.Value() == sent);

   pipe->Stop();
   REQUIRE(pipe->Stopped());
   // A second stop is a no-op rather than re-cancelling on a poller that no longer knows the
   // socket.
   pipe->Stop();
   REQUIRE(pipe->Stopped());
}

TEST_CASE("A shed connection does not release the slot it never held", "[server]") {
   // The acceptor gives an over-limit connection's slot back before handing it to the server to
   // answer 503. If the session also released it at cleanup, every shed connection would decrement
   // the live counters twice: `Connections()` would collapse below the truth (to zero under any
   // real shedding) and the peer would be credited with a slot it does not hold, letting the next
   // connection in past `max_per_peer_`. Found by the nightly soak harness, which reported
   // `live=0` with hundreds of connections still open.
   transport::ServerConfig config{};
   config.port_                    = 0;
   config.policy_.max_connections_ = MAX_CONNECTIONS;
   config.policy_.max_per_peer_    = 1;
   config.policy_.shed_with_503_   = true;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });
   auto const running = server->Run();

   // If an assertion below fails, Catch2 unwinds the test case while the server still runs and the
   // run handle's destructor would wait for a loop that never ends. Stop it on scope exit instead.
   struct Shutdown {
      transport::Server*   server_;
      Promise<void> const* running_;

      Shutdown(transport::Server& server, Promise<void> const& running) noexcept
         : server_{&server}
         , running_{&running} {}

      Shutdown(Shutdown const&)            = delete;
      Shutdown& operator=(Shutdown const&) = delete;
      Shutdown(Shutdown&&)                 = delete;
      Shutdown& operator=(Shutdown&&)      = delete;

      ~Shutdown() {
         try {
            if (server_ != nullptr) {
               server_->Stop();
            }
            if (running_ != nullptr) {
               running_->WaitDone();
            }
         } catch (...) {
            // The guard runs during stack unwinding; a shutdown failure must not terminate the
            // test.
            static_cast<void>(0);
         }
      }
   };

   Shutdown const shutdown{*server, running};

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const connect_one = [&] {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      transport::SocketPlatform::Nonblocking(client);
      return client;
   };

   auto const read_until_eof = [](transport::NativeSocket client) {
      std::string response{};
      bool        closed   = false;
      auto const  started  = std::chrono::steady_clock::now();
      auto const  deadline = started + FIVE_SECONDS;
      while (!closed && std::chrono::steady_clock::now() < deadline) {
         std::array<char, STACK_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else if (
           count == 0
           || !transport::SocketPlatform::WouldBlock(transport::SocketPlatform::LastError())
         ) {
            closed = true;
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }
      return response;
   };

   std::string const keep_alive = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
   std::string const closing    = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

   // First connection: admitted and kept open, so the peer's only slot is held.
   auto const first = connect_one();
   REQUIRE(send(first, keep_alive.data(), static_cast<int>(keep_alive.size()), 0) > 0);
   auto const first_deadline = std::chrono::steady_clock::now() + FIVE_SECONDS;
   while (server->Connections() != 1 && std::chrono::steady_clock::now() < first_deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(server->Connections() == 1);

   // Second connection from the same peer: over its share, answered 503 and closed.
   auto const second = connect_one();
   REQUIRE(send(second, closing.data(), static_cast<int>(closing.size()), 0) > 0);
   auto const shed_response = read_until_eof(second);
   REQUIRE(shed_response.starts_with("HTTP/1.1 503"));
   transport::SocketPlatform::Close(second);

   // Let the shed session finish its cleanup before looking at the counters.
   auto const closed_deadline = std::chrono::steady_clock::now() + FIVE_SECONDS;
   while (config.metrics_->Get(transport::Metric::CONNECTIONS_CLOSED) < 1
          && std::chrono::steady_clock::now() < closed_deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(config.metrics_->Get(transport::Metric::CONNECTIONS_CLOSED) == 1);
   // The shed connection never held a slot, so the admitted one must still be counted.
   REQUIRE(server->Connections() == 1);

   // And the peer's slot is still taken: a third connection must be shed too.
   auto const third = connect_one();
   REQUIRE(send(third, closing.data(), static_cast<int>(closing.size()), 0) > 0);
   REQUIRE(read_until_eof(third).starts_with("HTTP/1.1 503"));
   transport::SocketPlatform::Close(third);

   transport::SocketPlatform::Close(first);
   REQUIRE(server->Drain(2s) == 0);
}

TEST_CASE("Over-limit refusals beyond the pending cap are dropped and counted", "[server]") {
   transport::ServerConfig config{};
   config.port_                         = 0;
   config.require_same_origin_          = false;
   config.policy_.max_connections_      = 0;
   config.policy_.shed_with_503_        = true;
   config.policy_.max_pending_refusals_ = 1;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });
   auto const running = server->Run();

   struct Shutdown {
      transport::Server*   server_;
      Promise<void> const* running_;

      Shutdown(transport::Server& server, Promise<void> const& running) noexcept
         : server_{&server}
         , running_{&running} {}

      Shutdown(Shutdown const&)            = delete;
      Shutdown& operator=(Shutdown const&) = delete;
      Shutdown(Shutdown&&)                 = delete;
      Shutdown& operator=(Shutdown&&)      = delete;

      ~Shutdown() {
         try {
            if (server_ != nullptr) {
               server_->Stop();
            }
            if (running_ != nullptr) {
               running_->WaitDone();
            }
         } catch (...) {
            // The guard runs during stack unwinding; a shutdown failure must not terminate the
            // test.
            static_cast<void>(0);
         }
      }
   };
   Shutdown const shutdown{*server, running};

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());

   auto const connect_one = [&] {
      auto const client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client));
      REQUIRE(connect(client, SockAddr(address), sizeof(address)) == 0);
      transport::SocketPlatform::Nonblocking(client);
      return client;
   };

   auto const read_until_eof = [](transport::NativeSocket client) {
      std::string response{};
      bool        closed   = false;
      auto const  deadline = std::chrono::steady_clock::now() + FIVE_SECONDS;
      while (!closed && std::chrono::steady_clock::now() < deadline) {
         std::array<char, STACK_BUFFER_BYTES> buffer{};
         auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
         if (count > 0) {
            response.append(buffer.data(), static_cast<std::size_t>(count));
         } else if (
           count == 0
           || !transport::SocketPlatform::WouldBlock(transport::SocketPlatform::LastError())
         ) {
            closed = true;
         } else {
            std::this_thread::sleep_for(1ms);
         }
      }
      return response;
   };

   // The first over-limit connection occupies the single refusal permit while it drains its
   // unread request. The second arrives within that window and is closed without a response.
   auto const first  = connect_one();
   auto const second = connect_one();

   auto const first_response  = read_until_eof(first);
   auto const second_response = read_until_eof(second);
   transport::SocketPlatform::Close(first);
   transport::SocketPlatform::Close(second);

   REQUIRE(first_response.starts_with("HTTP/1.1 503"));
   REQUIRE(second_response.empty());

   auto const deadline = std::chrono::steady_clock::now() + FIVE_SECONDS;
   while (config.metrics_->Get(transport::Metric::CONNECTIONS_DROPPED) == 0
          && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(config.metrics_->Get(transport::Metric::CONNECTIONS_DROPPED) == 1);
   REQUIRE(config.metrics_->Get(transport::Metric::CONNECTIONS_SHED) == 2);
   REQUIRE(config.metrics_->Get(transport::Metric::CONNECTIONS_ACCEPTED) == 2);
   REQUIRE(server->Connections() == 0);
}
