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

#include <jspronet/client/Http2Client.h>

#if JSPRONET_HAS_HTTP2

#   include <jspronet/client/ClientTls.h>
#   include <jspronet/client/Http2Client.h>
#   include <jspronet/client/HttpClient.h>
#   include <jspronet/client/TcpConnector.h>
#   include <jspronet/client/Url.h>
#   include <jspronet/core/AsyncSocket.h>
#   include <jspronet/core/Error.h>
#   include <jspronet/core/SocketPlatform.h>
#   include <jspronet/core/SocketReadiness.h>
#   include <jspronet/http/HttpResponse.h>
#   include <jspronet/server/Server.h>

#   include <promise/Pool.h>
#   include <promise/promise.h>

#   include <catch2/catch_test_macros.hpp>

#   include <array>
#   include <bit>
#   include <chrono>
#   include <cstddef>
#   include <cstdint>
#   include <functional>
#   include <memory>
#   include <mutex>
#   include <optional>
#   include <stdexcept>
#   include <string>
#   include <thread>
#   include <vector>

#   ifdef _WIN32
#      include <ws2tcpip.h>
#   else
#      include <arpa/inet.h>
#      include <netinet/in.h>
#      include <sys/socket.h>
#      include <unistd.h>
#   endif

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

constexpr std::chrono::milliseconds WAIT_BUDGET{5'000};
constexpr std::chrono::milliseconds CONNECT_TIMEOUT{2'000};
constexpr std::chrono::milliseconds HEADER_WAIT_BUDGET{2'000};
constexpr std::chrono::milliseconds DRAIN_WAIT_BUDGET{500};
constexpr std::chrono::milliseconds CLOSE_SLEEP_SHORT{20};
constexpr std::chrono::milliseconds CLOSE_SLEEP_LONG{50};
constexpr std::size_t               LARGE_RESPONSE_BYTES            = 8192;
constexpr std::size_t               SMALL_BODY_LIMIT                = 1024;
constexpr std::size_t               RAW_CHUNK_BYTES                 = 4096;
constexpr std::size_t               CLIENT_PREFACE_PLUS_FRAME_BYTES = 45;
constexpr int                       RAW_SEND_ATTEMPTS               = 5000;
constexpr int                       RAW_ACCEPT_ATTEMPTS             = 5000;

constexpr std::size_t  H2_FRAME_HEADER_BYTES    = 9;
constexpr std::size_t  H2_FRAME_LENGTH_BYTES    = 3;
constexpr std::size_t  H2_FRAME_STREAM_ID_BYTES = 4;
constexpr std::uint8_t H2_FLAG_END_STREAM       = 0x4;
constexpr std::uint8_t H2_HEADERS_END_RESPONSE  = 0x5;
constexpr std::uint8_t H2_RST_STREAM_TYPE       = 0x3;
constexpr std::uint8_t H2_GOAWAY_TYPE           = 0x7;
constexpr std::uint8_t H2_TYPE_HEADERS          = 0x1;

// Static table indexes used by the raw response headers: `:status: 200` and `:status: 404`.
constexpr std::string_view H2_STATUS_200{"\x88", 1};
constexpr std::size_t      H2_STATUS_100_BYTES        = 5;
constexpr std::size_t      H2_GOAWAY_PAYLOAD_BYTES    = 8;
constexpr std::size_t      H2_RST_PAYLOAD_BYTES       = 4;
constexpr std::uint8_t     H2_STATUS_100_LENGTH       = 5;
constexpr std::uint8_t     H2_HEADER_FIELD_LENGTH_100 = 100;
constexpr std::size_t      H2_HEADER_VALUE_REPEAT     = 100;
constexpr std::size_t      H2_SMALL_HEADER_LIMIT      = 32;
constexpr std::uint32_t    H2_STREAM_ID_MASK          = 0x7fffffffU;
constexpr std::uint32_t    BYTE_MASK                  = 0xffU;
constexpr unsigned         BITS_PER_BYTE              = 8;
constexpr std::size_t      H2_SETTINGS_FRAME_BYTES    = 9;
constexpr std::array<char, H2_SETTINGS_FRAME_BYTES>
  SETTINGS{'\0', '\0', '\0', '\x04', '\0', '\0', '\0', '\0', '\0'};

/** @brief Write a big-endian unsigned value of @p BYTES bytes. */
template <std::size_t BYTES>
std::string
BigEndian(std::uint32_t value) {
   std::string out{};
   for (std::size_t i = 0; i < BYTES; ++i) {
      auto const shift = static_cast<unsigned>(BITS_PER_BYTE * (BYTES - 1 - i));
      out.push_back(static_cast<char>((value >> shift) & BYTE_MASK));
   }
   return out;
}

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
sockaddr*
SockAddr(sockaddr_in& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

template <typename T>
T
ValueOf(Promise<T>& promise) {
   auto const deadline = Clock::now() + WAIT_BUDGET;
   while (!promise.Done() && Clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(promise.Done());
   if (promise.Rejected()) {
      std::rethrow_exception(promise.Exception());
   }
   return promise.Value();
}

template <typename T>
transport::TransportError
ErrorOf(Promise<T>& promise) {
   auto const deadline = Clock::now() + WAIT_BUDGET;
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

private:
   mutable std::mutex       mutex_{};
   std::string              negotiated_{};
   std::string              server_name_{};
   std::vector<std::string> alpn_{};
};

transport::HttpClientConfig
H2Config() {
   transport::HttpClientConfig config{};
   config.prior_knowledge_http2_ = true;
   return config;
}

}  // namespace

TEST_CASE("HttpClient sends prior-knowledge h2c requests and multiplexes streams", "[http2]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      if (request.Target() == "/echo") {
         return transport::HttpResponse::Text(transport::Status::OK, request.Raw().body_);
      }
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http2 client test"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness, H2Config()};

   auto base = "http://127.0.0.1:" + std::to_string(server->Port());

   auto first  = client.Get(transport::Url::Parse(base + "/one"));
   auto second = client.Get(transport::Url::Parse(base + "/two"));
   auto third  = client.Get(transport::Url::Parse(base + "/three"));

   auto const one   = ValueOf(first);
   auto const two   = ValueOf(second);
   auto const three = ValueOf(third);
   REQUIRE(one.protocol_ == "h2");
   REQUIRE(one.status_code_ == 200);
   REQUIRE(one.body_ == "/one");
   REQUIRE(two.body_ == "/two");
   REQUIRE(three.body_ == "/three");

   transport::HttpClientRequest post{};
   post.method_ = transport::Method::POST;
   post.url_    = transport::Url::Parse(base + "/echo");
   post.headers_.emplace_back("Content-Type", "text/plain");
   post.body_               = "h2-post-body";
   auto       posted        = client.Send(std::move(post));
   auto const post_response = ValueOf(posted);
   REQUIRE(post_response.protocol_ == "h2");
   REQUIRE(post_response.body_ == "h2-post-body");

   client.Stop();
}

TEST_CASE("HttpClient selects HTTP/2 through ALPN and falls back to HTTP/1.1", "[http2]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http2 alpn test"};
   transport::SocketReadiness readiness{pool};

   auto url =
     transport::Url::Parse("https://127.0.0.1:" + std::to_string(server->Port()) + "/alpn");

   auto                        tls_h2 = std::make_shared<FakeTlsEngine>("h2");
   transport::HttpClientConfig h2_config{};
   h2_config.tls_ = tls_h2;
   transport::HttpClient h2_client{readiness, h2_config};

   auto       h2_request  = h2_client.Get(url);
   auto const h2_response = ValueOf(h2_request);
   REQUIRE(h2_response.protocol_ == "h2");
   REQUIRE(h2_response.body_ == "/alpn");
   REQUIRE(tls_h2->ServerName() == "127.0.0.1");
   REQUIRE(tls_h2->Alpn() == std::vector<std::string>{"h2", "http/1.1"});
   h2_client.Stop();

   auto                        tls_h1 = std::make_shared<FakeTlsEngine>("http/1.1");
   transport::HttpClientConfig h1_config{};
   h1_config.tls_ = tls_h1;
   transport::HttpClient h1_client{readiness, h1_config};

   auto       h1_request  = h1_client.Get(url);
   auto const h1_response = ValueOf(h1_request);
   REQUIRE(h1_response.protocol_ == "http/1.1");
   REQUIRE(h1_response.body_ == "/alpn");
   REQUIRE(tls_h1->Alpn() == std::vector<std::string>{"h2", "http/1.1"});
   h1_client.Stop();

   auto                        tls_off = std::make_shared<FakeTlsEngine>("http/1.1");
   transport::HttpClientConfig off_config{};
   off_config.tls_          = tls_off;
   off_config.enable_http2_ = false;
   transport::HttpClient off_client{readiness, off_config};

   auto       off_request  = off_client.Get(url);
   auto const off_response = ValueOf(off_request);
   REQUIRE(off_response.protocol_ == "http/1.1");
   REQUIRE(off_response.body_ == "/alpn");
   REQUIRE(tls_off->Alpn() == std::vector<std::string>{"http/1.1"});
   off_client.Stop();
}

TEST_CASE("HttpClient rejects an HTTP/2 response past the body limit", "[http2]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(
        transport::Status::OK, std::string(LARGE_RESPONSE_BYTES, 'x')
      );
   });

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"http2 client limit test"};
   transport::SocketReadiness readiness{pool};
   auto                       client_config = H2Config();
   client_config.limits_.body_bytes_        = SMALL_BODY_LIMIT;
   client_config.enable_compression_        = false;
   transport::HttpClient client{readiness, client_config};

   auto url = transport::Url::Parse("http://127.0.0.1:" + std::to_string(server->Port()) + "/big");
   auto request     = client.Get(url);
   auto const error = ErrorOf(request);
   REQUIRE(error.Code() == transport::ErrorCode::TOO_LARGE);
   client.Stop();
}

namespace {

std::string
H2Frame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream, std::string payload) {
   std::string result{};
   result.reserve(H2_FRAME_HEADER_BYTES + payload.size());
   auto const length = static_cast<std::uint32_t>(payload.size());
   result += BigEndian<H2_FRAME_LENGTH_BYTES>(length);
   result.push_back(static_cast<char>(type));
   result.push_back(static_cast<char>(flags));
   result += BigEndian<H2_FRAME_STREAM_ID_BYTES>(stream & H2_STREAM_ID_MASK);
   result.append(payload);
   return result;
}

void
RawSendAll(transport::NativeSocket socket, std::string const& data) {
   std::size_t sent  = 0;
   auto const  bytes = std::span{data};
   for (int attempt = 0; attempt < RAW_SEND_ATTEMPTS && sent < bytes.size(); ++attempt) {
      auto const count = transport::SocketPlatform::Send(socket, bytes.subspan(sent));
      if (count > 0) {
         sent += static_cast<std::size_t>(count);
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }
}

void
WaitForClientHeaders(transport::NativeSocket socket) {
   std::string                       buffer{};
   std::array<char, RAW_CHUNK_BYTES> chunk{};
   auto const                        deadline = Clock::now() + HEADER_WAIT_BUDGET;
   while (Clock::now() < deadline) {
      auto const count = recv(socket, chunk.data(), static_cast<int>(chunk.size()), 0);
      if (count > 0) {
         buffer.append(chunk.data(), static_cast<std::size_t>(count));
         if (buffer.size() >= CLIENT_PREFACE_PLUS_FRAME_BYTES) {
            return;
         }
      } else if (
        count == 0 || !transport::SocketPlatform::WouldBlock(transport::SocketPlatform::LastError())
      ) {
         return;
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }
}

void
WaitForSocketDrain(transport::NativeSocket socket) {
   std::array<char, RAW_CHUNK_BYTES> chunk{};
   auto const                        deadline = Clock::now() + DRAIN_WAIT_BUDGET;
   while (Clock::now() < deadline) {
      auto const count = recv(socket, chunk.data(), static_cast<int>(chunk.size()), 0);
      if (count > 0) {
         continue;
      }
      if (
        count == 0 || !transport::SocketPlatform::WouldBlock(transport::SocketPlatform::LastError())
      ) {
         return;
      }
      std::this_thread::sleep_for(1ms);
   }
}

class RawH2Server {
public:
   explicit RawH2Server(std::function<void(transport::NativeSocket)> handler)
      : listener_{transport::SocketPlatform::Listen(0)} {
      sockaddr_in address{};
#   ifdef _WIN32
      int length = sizeof(address);
#   else
      socklen_t length = sizeof(address);
#   endif
      REQUIRE(getsockname(listener_, SockAddr(address), &length) == 0);
      port_   = ntohs(address.sin_port);
      thread_ = std::thread{[this, handler = std::move(handler)] {
         transport::NativeSocket client = transport::SocketPlatform::INVALID;
         for (int attempt = 0; attempt < RAW_ACCEPT_ATTEMPTS; ++attempt) {
            if (transport::SocketPlatform::Valid(client)) {
               break;
            }
            client = transport::SocketPlatform::Accept(listener_);
            if (!transport::SocketPlatform::Valid(client)) {
               std::this_thread::sleep_for(1ms);
            }
         }
         if (transport::SocketPlatform::Valid(client)) {
            transport::SocketPlatform::Nonblocking(client);
            handler(client);
            transport::SocketPlatform::Close(client);
         }
         transport::SocketPlatform::Close(listener_);
      }};
   }

   RawH2Server(RawH2Server const&)            = delete;
   RawH2Server& operator=(RawH2Server const&) = delete;
   RawH2Server(RawH2Server&&)                 = delete;
   RawH2Server& operator=(RawH2Server&&)      = delete;

   ~RawH2Server() {
      if (thread_.joinable()) {
         thread_.join();
      }
   }

   [[nodiscard]] std::uint16_t Port() const noexcept { return port_; }

private:
   transport::NativeSocket listener_{transport::SocketPlatform::INVALID};
   std::uint16_t           port_{0};
   std::thread             thread_;
};

transport::NativeSocket
ConnectRaw(transport::SocketReadiness& readiness, std::uint16_t port) {
   auto connecting =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", port, CONNECT_TIMEOUT);
   return ValueOf(connecting);
}

std::shared_ptr<transport::AsyncSocket>
OpenH2Socket(transport::SocketReadiness& readiness, std::uint16_t port) {
   return transport::AsyncSocket::Adopt(readiness, ConnectRaw(readiness, port));
}

transport::Http2ClientRequest
SimpleRequest() {
   transport::Http2ClientRequest request{};
   request.scheme_    = "http";
   request.authority_ = "localhost";
   request.path_      = "/";
   return request;
}

}  // namespace

TEST_CASE("Http2ClientConnection handles status changes, stream errors and shutdown", "[http2]") {
   Pool<true, 2>              pool{"http2 client raw test"};
   transport::SocketReadiness readiness{pool};

   SECTION("interim 100 response then final response") {
      RawH2Server server{[&](transport::NativeSocket socket) {
         WaitForClientHeaders(socket);
         std::string out{SETTINGS.data(), SETTINGS.size()};
         out += H2Frame(
           H2_TYPE_HEADERS,
           H2_FLAG_END_STREAM,
           1,
           std::string{
             "\x08\x03"
             "100",
             H2_STATUS_100_BYTES
           }
         );
         out += H2Frame(H2_TYPE_HEADERS, H2_HEADERS_END_RESPONSE, 1, std::string{H2_STATUS_200});
         RawSendAll(socket, out);
         WaitForSocketDrain(socket);
      }};
      auto        connection =
        transport::Http2ClientConnection::Create(OpenH2Socket(readiness, server.Port()));
      auto       request  = SimpleRequest();
      auto       promise  = connection->Request(request);
      auto const response = ValueOf(promise);
      REQUIRE(response.status_code_ == 200);
      connection->Close();
      connection->WaitClosed();
   }

   SECTION("invalid status value rejects the stream") {
      RawH2Server server{[&](transport::NativeSocket socket) {
         WaitForClientHeaders(socket);
         std::string out{SETTINGS.data(), SETTINGS.size()};
         out += H2Frame(
           H2_TYPE_HEADERS,
           H2_HEADERS_END_RESPONSE,
           1,
           std::string{
             "\x08\x03"
             "abc",
             H2_STATUS_100_BYTES
           }
         );
         RawSendAll(socket, out);
         WaitForSocketDrain(socket);
      }};
      auto        connection =
        transport::Http2ClientConnection::Create(OpenH2Socket(readiness, server.Port()));
      auto request = SimpleRequest();
      auto promise = connection->Request(request);
      REQUIRE(ErrorOf(promise).Code() == transport::ErrorCode::HTTP2);
      connection->Close();
      connection->WaitClosed();
   }

   SECTION("GOAWAY and RST_STREAM reject the stream") {
      RawH2Server server{[&](transport::NativeSocket socket) {
         WaitForClientHeaders(socket);
         std::string out{SETTINGS.data(), SETTINGS.size()};
         out += H2Frame(
           H2_GOAWAY_TYPE,
           0,
           0,
           std::string{
             "\x00\x00\x00\x01"
             "\x00\x00\x00\x00",
             H2_GOAWAY_PAYLOAD_BYTES
           }
         );
         out +=
           H2Frame(H2_RST_STREAM_TYPE, 0, 1, std::string{"\x00\x00\x00\x08", H2_RST_PAYLOAD_BYTES});
         RawSendAll(socket, out);
         WaitForSocketDrain(socket);
      }};
      auto        connection =
        transport::Http2ClientConnection::Create(OpenH2Socket(readiness, server.Port()));
      auto request = SimpleRequest();
      auto promise = connection->Request(request);
      REQUIRE(ErrorOf(promise).Code() == transport::ErrorCode::HTTP2);
      REQUIRE(connection->Closed());
      connection->Close();
      connection->WaitClosed();
   }

   SECTION("abrupt connection close rejects pending requests") {
      RawH2Server server{[&](transport::NativeSocket socket) {
         WaitForClientHeaders(socket);
         std::this_thread::sleep_for(CLOSE_SLEEP_SHORT);
      }};
      auto        connection =
        transport::Http2ClientConnection::Create(OpenH2Socket(readiness, server.Port()));
      auto request = SimpleRequest();
      auto promise = connection->Request(request);
      REQUIRE(ErrorOf(promise).Code() == transport::ErrorCode::HTTP2);
      connection->WaitClosed();
   }

   SECTION("request on a closed connection is refused") {
      RawH2Server server{[&](transport::NativeSocket socket) {
         WaitForClientHeaders(socket);
         std::this_thread::sleep_for(CLOSE_SLEEP_LONG);
      }};
      auto        connection =
        transport::Http2ClientConnection::Create(OpenH2Socket(readiness, server.Port()));
      connection->Close();
      connection->WaitClosed();
      auto request = SimpleRequest();
      auto promise = connection->Request(request);
      REQUIRE(ErrorOf(promise).Code() == transport::ErrorCode::STOPPED);
   }

   SECTION("response headers past the limit reject the stream") {
      RawH2Server       server{[&](transport::NativeSocket socket) {
         WaitForClientHeaders(socket);
         std::string payload{H2_STATUS_200};
         payload.push_back('\x00');
         payload.push_back(H2_STATUS_100_LENGTH);
         payload.append("x-big");
         payload.push_back(H2_HEADER_FIELD_LENGTH_100);
         payload.append(H2_HEADER_VALUE_REPEAT, 'a');
         std::string out{SETTINGS.data(), SETTINGS.size()};
         out += H2Frame(H2_TYPE_HEADERS, H2_HEADERS_END_RESPONSE, 1, std::move(payload));
         RawSendAll(socket, out);
         WaitForSocketDrain(socket);
      }};
      transport::Limits limits{};
      limits.header_bytes_ = H2_SMALL_HEADER_LIMIT;
      auto connection      = transport::Http2ClientConnection::Create(
        OpenH2Socket(readiness, server.Port()), limits, transport::Timeouts::Default()
      );
      auto       request      = SimpleRequest();
      auto       promise      = connection->Request(request);
      auto const header_error = ErrorOf(promise);
      bool const header_ok    = header_error.Code() == transport::ErrorCode::TOO_LARGE
                                || header_error.Code() == transport::ErrorCode::HTTP2;
      REQUIRE(header_ok);
      connection->Close();
      connection->WaitClosed();
   }

   SECTION("unknown method tokens, empty methods and invalid headers") {
      RawH2Server server{[&](transport::NativeSocket socket) {
         WaitForClientHeaders(socket);
         std::string out{SETTINGS.data(), SETTINGS.size()};
         out += H2Frame(H2_TYPE_HEADERS, H2_HEADERS_END_RESPONSE, 1, std::string{H2_STATUS_200});
         RawSendAll(socket, out);
         WaitForSocketDrain(socket);
      }};
      auto        connection =
        transport::Http2ClientConnection::Create(OpenH2Socket(readiness, server.Port()));

      auto invalid = SimpleRequest();
      invalid.headers_.emplace_back("Bad\r\nName", "value");
      auto invalid_promise = connection->Request(invalid);
      REQUIRE(ErrorOf(invalid_promise).Code() == transport::ErrorCode::INVALID_HTTP);

      auto unknown         = SimpleRequest();
      unknown.method_      = transport::Method::UNKNOWN;
      unknown.method_raw_  = "FOO";
      auto unknown_promise = connection->Request(unknown);
      REQUIRE(ValueOf(unknown_promise).status_code_ == 200);

      connection->Close();
      connection->WaitClosed();
   }
}

TEST_CASE("Http2ClientConnection treats an empty raw method as GET", "[http2]") {
   Pool<true, 2>              pool{"http2 client empty method test"};
   transport::SocketReadiness readiness{pool};

   RawH2Server server{[&](transport::NativeSocket socket) {
      WaitForClientHeaders(socket);
      std::string out{SETTINGS.data(), SETTINGS.size()};
      out += H2Frame(H2_TYPE_HEADERS, H2_HEADERS_END_RESPONSE, 1, std::string{H2_STATUS_200});
      RawSendAll(socket, out);
      WaitForSocketDrain(socket);
   }};
   auto        connection =
     transport::Http2ClientConnection::Create(OpenH2Socket(readiness, server.Port()));
   auto request    = SimpleRequest();
   request.method_ = transport::Method::UNKNOWN;
   auto promise    = connection->Request(request);
   REQUIRE(ValueOf(promise).status_code_ == 200);
   connection->Close();
   connection->WaitClosed();
}

#endif  // JSPRONET_HAS_HTTP2
