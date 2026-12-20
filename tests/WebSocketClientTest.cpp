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

#include <jspronet/client/TcpConnector.h>
#include <jspronet/client/Url.h>
#include <jspronet/client/WebSocketClient.h>
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketHandshake.h>
#include <jspronet/websocket/WebSocketStream.h>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <unistd.h>
#endif

#include <promise/Pool.h>
#include <promise/promise.h>

#include <catch2/catch_test_macros.hpp>

#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

constexpr std::chrono::milliseconds CONNECT_TIMEOUT{2'000};
constexpr std::size_t               EARLY_FRAME_BYTES = 7;

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
sockaddr*
SockAddr(sockaddr_in& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

template <typename T>
auto
ValueOf(Promise<T>& promise) {
   auto const deadline = Clock::now() + 5000ms;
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
ErrorOf(Promise<T>& promise) {
   auto const deadline = Clock::now() + 5000ms;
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

transport::Url
LocalWs(transport::Server const& server, std::string target = "/chat") {
   return transport::Url::Parse("ws://127.0.0.1:" + std::to_string(server.Port()) + target);
}

}  // namespace

TEST_CASE("WebSocketClient upgrades, exchanges text and binary messages", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        auto raw = request.Raw();
        return Promise<void>{[raw = std::move(raw), socket]() mutable -> Promise<void> {
           auto stream = co_await transport::WebSocketStream::Accept(socket, std::move(raw));
           while (auto message = co_await stream->Read()) {
              if (stream->LastMessageWasBinary()) {
                 co_await stream->WriteBinary(*message);
              } else {
                 co_await stream->WriteText("echo:" + *message);
              }
           }
        }};
     }
   );

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"ws client test"};
   transport::SocketReadiness readiness{pool};

   auto connecting = transport::WebSocketClient::Connect(readiness, LocalWs(*server));
   auto stream     = ValueOf(connecting);
   REQUIRE(stream != nullptr);

   auto write_text = stream->WriteText("hello");
   ValueOf(write_text);
   auto       read_text = stream->Read();
   auto const text      = ValueOf(read_text);
   REQUIRE(text.has_value());
   REQUIRE(text.value_or(std::string{}) == "echo:hello");
   REQUIRE_FALSE(stream->LastMessageWasBinary());

   auto write_binary = stream->WriteBinary(std::string{"\x00\x01\xff", 3});
   ValueOf(write_binary);
   auto       read_binary = stream->Read();
   auto const binary      = ValueOf(read_binary);
   REQUIRE(binary.has_value());
   REQUIRE(binary.value_or(std::string{}) == std::string{"\x00\x01\xff", 3});
   REQUIRE(stream->LastMessageWasBinary());

   stream->Stop();
   REQUIRE(stream->Stopped());
}

TEST_CASE("WebSocketClient keeps frame bytes that follow the 101 response", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        auto raw = request.Raw();
        return Promise<void>{[raw = std::move(raw), socket]() mutable -> Promise<void> {
           std::string response = transport::WebSocketHandshake::Accept(raw);
           response.append(
             "\x81\x05"
             "early",
             EARLY_FRAME_BYTES
           );
           co_await socket->Write(std::move(response));
        }};
     }
   );

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"ws client leftover test"};
   transport::SocketReadiness readiness{pool};

   auto       connecting = transport::WebSocketClient::Connect(readiness, LocalWs(*server));
   auto       stream     = ValueOf(connecting);
   auto       read       = stream->Read();
   auto const text       = ValueOf(read);
   REQUIRE(text.has_value());
   REQUIRE(text.value_or(std::string{}) == "early");
   stream->Stop();
}

TEST_CASE("WebSocketClient rejects an invalid accept token", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnUpgrade(
     [](transport::Server::Request const&, std::shared_ptr<transport::AsyncSocket> socket) {
        return Promise<void>{[socket]() -> Promise<void> {
           co_await socket->Write(
             "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             "Sec-WebSocket-Accept: invalid-token\r\n\r\n"
           );
        }};
     }
   );

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"ws client invalid handshake test"};
   transport::SocketReadiness readiness{pool};

   auto       connecting = transport::WebSocketClient::Connect(readiness, LocalWs(*server));
   auto const error      = ErrorOf(connecting);
   REQUIRE(error.Code() == transport::ErrorCode::INVALID_UPGRADE);
}

TEST_CASE("WebSocketClient rejects wss without a TLS engine", "[client]") {
   Pool<true, 2>              pool{"ws client tls refusal test"};
   transport::SocketReadiness readiness{pool};

   auto       url        = transport::Url::Parse("wss://127.0.0.1:1/chat");
   auto       connecting = transport::WebSocketClient::Connect(readiness, url);
   auto const error      = ErrorOf(connecting);
   REQUIRE(error.Code() == transport::ErrorCode::TLS);
}

namespace {

class WsFakeTlsEngine final : public transport::IClientTlsEngine {
public:
   explicit WsFakeTlsEngine(bool return_transport)
      : return_transport_{return_transport} {}

   Promise<transport::ClientTlsResult> Wrap(
     transport::ClientTlsParams             params,
     std::shared_ptr<transport::ITransport> inner,
     transport::Limits,
     transport::Timeouts
   ) noexcept(false) override {
      server_name_ = params.server_name_;
      alpn_        = params.alpn_protocols_;
      return Promise<transport::ClientTlsResult>::Resolve(
        transport::ClientTlsResult{
          .transport_       = return_transport_ ? std::move(inner) : nullptr,
          .negotiated_alpn_ = "http/1.1",
        }
      );
   }

   [[nodiscard]] bool Secured() const noexcept override { return true; }

   std::string              server_name_{};
   std::vector<std::string> alpn_{};
   bool                     return_transport_{};
};

}  // namespace

TEST_CASE(
  "WebSocketClient rejects non-WebSocket URLs and handles secure upgrade via TLS seam",
  "[client]"
) {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        auto raw = request.Raw();
        return Promise<void>{[raw = std::move(raw), socket]() mutable -> Promise<void> {
           auto stream = co_await transport::WebSocketStream::Accept(socket, std::move(raw));
           co_await stream->WriteText("secure-hello");
        }};
     }
   );

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"ws client secure seam test"};
   transport::SocketReadiness readiness{pool};

   auto invalid_url =
     transport::Url::Parse("http://127.0.0.1:" + std::to_string(server->Port()) + "/");
   auto invalid = transport::WebSocketClient::Connect(readiness, invalid_url);
   REQUIRE(ErrorOf(invalid).Code() == transport::ErrorCode::INVALID_URL);

   auto                              tls = std::make_shared<WsFakeTlsEngine>(true);
   transport::WebSocketClientOptions options{};
   options.tls_ = tls;
   auto url = transport::Url::Parse("wss://127.0.0.1:" + std::to_string(server->Port()) + "/chat");
   auto connecting = transport::WebSocketClient::Connect(readiness, url, options);
   auto stream     = ValueOf(connecting);
   REQUIRE(tls->server_name_ == "127.0.0.1");
   REQUIRE(tls->alpn_ == std::vector<std::string>{"http/1.1"});

   auto read = stream->Read();
   auto text = ValueOf(read);
   REQUIRE(text.has_value());
   REQUIRE(text.value_or(std::string{}) == "secure-hello");
   stream->Stop();

   auto                              null_tls = std::make_shared<WsFakeTlsEngine>(false);
   transport::WebSocketClientOptions null_options{};
   null_options.tls_    = null_tls;
   auto null_connecting = transport::WebSocketClient::Connect(readiness, url, null_options);
   REQUIRE(ErrorOf(null_connecting).Code() == transport::ErrorCode::TLS);
}

TEST_CASE("WebSocketClient reports a closed connection during the handshake", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnUpgrade(
     [](transport::Server::Request const&, std::shared_ptr<transport::AsyncSocket> socket) {
        using namespace std::chrono_literals;
        return Promise<void>{[socket]() -> Promise<void> {
           co_await socket->Write("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
           socket->Stop();
        }};
     }
   );

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"ws client closed handshake test"};
   transport::SocketReadiness readiness{pool};

   auto       connecting = transport::WebSocketClient::Connect(readiness, LocalWs(*server));
   auto const error      = ErrorOf(connecting);
   bool const expected   = error.Code() == transport::ErrorCode::INVALID_HTTP
                           || error.Code() == transport::ErrorCode::INVALID_UPGRADE;
   REQUIRE(expected);
}

TEST_CASE("WebSocketClient reports a stopped socket during the upgrade", "[client]") {
   Pool<true, 2>              pool{"ws client stopped socket test"};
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

   auto connecting =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", port, CONNECT_TIMEOUT);
   auto handle = ValueOf(connecting);
   auto socket = transport::AsyncSocket::Adopt(readiness, handle);
   socket->Stop();

   auto       upgrade  = transport::WebSocketStream::Connect(socket, "127.0.0.1", "/chat");
   auto const deadline = Clock::now() + 5000ms;
   while (!upgrade.Done() && Clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(upgrade.Done());
   REQUIRE(upgrade.Rejected());
   transport::SocketPlatform::Close(listener);
}

TEST_CASE("WebSocketClient rejects a non-101 handshake status", "[client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;

   auto server = transport::Server::Create(config);
   server->OnUpgrade(
     [](transport::Server::Request const&, std::shared_ptr<transport::AsyncSocket> socket) {
        return Promise<void>{[socket]() -> Promise<void> {
           co_await socket->Write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        }};
     }
   );

   auto const  running = server->Run();
   ServerGuard guard{*server, running};

   Pool<true, 2>              pool{"ws client rejected handshake test"};
   transport::SocketReadiness readiness{pool};

   auto connecting = transport::WebSocketClient::Connect(readiness, LocalWs(*server));
   REQUIRE(ErrorOf(connecting).Code() == transport::ErrorCode::INVALID_UPGRADE);
}
