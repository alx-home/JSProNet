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

#define CATCH_CONFIG_ENABLE_BENCHMARKING

#include <jspronet/AsyncSocket.h>
#include <jspronet/HttpRequestParser.h>
#include <jspronet/HttpResponse.h>
#include <jspronet/SocketPlatform.h>
#include <jspronet/SocketReadiness.h>
#include <jspronet/WebSocketHandshake.h>
#include <jspronet/WebSocketProtocol.h>

#include <catch2/benchmark/catch_benchmark.hpp>
#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <sys/socket.h>
#endif

namespace {

using namespace std::chrono_literals;

/** @brief A realistic 2 KiB HTTP/1.1 upgrade request, the shape this library parses per client. */
std::string const kRequest = [] {
   std::string request = "GET /vfrnav/socket HTTP/1.1\r\n"
                         "Host: localhost:8080\r\n"
                         "Upgrade: websocket\r\n"
                         "Connection: Upgrade\r\n"
                         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                         "Sec-WebSocket-Version: 13\r\n"
                         "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) EFB/1.5.1\r\n"
                         "Accept: application/json, text/plain, */*\r\n"
                         "Accept-Encoding: gzip, deflate\r\n"
                         "Accept-Language: en-US,en;q=0.9,fr;q=0.8\r\n"
                         "Cache-Control: no-cache\r\n"
                         "Pragma: no-cache\r\n"
                         "Origin: http://localhost:8080\r\n";
   // Pad with a header of the length a real browser sends, so the request reaches 2 KiB.
   request += "Cookie: ";
   request.append(1800, 'a');
   request += "\r\n\r\n";
   return request;
}();

/** @brief One 1 KiB WebSocket text frame, as it arrives from a browser. */
std::string const kFrame = [] {
   std::string frame = "\x81\xfe\x04\x00";
   frame.append(1024, 'x');
   return frame;
}();

/** @brief A serialized 4 KiB HTTP response, the shape this library writes per request. */
transport::HttpResponse
MakeResponse() {
   transport::HttpResponse response{};
   response.status_  = "200 OK";
   response.headers_ = {
     {"Content-Type", "application/json"},
     {"Cache-Control", "no-store"},
   };
   response.body_.assign(4096, 'r');
   return response;
}

/** @brief Raised when the environment forbids loopback connections. */
class LoopbackUnavailable : public std::runtime_error {
public:
   /** @brief Report that the loopback connection could not be established. */
   explicit LoopbackUnavailable(std::string const& message)
      : std::runtime_error(message) {}
};

/** @brief Connected loopback TCP sockets, closed when the pair goes out of scope. */
class StreamPair {
public:
   /** @brief Create connected loopback TCP sockets. */
   StreamPair() {
      listener_ = transport::SocketPlatform::Listen(0);
      if (!transport::SocketPlatform::Valid(listener_)) {
         throw std::runtime_error("Listen failed");
      }

      sockaddr_in address{};
#ifdef _WIN32
      int length = sizeof(address);
#else
      socklen_t length = sizeof(address);
#endif
      if (getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
         throw std::runtime_error("getsockname failed");
      }

      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      client_                 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      if (!transport::SocketPlatform::Valid(client_)) {
         throw std::runtime_error("socket failed");
      }

      if (connect(client_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
         throw LoopbackUnavailable(
           "loopback connect failed with error " +
           std::to_string(transport::SocketPlatform::LastError())
         );
      }

      server_ = transport::SocketPlatform::Accept(listener_);
      if (!transport::SocketPlatform::Valid(server_)) {
         throw std::runtime_error("accept failed");
      }

      transport::SocketPlatform::Nonblocking(server_);
      transport::SocketPlatform::Nonblocking(client_);
   }

   /** @brief Close the owned sockets. */
   ~StreamPair() {
      for (auto socket : {listener_, client_, server_}) {
         if (transport::SocketPlatform::Valid(socket)) {
            transport::SocketPlatform::Close(socket);
         }
      }
   }

   StreamPair(StreamPair const&)            = delete;
   StreamPair& operator=(StreamPair const&) = delete;

   /** @brief Transfer the server side to the caller. */
   transport::NativeSocket ReleaseServer() noexcept {
      return std::exchange(server_, transport::SocketPlatform::INVALID);
   }

   /** @brief Transfer the client side to the caller. */
   transport::NativeSocket ReleaseClient() noexcept {
      return std::exchange(client_, transport::SocketPlatform::INVALID);
   }

private:
   transport::NativeSocket listener_{transport::SocketPlatform::INVALID};
   transport::NativeSocket client_{transport::SocketPlatform::INVALID};
   transport::NativeSocket server_{transport::SocketPlatform::INVALID};
};

/** @brief Block until a promise settles, so a benchmark can time one whole round trip. */
void
Settle(WPromise<void> const& promise) {
   auto const deadline = std::chrono::steady_clock::now() + 30s;
   while (!promise.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(100us);
   }

   if (!promise.Done()) {
      throw std::runtime_error("Timed out waiting for the promise");
   }
}

/** @brief Block until a value promise settles and return its value. */
template <class T>
T
SettleValue(WPromise<T> const& promise) {
   auto const deadline = std::chrono::steady_clock::now() + 30s;
   while (!promise.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(100us);
   }

   if (!promise.Done()) {
      throw std::runtime_error("Timed out waiting for the promise");
   }

   return promise.Value();
}

}  // namespace

TEST_CASE("Protocol encoding and decoding", "[benchmark]") {
   BENCHMARK("HttpRequestParser::Feed, 2 KiB request") {
      transport::HttpRequestParser parser{};
      auto const                consumed = parser.Feed(std::span<char const>{kRequest});
      return consumed + parser.Request().headers_.size();
   };

   BENCHMARK("HttpRequestParser::Feed, 2 KiB request in 64 B chunks") {
      transport::HttpRequestParser parser{};
      auto const                request = std::span<char const>{kRequest};
      for (std::size_t offset = 0; offset < request.size(); offset += 64) {
         static_cast<void>(parser.Feed(request.subspan(offset, std::min<std::size_t>(64, request.size() - offset))));
      }
      return parser.Request().headers_.size();
   };

   BENCHMARK("WebSocketHandshake::Accept, SHA-1 + Base64") {
      transport::HttpRequestParser parser{};
      static_cast<void>(parser.Feed(std::span<char const>{kRequest}));
      return transport::WebSocketHandshake::Accept(parser.Request()).size();
   };

   BENCHMARK("WebSocketProtocol::Feed, 1 KiB text frame") {
      transport::WebSocketProtocol protocol{};
      return protocol.Feed(std::span<char const>{kFrame}).size();
   };

   BENCHMARK("WebSocketProtocol::QueueText, 1 KiB payload") {
      transport::WebSocketProtocol protocol{};
      protocol.QueueText(std::string(1024, 'x'));
      return protocol.TakeOutput().size();
   };

   BENCHMARK("HttpResponse::Serialize, 4 KiB body") {
      auto const response = MakeResponse();
      return response.Serialize().size();
   };
}

TEST_CASE("Loopback transport", "[benchmark]") {
   Pool<true, 2>              pool{"benchmark pool"};
   transport::SocketReadiness readiness{pool};
   std::unique_ptr<StreamPair> pair;
   try {
      pair = std::make_unique<StreamPair>();
   } catch (LoopbackUnavailable const& error) {
      // Sandboxes and hardened runners can forbid loopback connections: the protocol numbers stay
      // measurable there, so this is a skip rather than a failure.
      SKIP("loopback connections are not permitted here: " << error.what());
   }

   auto server = transport::AsyncSocket::Adopt(readiness, pair->ReleaseServer());
   auto client = transport::AsyncSocket::Adopt(readiness, pair->ReleaseClient());

   BENCHMARK("AsyncSocket round trip, 64 B echo") {
      Settle(client->Write(std::string(64, 'p')));
      auto const echo = SettleValue(server->Read());
      Settle(server->Write(echo));
      return SettleValue(client->Read()).size();
   };

   BENCHMARK("AsyncSocket round trip, 16 KiB echo") {
      Settle(client->Write(std::string(16 * 1024, 'p')));
      auto const echo = SettleValue(server->Read());
      Settle(server->Write(echo));
      return SettleValue(client->Read()).size();
   };

   client->Stop();
   server->Stop();
}
