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

#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/core/SocketPlatform.h>

#ifdef _WIN32
#   include <winsock2.h>
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <sys/socket.h>
#endif

#include <catch2/catch_test_macros.hpp>
#include <utils/Pool.h>

#include <chrono>
#include <future>
#include <span>
#include <string_view>
#include <utility>

namespace {

/** @brief Close an owned native socket unless its ownership was transferred. */
class SocketOwner {
public:
   /** @brief Close the owned socket when valid. */
   ~SocketOwner() {
      if (transport::SocketPlatform::Valid(value_)) {
         transport::SocketPlatform::Close(value_);
      }
   }

   /** @brief Transfer native socket ownership to the caller. */
   transport::NativeSocket Release() {
      return std::exchange(value_, transport::SocketPlatform::INVALID);
   }

   transport::NativeSocket value_{transport::SocketPlatform::INVALID};
};

/** @brief Send all bytes on a blocking test socket. */
void
SendAll(transport::NativeSocket socket, std::string_view bytes) {
   std::size_t offset = 0;
   while (offset < bytes.size()) {
      auto const count =
        transport::SocketPlatform::Send(socket, std::span<char const>{bytes}.subspan(offset));
      REQUIRE(count > 0);
      offset += static_cast<std::size_t>(count);
   }
}

}  // namespace

TEST_CASE("HTTP reader handles concurrent clients and preserves upgrade bytes", "[transport]") {
   using namespace std::chrono_literals;
   Pool<true, 2>              pool{"HTTP reader test"};
   transport::SocketReadiness readiness{pool};
   SocketOwner                listener{.value_ = transport::SocketPlatform::Listen(0)};
   sockaddr_in                address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener.value_, reinterpret_cast<sockaddr*>(&address), &length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   SocketOwner slow{.value_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
   REQUIRE(transport::SocketPlatform::Valid(slow.value_));
   REQUIRE(connect(slow.value_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
   SocketOwner slow_server{.value_ = transport::SocketPlatform::Accept(listener.value_)};
   REQUIRE(transport::SocketPlatform::Valid(slow_server.value_));

   SocketOwner fast{.value_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
   REQUIRE(transport::SocketPlatform::Valid(fast.value_));
   REQUIRE(connect(fast.value_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
   SocketOwner fast_server{.value_ = transport::SocketPlatform::Accept(listener.value_)};
   REQUIRE(transport::SocketPlatform::Valid(fast_server.value_));

   auto slow_socket = transport::AsyncSocket::Adopt(readiness, slow_server.Release());
   auto fast_socket = transport::AsyncSocket::Adopt(readiness, fast_server.Release());

   std::promise<std::string> slow_result;
   std::promise<std::string> fast_result;
   auto                      slow_future = slow_result.get_future();
   auto                      fast_future = fast_result.get_future();

   auto slow_read = transport::HttpRequestReader::Read(slow_socket)
                      .Then([&slow_result](transport::HttpRequest const& request) {
                         slow_result.set_value(request.target_);
                      });
   auto fast_read = transport::HttpRequestReader::Read(fast_socket)
                      .Then([&fast_result](transport::HttpRequest const& request) {
                         fast_result.set_value(request.target_ + request.remaining_);
                      });

   std::string const partial = "GET /slow HTTP/1.1\r\nHost:";
   SendAll(slow.value_, partial);
   std::string const upgrade = "GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
                               "Upgrade: websocket\r\n\r\nFRAME";
   SendAll(fast.value_, upgrade);
   REQUIRE(fast_future.wait_for(5s) == std::future_status::ready);
   REQUIRE(fast_future.get() == "/fastFRAME");
   REQUIRE(slow_future.wait_for(0s) == std::future_status::timeout);

   std::string const rest = " localhost\r\n\r\n";
   SendAll(slow.value_, rest);
   REQUIRE(slow_future.wait_for(5s) == std::future_status::ready);
   REQUIRE(slow_future.get() == "/slow");
}

TEST_CASE("A request with a body but no Expect gets no interim response", "[transport]") {
   // The Expect decision only runs when the header block completes separately from the message,
   // which is exactly the case of a request that declares a body. Without an `Expect` header it
   // must skip: writing `100 Continue` to a client that never asked would corrupt the response
   // stream, since the client is not expecting an interim status.
   using namespace std::chrono_literals;
   Pool<true, 2>              pool{"HTTP reader expect test"};
   transport::SocketReadiness readiness{pool};
   SocketOwner                listener{.value_ = transport::SocketPlatform::Listen(0)};
   sockaddr_in                address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener.value_, reinterpret_cast<sockaddr*>(&address), &length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   SocketOwner client{.value_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
   REQUIRE(transport::SocketPlatform::Valid(client.value_));
   REQUIRE(connect(client.value_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
   SocketOwner server{.value_ = transport::SocketPlatform::Accept(listener.value_)};
   REQUIRE(transport::SocketPlatform::Valid(server.value_));

   auto socket = transport::AsyncSocket::Adopt(readiness, server.Release());

   bool decided = false;
   auto read =
     transport::HttpRequestReader::Read(socket, [&decided](transport::HttpRequest const&) {
        decided = true;
        return true;
     });

   // Headers and body are separated in time so the header block is processed on its own. Arriving
   // in one segment they would complete the message in a single `Feed` and the decision would never
   // be reached - which is exactly why a bodyless request does not go through it either.
   SendAll(client.value_, "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n");
   std::this_thread::sleep_for(100ms);
   SendAll(client.value_, "body");

   auto const deadline = std::chrono::steady_clock::now() + 5s;
   while (!read.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }

   REQUIRE(read.Done());
   REQUIRE_FALSE(decided);
   REQUIRE(read.Value().body_ == "body");
}

TEST_CASE("HTTP reader answers Expect according to the header and the callback", "[transport]") {
   using namespace std::chrono_literals;

   SECTION("an Expect value other than 100-continue is ignored") {
      Pool<true, 2>              pool{"HTTP reader expect value"};
      transport::SocketReadiness readiness{pool};
      SocketOwner                listener{.value_ = transport::SocketPlatform::Listen(0)};
      sockaddr_in                address{};
#ifdef _WIN32
      int length = sizeof(address);
#else
      socklen_t length = sizeof(address);
#endif
      REQUIRE(getsockname(listener.value_, reinterpret_cast<sockaddr*>(&address), &length) == 0);
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

      SocketOwner client{.value_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
      REQUIRE(transport::SocketPlatform::Valid(client.value_));
      REQUIRE(connect(client.value_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
      SocketOwner server{.value_ = transport::SocketPlatform::Accept(listener.value_)};
      REQUIRE(transport::SocketPlatform::Valid(server.value_));

      auto socket = transport::AsyncSocket::Adopt(readiness, server.Release());

      bool decided = false;
      auto read =
        transport::HttpRequestReader::Read(socket, [&decided](transport::HttpRequest const&) {
           decided = true;
           return true;
        });

      SendAll(
        client.value_,
        "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n"
        "Expect: 100-continuex\r\n\r\n"
      );
      std::this_thread::sleep_for(100ms);
      SendAll(client.value_, "body");

      auto const deadline = std::chrono::steady_clock::now() + 5s;
      while (!read.Done() && std::chrono::steady_clock::now() < deadline) {
         std::this_thread::sleep_for(1ms);
      }

      REQUIRE(read.Done());
      REQUIRE_FALSE(decided);
      REQUIRE(read.Value().body_ == "body");
   }

   SECTION("Expect: 100-continue with no callback is answered automatically") {
      Pool<true, 2>              pool{"HTTP reader default expect"};
      transport::SocketReadiness readiness{pool};
      SocketOwner                listener{.value_ = transport::SocketPlatform::Listen(0)};
      sockaddr_in                address{};
#ifdef _WIN32
      int length = sizeof(address);
#else
      socklen_t length = sizeof(address);
#endif
      REQUIRE(getsockname(listener.value_, reinterpret_cast<sockaddr*>(&address), &length) == 0);
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

      SocketOwner client{.value_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)};
      REQUIRE(transport::SocketPlatform::Valid(client.value_));
      REQUIRE(connect(client.value_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
      SocketOwner server{.value_ = transport::SocketPlatform::Accept(listener.value_)};
      REQUIRE(transport::SocketPlatform::Valid(server.value_));

      auto socket = transport::AsyncSocket::Adopt(readiness, server.Release());

      auto read = transport::HttpRequestReader::Read(socket);

      SendAll(
        client.value_,
        "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n"
        "Expect: 100-continue\r\n\r\n"
      );

      // The reader writes the interim response before the body has been sent.
      std::array<char, 64> interim{};
      auto const got = recv(client.value_, interim.data(), static_cast<int>(interim.size()), 0);
      REQUIRE(got > 0);
      std::string const text(interim.data(), static_cast<std::size_t>(got));
      REQUIRE(text.starts_with("HTTP/1.1 100 Continue\r\n\r\n"));

      SendAll(client.value_, "body");

      auto const deadline = std::chrono::steady_clock::now() + 5s;
      while (!read.Done() && std::chrono::steady_clock::now() < deadline) {
         std::this_thread::sleep_for(1ms);
      }

      REQUIRE(read.Done());
      REQUIRE(read.Resolved());
      REQUIRE(read.Value().body_ == "body");
   }
}
