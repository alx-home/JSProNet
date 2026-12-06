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

#include <jspronet/HttpRequestReader.h>
#include <jspronet/SocketReadiness.h>
#include <jspronet/SocketPlatform.h>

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
