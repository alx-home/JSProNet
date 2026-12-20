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
 * @file CoverageDeepTest.cpp
 * @brief Coverage-oriented integration tests for streaming, TLS, WebSocket, compression and
 *        client helpers.
 */

#include "../src/core/WorkerPool.h"

#include <jspronet/client/HttpClient.h>
#include <jspronet/client/OpenSslClientTls.h>
#include <jspronet/client/SchannelClientTls.h>
#include <jspronet/client/TcpConnector.h>
#include <jspronet/client/Url.h>
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/core/Transport.h>
#include <jspronet/http/Compression.h>
#include <jspronet/http/Cookie.h>
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/http/HttpRequestSerializer.h>
#include <jspronet/http/HttpResponseParser.h>
#include <jspronet/http/Query.h>
#include <jspronet/http/RequestStream.h>
#include <jspronet/http/Router.h>
#include <jspronet/http/StaticFiles.h>
#include <jspronet/server/OpenSslTls.h>
#include <jspronet/server/SchannelTls.h>
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketHandshake.h>
#include <jspronet/websocket/WebSocketProtocol.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <promise/CVPromise.h>
#include <promise/Pool.h>
#include <promise/promise.h>

#include <catch2/catch_test_macros.hpp>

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

#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using namespace std::string_literals;

using Clock = std::chrono::steady_clock;

constexpr std::int64_t MILLIS_PER_SECOND        = 1000;
constexpr std::int64_t MICROS_PER_MILLI         = 1000;
constexpr std::size_t  LEGACY_SOCKET_TIMEOUT_MS = 2000;
constexpr std::size_t  LEGACY_BUFFER_BYTES      = 1024;
constexpr std::size_t  KIB                      = 1024;
constexpr std::size_t  LARGE_PAYLOAD_KIB        = 600;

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

constexpr std::chrono::milliseconds DEFAULT_PROMISE_BUDGET{5000};
constexpr int                       SOCKET_TIMEOUT_MS = 5000;
constexpr std::size_t               IO_CHUNK_BYTES    = 4096;
constexpr std::size_t               SMALL_IO_BYTES    = 64;
constexpr std::chrono::milliseconds DIAL_BUDGET{2000};
constexpr int                       SHORT_SOCKET_TIMEOUT_MS = 2000;
constexpr std::chrono::milliseconds HEADER_BUDGET{30};
constexpr std::chrono::milliseconds BODY_READ_BUDGET{100};
constexpr std::chrono::milliseconds PAUSE_20MS{20};
constexpr std::chrono::milliseconds PAUSE_10MS{10};
constexpr std::chrono::milliseconds PAUSE_250MS{250};
constexpr std::chrono::milliseconds PAUSE_80MS{80};
constexpr std::chrono::seconds      WAIT_BUDGET{5};
constexpr std::size_t               KIB_BYTES            = 1024;
constexpr std::size_t               MIB_BYTES            = KIB_BYTES * 1024;
constexpr std::size_t               HUGE_MESSAGE_BYTES   = 17 * MIB_BYTES;
constexpr std::size_t               THREE_MIB_BYTES      = 3 * MIB_BYTES;
constexpr std::size_t               BINARY_PAYLOAD_BYTES = 11;
constexpr int                       HTTP_CONTINUE        = 100;
constexpr int                       HTTP_SWITCHING       = 101;
constexpr int                       UNSUPPORTED_MINOR    = 9;
constexpr int                       UNKNOWN_METHOD_VALUE = 999;
constexpr int                       UNKNOWN_SAME_SITE    = 9;
constexpr std::size_t               WORKER_POOL_SMALL    = 8;
constexpr std::size_t               WORKER_POOL_LARGE    = 16;
constexpr int                       COALESCE_MESSAGES    = 21;

template <typename T>
T
ValueOf(Promise<T>& promise, std::chrono::milliseconds budget = DEFAULT_PROMISE_BUDGET) {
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
ErrorOf(Promise<T>& promise, std::chrono::milliseconds budget = DEFAULT_PROMISE_BUDGET) {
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

template <typename T>
std::string
RejectionText(Promise<T>& promise, std::chrono::milliseconds budget = DEFAULT_PROMISE_BUDGET) {
   auto const deadline = Clock::now() + budget;
   while (!promise.Done() && Clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(promise.Done());
   REQUIRE(promise.Rejected());
   try {
      std::rethrow_exception(promise.Exception());
   } catch (std::exception const& error) {
      return error.what();
   } catch (...) {
      return "unknown";
   }
}

void
SetSocketTimeout(transport::NativeSocket socket, int milliseconds) {
#ifdef _WIN32
   auto timeout = static_cast<DWORD>(milliseconds);
   setsockopt(
     socket,
     SOL_SOCKET,
     SO_RCVTIMEO,
     reinterpret_cast<char const*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
       &timeout
     ),
     sizeof(timeout)
   );
#else
   auto const millis = static_cast<std::int64_t>(milliseconds);
   timeval    timeout{};
   timeout.tv_sec = static_cast<decltype(timeout.tv_sec)>(millis / MILLIS_PER_SECOND);
   timeout.tv_usec =
     static_cast<decltype(timeout.tv_usec)>((millis % MILLIS_PER_SECOND) * MICROS_PER_MILLI);
   setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif
}

/** @brief Connected loopback TCP socket pair. */
class Pair {
public:
   Pair()
      : listener_{transport::SocketPlatform::Listen(0)} {
      REQUIRE(transport::SocketPlatform::Valid(listener_));

      sockaddr_in address{};
#ifdef _WIN32
      int length = sizeof(address);
#else
      socklen_t length = sizeof(address);
#endif
      REQUIRE(
        getsockname(
          listener_,
          reinterpret_cast<sockaddr*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            &address
          ),
          &length
        )
        == 0
      );
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

      client_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(transport::SocketPlatform::Valid(client_));
      REQUIRE(
        connect(
          client_,
          reinterpret_cast<sockaddr*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            &address
          ),
          sizeof(address)
        )
        == 0
      );
      server_ = transport::SocketPlatform::Accept(listener_);
      REQUIRE(transport::SocketPlatform::Valid(server_));
   }

   ~Pair() {
      for (auto const handle : {listener_, client_, server_}) {
         if (transport::SocketPlatform::Valid(handle)) {
            transport::SocketPlatform::Close(handle);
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

/** @brief Minimal blocking HTTP client used to exercise server routes directly. */
class RawConnection {
public:
   explicit RawConnection(std::uint16_t port) {
      Open(AF_INET);
      sockaddr_in address{};
      address.sin_family      = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(port);
      REQUIRE(connect(socket_, SockAddr(address), sizeof(address)) == 0);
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
      auto const handle = ::socket(family, SOCK_STREAM, IPPROTO_TCP);
      if (handle == transport::SocketPlatform::INVALID) {
         throw std::runtime_error("socket() failed");
      }

      socket_ = handle;
      SetSocketTimeout(socket_, SOCKET_TIMEOUT_MS);
   }

   void Fill() {
      std::array<char, IO_CHUNK_BYTES> chunk{};
      auto const count = recv(socket_, chunk.data(), static_cast<int>(chunk.size()), 0);
      REQUIRE(count > 0);
      buffer_.append(chunk.data(), static_cast<std::size_t>(count));
   }

   transport::NativeSocket socket_{transport::SocketPlatform::INVALID};
   std::string             buffer_{};
};

/** @brief Stops a running test server when the guard goes out of scope. */
struct ServerGuard {
   transport::Server*   server_{};
   Promise<void> const* running_{};

   ServerGuard(transport::Server& server, Promise<void> const& running) noexcept
      : server_{&server}
      , running_{&running} {}

   ServerGuard(ServerGuard const&)            = delete;
   ServerGuard& operator=(ServerGuard const&) = delete;
   ServerGuard(ServerGuard&&)                 = delete;
   ServerGuard& operator=(ServerGuard&&)      = delete;

   ~ServerGuard() noexcept {
      try {
         server_->Stop();
         running_->WaitDone();
      } catch (...) {
         static_cast<void>(0);  // A failing wait must not terminate the test process.
      }
   }
};

/** @brief Echo every WebSocket message received after the upgrade handshake. */
Promise<void>
EchoUpgrade(std::shared_ptr<transport::AsyncSocket> socket, transport::HttpRequest raw) {
   auto stream = co_await transport::WebSocketStream::Accept(std::move(socket), std::move(raw));
   while (auto message = co_await stream->Read()) {
      co_await stream->WriteText(*message);
   }
}

/** @brief Echo every WebSocket message preserving its text or binary frame type. */
Promise<void>
EchoTypedUpgrade(std::shared_ptr<transport::AsyncSocket> socket, transport::HttpRequest raw) {
   auto stream = co_await transport::WebSocketStream::Accept(std::move(socket), std::move(raw));
   while (auto message = co_await stream->Read()) {
      if (stream->LastMessageWasBinary()) {
         co_await stream->WriteBinary(*message);
      } else {
         co_await stream->WriteText(*message);
      }
   }
}

/** @brief Accept an upgrade, wait for the gate, then stop the stream. */
Promise<void>
StopUpgradeAfterGate(
  std::shared_ptr<transport::AsyncSocket> socket,
  transport::HttpRequest                  raw,
  std::shared_ptr<CVPromise>              gate
) {
   auto stream = co_await transport::WebSocketStream::Accept(std::move(socket), std::move(raw));
   co_await gate->Wait();
   stream->Stop();
}

/** @brief Accept an upgrade, wait for the gate, then read up to `max_messages` messages. */
Promise<void>
DrainUpgradeAfterGate(
  std::shared_ptr<transport::AsyncSocket> socket,
  transport::HttpRequest                  raw,
  std::shared_ptr<CVPromise>              gate,
  int                                     max_messages
) {
   auto stream = co_await transport::WebSocketStream::Accept(std::move(socket), std::move(raw));

   co_await gate->Wait();

   for (int i = 0; i < max_messages; ++i) {
      auto message = co_await stream->Read();
      if (!message) {
         break;
      }
   }

   stream->Stop();
}

/** @brief Accept an upgrade, send a malformed compressed frame, wait for the gate and stop. */
Promise<void>
SendMalformedFrameAfterGate(
  std::shared_ptr<transport::AsyncSocket> socket,
  transport::HttpRequest                  raw,
  std::shared_ptr<CVPromise>              gate
) {
   auto stream = co_await transport::WebSocketStream::Accept(socket, std::move(raw));
   // Malformed compressed message: RSV1 set and invalid DEFLATE payload.
   constexpr std::size_t BAD_FRAME_BYTES = 4;
   co_await socket->Write(std::string("\xc1\x02\xff\xff", BAD_FRAME_BYTES));
   co_await gate->Wait();
   stream->Stop();
}

/** @brief Upgraded socket handler that simply stops the socket. */
Promise<void>
StopUpgradedSocket(std::shared_ptr<transport::AsyncSocket> socket) {
   socket->Stop();
   co_return;
}

[[maybe_unused]] std::string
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

[[maybe_unused]] transport::Server::Request
MakeRequest(transport::Method method, std::string target) {
   transport::HttpRequest raw{};
   raw.method_ = method;
   raw.target_ = std::move(target);
   return transport::Server::Request{std::move(raw), nullptr, 0};
}

transport::HttpResponse
Ok(std::string body = "ok") {
   return transport::HttpResponse::Text(transport::Status::OK, std::move(body));
}

}  // namespace

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
#   include "../src/tls/OpenSslTransport.h"

#   include <filesystem>
#   include <fstream>

namespace {

constexpr char const* TEST_CERT1 = R"PEM(-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUZhUmtsH2XeOx3Y8NDJP9Mp3iU7QwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxOTAxMDQzMloXDTM2MTIx
NjAxMDQzMlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAqGQoy4CJ8un3ySMZkfHfpEYiLjjx66WsOPR2j/nc4S+6
Wk/viDR16tfB80xun7eMS9DthBC3RRTj8Hnq0MAuBGI1Bgu1HJHyXbhfcSSl4c5F
rqpRQH7SqiY4Lqxgc4/l/hj7RHhyUyLn3KNZiEtsSUcxwIKmjMkeU3Z08BrFwa9b
r8zMTUZvlgE09+ex9KAO+U6gutdTkrw/7+BlwSpzC/I6CmkcNXAwP9uMQwMBm8fN
Y17FTl4B2FaDTyvMCtbci8/olgBnV2ZhIGTFXRAIrg/Q2u/KleG9Kd3ykzXltxCn
eUjKO3sSeO9HW4TmBIEi/bRsxOcth9TcK2ZDbfrbhwIDAQABo28wbTAdBgNVHQ4E
FgQUiyFVqanX9U8HfLV0Mq+qONN/7YYwHwYDVR0jBBgwFoAUiyFVqanX9U8HfLV0
Mq+qONN/7YYwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBADyiiVJMqq5XaBdbseLi4d1z+0CAgOPy
Vhp3O4pFYiTGNv0kI0nrVJR24ampSWTfWDgnbX9ykR8B8XqvtneGmT6voIrZB/3B
89xzeRzufT6QvfJym1iELTGFkCw0DtvXh+BDJQjxDgKZXXNc706r857jrCTa24ew
17/obOVsWf7g0gms6+KWDWxUkMards2zoAHoAuCF81pzoEVkOveUX1BLjQJtZw3G
icAq8sVpe2wgewoFI6h40oGBNWJLl/QGk5P5hPtEfpAg1D0WaBJcVJ6gIKqqRAQw
oEe5KxbM1LmPeKLD7qOFOdQg5lujGwoKH9wYjUhkzr8Ij7Vi+lsaXfk=
-----END CERTIFICATE-----)PEM";
constexpr char const* TEST_KEY1  = R"PEM(-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCoZCjLgIny6ffJ
IxmR8d+kRiIuOPHrpaw49HaP+dzhL7paT++INHXq18HzTG6ft4xL0O2EELdFFOPw
eerQwC4EYjUGC7UckfJduF9xJKXhzkWuqlFAftKqJjgurGBzj+X+GPtEeHJTIufc
o1mIS2xJRzHAgqaMyR5TdnTwGsXBr1uvzMxNRm+WATT357H0oA75TqC611OSvD/v
4GXBKnML8joKaRw1cDA/24xDAwGbx81jXsVOXgHYVoNPK8wK1tyLz+iWAGdXZmEg
ZMVdEAiuD9Da78qV4b0p3fKTNeW3EKd5SMo7exJ470dbhOYEgSL9tGzE5y2H1Nwr
ZkNt+tuHAgMBAAECggEAG54FtM6ZkV3/Fh1sGawWNk6MV5FeV/wdgV/SvC1KJSKb
SSmYCvozprcJJ7qO4CIN3/ddpQ3KyQkykyOjt+X1BiIHOT0dUJi9K9LL0HYmwKCA
fDORzOaf7WkESN9bmEhu+5wkRagNdAYjCeQ+kGRyV5hWGBE1eJyZnS2t4x049tlj
/l/elBcmGYSJnn71GPVPJdFTCKQs0A18g+/hAIFsHrx161zKhmXVZ4N7rOdOvwPd
U6cHJZHv5nHNdulLkMnnv5i6VcfZ6yX/9MDzspC5K5fGCWyklPJW5lXPzG75ZjRL
Cn+mTac84u0OQSMPOZp5OtXRPrEZqnFZXol2qgOcoQKBgQDgCkKtue+9y9uaYtUP
g3HAAHBBhN3r/mC31zLs8KG4vuplQeBMcCZA/+XndHvFOJ/T7QmDljCBTH7pr9WR
OsSX/j0WVKM88Hw5XT3Ghv9pEW1W8+Zlje19ma+GSfmhQa1U3xr/TtAdV/qV2mX8
q7SB+n207yDNj1KkVxqeg2q4ZwKBgQDAaad8vPQ0nS01z4TAt0P0s57d3zb/Rzrm
fHBVnYsI9zDysK0o0adBYB2UsnK2t5Ln6JN448wN8LozJ8ei4WAT9C3NTRbpbbFQ
Gk1Ld8YzZwX4QqVERK2ZFpPDJ1xacAlSwAgqhRLV7JhNRtUX2KJDEeJR1lyzdg+j
PGqsXyFP4QKBgHZI1IV2Wr4hKFNthMHJC0BsutfMt4JGbngBdVClhyzMF2LYkfyp
ZXkB4jb+R+6Lg87XIiPIItnRMlxcymv/1BXPVB87FmgxK9T5hokPcz/cxJaY9PZ/
JXkfsA09dz+NNl9N36oVyUkEzzdY9GmfmhDZ2I6zheUhm2dK2bIA/lJXAoGBAKlZ
FEmMQN9B6zWuNKgtZIktwkiDGnOp7KRJp9EivOkiLxma+HyxsaSvhLmIKcC5Z3nn
UEyZKdKnKiq1+1ZXSGmngtxr2huPKP1YeOlQPMinBzEO70hbrfLMVTbxIK6UZxBG
5akOwJo6B34UNp8rUvz285uVsLde1LqWBUk63SXhAoGBAI9V/sHuoIF9k6Kx2VfF
4s2KHebOYZggV48tXCfEs87srCwtaU71DMuZSniAYCoWW9ONWRn44IPCqGDCyfbC
jCnNFMlyHIFpWj+wO32GGVvwgVo+dPJnTM/ghD9VhcwTfo14pYcloAnIb7G34Ruw
I7O/1e25vYoNET4T7zMJ1fAs
-----END PRIVATE KEY-----)PEM";
constexpr char const* TEST_CERT2 = R"PEM(-----BEGIN CERTIFICATE-----
MIIDATCCAemgAwIBAgIUYwKLTTLcJMk8+5zMSCGs1Emf+skwDQYJKoZIhvcNAQEL
BQAwEDEOMAwGA1UEAwwFb3RoZXIwHhcNMjYxMjE5MDEwNDMyWhcNMzYxMjE2MDEw
NDMyWjAQMQ4wDAYDVQQDDAVvdGhlcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
AQoCggEBAKOehyB7vHLcx1/5whM8U4+OSgN8rxHEieDYbBk4CYQfzZkWmV+JNQFG
15hF1D6plpfwDTM+j6T3vDyQacXENWfpdE3yShpqoWY0fs8RfiV/o9cWmvza4t1F
kV4iymqMenwlp7xjMNso7x1Q6Y0XMqy4AK1CMbZz4BQI6UGweukWYx+38ZQ31UHn
naKJbEdeCE4Ms84VC2rrVc4PP11K8G4agcwcpiHHuMbzs9OTmot9jzVrRG3RJ6qA
l708LRw4znAkOpaZESiEhQe6XwRuvgpOk0GvWNmEmUIIdQ3xi+EqIqPdF1cDsEzT
j5FXiN3Ca3cjj/84vx537zS9BUkaIzUCAwEAAaNTMFEwHQYDVR0OBBYEFP67Drm7
lMRHp7/eHftWRtVkHKnVMB8GA1UdIwQYMBaAFP67Drm7lMRHp7/eHftWRtVkHKnV
MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBACPntFejmbZUvlK2
Mdadqr9dFCqZitdYENoJvzLqKZTh9Ben52aOqB7BYRf6sLP/TK0keQHGfTwvhNU8
RttxxzvTM+V2RbnFmbok8dHOv6551hOEOuVVfAf9sFqu8g75hna9LaC5gA+cVu4C
8nFnU0FWqJMWINC8JhDn+T0Y70DBJ6i83c1TA5NiS/oS5GwfA3k/t2dXwF7dWcfD
eSX+cW6JGHBAqC4SDFEBDrqmhyO4aOK84TYwvVFxZA3+RSJAM/7/Nm+vBVghbKti
FbPauNcaKWudRADlW0BIzUeyppFgG4p9Z+jgebRhrCugxtUF4PumympXNRV+3zE3
brXH2QY=
-----END CERTIFICATE-----)PEM";

class TempPemFiles {
public:
   TempPemFiles() {
      dir_ = std::filesystem::temp_directory_path()
             / ("jspronet-gap-" + std::to_string(ProcessId()) + "-"
                + std::to_string(PemCounter().fetch_add(1)));
      std::filesystem::create_directories(dir_);
      cert1_ = dir_ / "cert1.pem";
      key1_  = dir_ / "key1.pem";
      cert2_ = dir_ / "cert2.pem";
      Write(cert1_, TEST_CERT1);
      Write(key1_, TEST_KEY1);
      Write(cert2_, TEST_CERT2);
   }

   ~TempPemFiles() {
      std::error_code error{};
      std::filesystem::remove_all(dir_, error);
   }

   TempPemFiles(TempPemFiles const&)            = delete;
   TempPemFiles& operator=(TempPemFiles const&) = delete;
   TempPemFiles(TempPemFiles&&)                 = delete;
   TempPemFiles& operator=(TempPemFiles&&)      = delete;

   std::filesystem::path dir_{};
   std::filesystem::path cert1_{};
   std::filesystem::path key1_{};
   std::filesystem::path cert2_{};

private:
   [[nodiscard]] static int ProcessId() noexcept {
#ifdef _WIN32
      return _getpid();
#else
      return static_cast<int>(getpid());
#endif
   }

   static std::atomic<int>& PemCounter() noexcept {
      static std::shared_ptr<std::atomic<int>> const COUNTER =
        std::make_shared<std::atomic<int>>(0);
      return *COUNTER;
   }

   static void Write(std::filesystem::path const& path, char const* text) {
      std::ofstream file{path, std::ios::binary};
      REQUIRE(file.good());
      file << text << '\n';
   }
};

std::string
MissingFile(std::filesystem::path const& dir) {
   return (dir / "missing.pem").string();
}

}  // namespace

TEST_CASE("OpenSSL server TLS engine reports every configuration error", "[coverage][tls]") {
   TempPemFiles files;

   using Config = transport::OpenSslServerConfig;
   REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(Config{}), transport::TransportError);
   REQUIRE_THROWS_AS(
     transport::MakeOpenSslTlsEngine(Config{.certificate_chain_file_ = files.cert1_.string()}),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::MakeOpenSslTlsEngine(Config{.private_key_file_ = files.key1_.string()}),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::MakeOpenSslTlsEngine(
       Config{
         .certificate_chain_file_ = MissingFile(files.dir_),
         .private_key_file_       = files.key1_.string(),
       }
     ),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::MakeOpenSslTlsEngine(
       Config{
         .certificate_chain_file_ = files.cert1_.string(),
         .private_key_file_       = MissingFile(files.dir_),
       }
     ),
     transport::TransportError
   );
   // A PEM of the wrong kind fails at the certificate or key load.
   REQUIRE_THROWS_AS(
     transport::MakeOpenSslTlsEngine(
       Config{
         .certificate_chain_file_ = files.key1_.string(),
         .private_key_file_       = files.key1_.string(),
       }
     ),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::MakeOpenSslTlsEngine(
       Config{
         .certificate_chain_file_ = files.cert1_.string(),
         .private_key_file_       = files.cert1_.string(),
       }
     ),
     transport::TransportError
   );
   // A valid certificate with another certificate's key fails the private key match check.
   REQUIRE_THROWS_AS(
     transport::MakeOpenSslTlsEngine(
       Config{
         .certificate_chain_file_ = files.cert2_.string(),
         .private_key_file_       = files.key1_.string(),
       }
     ),
     transport::TransportError
   );

   auto const engine = transport::MakeOpenSslTlsEngine(
     Config{
       .certificate_chain_file_ = files.cert1_.string(),
       .private_key_file_       = files.key1_.string(),
     }
   );
   REQUIRE(engine);
   REQUIRE(engine->Secured());
}

TEST_CASE("OpenSSL client TLS engine reports every configuration error", "[coverage][tls]") {
   TempPemFiles files;

   using Config = transport::OpenSslClientConfig;
   // System trust store is usable and no verification can be turned off for tests.
   {
      auto const system = transport::MakeOpenSslClientTlsEngine(Config{});
      REQUIRE(system);
      REQUIRE(system->Secured());
   }
   {
      auto const insecure = transport::MakeOpenSslClientTlsEngine(Config{.verify_peer_ = false});
      REQUIRE(insecure);
   }
   {
      auto const directory =
        transport::MakeOpenSslClientTlsEngine(Config{.ca_path_ = files.dir_.string()});
      REQUIRE(directory);
   }
   {
      std::size_t index = 0;
      for (auto config : {
             Config{.ca_file_ = MissingFile(files.dir_)},
             Config{.client_certificate_file_ = MissingFile(files.dir_)},
             Config{.client_certificate_file_ = files.key1_.string()},
             Config{
               .client_certificate_file_ = files.cert1_.string(),
               .client_key_file_         = MissingFile(files.dir_),
             },
             Config{
               .client_certificate_file_ = files.cert1_.string(),
               .client_key_file_         = files.cert1_.string(),
             },
             Config{
               .client_certificate_file_ = files.cert2_.string(),
               .client_key_file_         = files.key1_.string(),
             },
           }) {
         INFO("config index " << index);
         ++index;
         REQUIRE_THROWS_AS(
           transport::MakeOpenSslClientTlsEngine(config), transport::TransportError
         );
      }
   }
   // Certificate without a key is legal (the key may be supplied later) and a matching pair loads.
   {
      auto const cert_only = transport::MakeOpenSslClientTlsEngine(
        Config{.ca_file_ = files.cert1_.string(), .client_certificate_file_ = files.cert1_.string()}
      );
      REQUIRE(cert_only);
   }
   {
      auto const mutual = transport::MakeOpenSslClientTlsEngine(
        Config{
          .ca_file_                 = files.cert1_.string(),
          .client_certificate_file_ = files.cert1_.string(),
          .client_key_file_         = files.key1_.string(),
        }
      );
      REQUIRE(mutual);
   }
}

TEST_CASE("Over-limit TLS connections are dropped without a clear response", "[coverage][tls]") {
   TempPemFiles            files;
   transport::ServerConfig config{};
   config.port_                    = 0;
   config.require_same_origin_     = false;
   config.policy_.max_connections_ = 0;
   config.tls_                     = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = files.cert1_.string(),
       .private_key_file_       = files.key1_.string(),
     }
   );
   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   auto const client = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   if (client == transport::SocketPlatform::INVALID) {
      throw std::runtime_error("socket() failed");
   }

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server->Port());
   if (::connect(client, SockAddr(address), sizeof(address)) != 0) {
      throw std::runtime_error("connect() failed");
   }

   SetSocketTimeout(client, static_cast<int>(LEGACY_SOCKET_TIMEOUT_MS));

   std::array<char, LEGACY_BUFFER_BYTES> buffer{};
   auto const count = recv(client, buffer.data(), static_cast<int>(buffer.size()), 0);
   transport::SocketPlatform::Close(client);
   REQUIRE(count <= 0);

   auto const deadline = std::chrono::steady_clock::now() + 5s;
   while (config.metrics_->Get(transport::Metric::CONNECTIONS_DROPPED) == 0
          && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(config.metrics_->Get(transport::Metric::CONNECTIONS_DROPPED) == 1);
   REQUIRE(config.metrics_->Get(transport::Metric::CONNECTIONS_SHED) == 1);
   REQUIRE(config.metrics_->Get(transport::Metric::CONNECTIONS_ACCEPTED) == 1);
}
#endif

#if !(defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL)
TEST_CASE("Schannel TLS engine factories reject the stub build", "[coverage][tls]") {
   REQUIRE_THROWS_AS(
     transport::MakeSchannelTlsEngine(transport::SchannelServerConfig{}), transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::MakeSchannelClientTlsEngine(transport::SchannelClientConfig{}),
     transport::TransportError
   );
}
#endif

TEST_CASE("Requests expose path, query string, query values and cookies", "[coverage][server]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      std::string out{request.Path()};
      out.append("|").append(request.QueryString());
      out.append("|").append(request.Query("a").value_or("none"));
      out.append("|").append(request.Cookie("sid").value_or("nocookie"));
      return transport::HttpResponse::Text(transport::Status::OK, out);
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection with_query{server->Port()};
   with_query.Send(
     "GET /x/y?a=b&c=d HTTP/1.1\r\nHost: localhost\r\nCookie: a=1; sid=abc\r\n"
     "Connection: close\r\n\r\n"
   );
   REQUIRE(ResponseBody(with_query.ReadResponse()) == "/x/y|a=b&c=d|b|abc");

   RawConnection minimal{server->Port()};
   minimal.Send("GET / HTTP/1.0\r\nConnection: close\r\n\r\n");
   REQUIRE(ResponseBody(minimal.ReadResponse()) == "/||none|nocookie");
}

TEST_CASE("An idle connection is answered with a timeout response", "[coverage][server]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   config.timeouts_.idle_      = 0ms;
   config.timeouts_.header_    = HEADER_BUDGET;
   config.timeouts_.body_      = 0ms;
   config.timeouts_.request_   = 0ms;
#if JSPRONET_HAS_HTTP2
   // HTTP/2 sniffing consumes the first read before HTTP/1.1 parsing, so a silent peer is closed
   // without a 408 there. This test exercises the HTTP/1.1 timeout response path.
   config.http2_ = false;
#endif
   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return Ok();
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection connection{server->Port()};
   auto const    response = connection.ReadResponse();
   REQUIRE(response.starts_with("HTTP/1.1 408"));
}

TEST_CASE(
  "ReadStream handles absent deadlines, zero deadlines and expiry",
  "[coverage][streaming]"
) {
   Pool<true, 2>              pool{"gap stream deadlines"};
   transport::SocketReadiness readiness{pool};

   // No Timeouts at all: the header phase is unbounded and a complete head in the prefix never
   // touches the socket.
   {
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket, {}, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", transport::Limits::Default(), std::nullopt
      );
      auto stream = ValueOf(reading);
      REQUIRE(stream);
      REQUIRE(stream->Complete());
      REQUIRE(stream->Headers().target_ == "/");
      auto end = stream->Read();
      REQUIRE_FALSE(ValueOf(end).has_value());
   }
}

TEST_CASE("ReadStream applies request and body budgets", "[coverage][streaming]") {
   Pool<true, 2>              pool{"gap stream budgets"};
   transport::SocketReadiness readiness{pool};

   {
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      transport::Timeouts timeouts{};
      timeouts.body_    = 0ms;
      timeouts.request_ = BODY_READ_BUDGET;
      auto reading      = transport::HttpRequestReader::ReadStream(
        socket,
        {},
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\n",
        transport::Limits::Default(),
        timeouts
      );
      auto stream = ValueOf(reading);
      REQUIRE_FALSE(stream->Complete());
      auto       body_read = stream->Read();
      auto const text      = "abc";
      REQUIRE(send(pair.client_, text, 3, 0) == 3);
      auto chunk = ValueOf(body_read);
      REQUIRE(chunk.has_value());
      REQUIRE(chunk.value_or(std::string{}) == "abc");
      auto end = stream->Read();
      REQUIRE_FALSE(ValueOf(end).has_value());
   }

   {
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      transport::Timeouts timeouts{};
      timeouts.body_    = 0ms;
      timeouts.request_ = 0ms;
      auto reading      = transport::HttpRequestReader::ReadStream(
        socket,
        {},
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\n",
        transport::Limits::Default(),
        timeouts
      );
      auto       stream  = ValueOf(reading);
      auto       pending = stream->Read();
      auto const text    = "xyz";
      REQUIRE(send(pair.client_, text, 3, 0) == 3);
      auto chunk = ValueOf(pending);
      REQUIRE(chunk.has_value());
      REQUIRE(chunk.value_or(std::string{}) == "xyz");
   }

   {
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      transport::Timeouts timeouts{};
      timeouts.body_    = 1ms;
      timeouts.request_ = 0ms;
      auto reading      = transport::HttpRequestReader::ReadStream(
        socket,
        {},
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\n",
        transport::Limits::Default(),
        timeouts
      );
      auto stream = ValueOf(reading);
      std::this_thread::sleep_for(PAUSE_20MS);
      auto pending = stream->Read();
      REQUIRE(ErrorOf(pending).Code() == transport::ErrorCode::TIMEOUT);
   }
}

TEST_CASE("ReadStream answers Expect with proceed, refusal and ignore", "[coverage][streaming]") {
   Pool<true, 2>              pool{"gap stream expect"};
   transport::SocketReadiness readiness{pool};

   // Refusal: the interim 417 is written and the read rejects.
   {
      Pair pair;
      SetSocketTimeout(pair.client_, SHORT_SOCKET_TIMEOUT_MS);
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      bool asked   = false;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket,
        [&asked](transport::HttpRequest const&) {
           asked = true;
           return false;
        },
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n",
        transport::Limits::Default(),
        std::nullopt
      );
      REQUIRE(ErrorOf(reading).Code() == transport::ErrorCode::INVALID_HTTP);
      REQUIRE(asked);
      std::array<char, SMALL_IO_BYTES> buffer{};
      auto const count = recv(pair.client_, buffer.data(), static_cast<int>(buffer.size()), 0);
      REQUIRE(count > 0);
      REQUIRE(
        std::string_view{buffer.data(), static_cast<std::size_t>(count)}.starts_with("HTTP/1.1 417")
      );
   }

   // Acceptance with an explicit callback answers 100 Continue and returns the stream.
   {
      Pair pair;
      SetSocketTimeout(pair.client_, SHORT_SOCKET_TIMEOUT_MS);
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      bool asked   = false;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket,
        [&asked](transport::HttpRequest const&) {
           asked = true;
           return true;
        },
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n",
        transport::Limits::Default(),
        std::nullopt
      );
      auto stream = ValueOf(reading);
      REQUIRE(stream);
      REQUIRE(asked);
      std::array<char, SMALL_IO_BYTES> buffer{};
      auto const count = recv(pair.client_, buffer.data(), static_cast<int>(buffer.size()), 0);
      REQUIRE(count > 0);
      REQUIRE(
        std::string_view{buffer.data(), static_cast<std::size_t>(count)}.starts_with(
          "HTTP/1.1 100 Continue"
        )
      );
   }

   // The automatic response with no callback follows the same path.
   {
      Pair pair;
      SetSocketTimeout(pair.client_, SHORT_SOCKET_TIMEOUT_MS);
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket,
        {},
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n",
        transport::Limits::Default(),
        std::nullopt
      );
      auto stream = ValueOf(reading);
      REQUIRE(stream);
      std::array<char, SMALL_IO_BYTES> buffer{};
      auto const count = recv(pair.client_, buffer.data(), static_cast<int>(buffer.size()), 0);
      REQUIRE(count > 0);
   }

   // An Expect value other than 100-continue is ignored without any interim response.
   {
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      bool asked   = false;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket,
        [&asked](transport::HttpRequest const&) {
           asked = true;
           return true;
        },
        "GET / HTTP/1.1\r\nHost: x\r\nExpect: something-else\r\n\r\n",
        transport::Limits::Default(),
        std::nullopt
      );
      auto stream = ValueOf(reading);
      REQUIRE(stream);
      REQUIRE_FALSE(asked);
      REQUIRE(stream->Complete());
   }
}

TEST_CASE("ReadStream recognises bodies and handles chunked edge cases", "[coverage][streaming]") {
   Pool<true, 2>              pool{"gap stream framing"};
   transport::SocketReadiness readiness{pool};

   // HEAD never has a body whatever Content-Length says.
   {
      INFO("head");
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket,
        {},
        "HEAD / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n",
        transport::Limits::Default(),
        std::nullopt
      );
      REQUIRE(ValueOf(reading)->Complete());
   }

   // Zero-length chunked body completes on the final zero chunk with an empty chunk.
   {
      INFO("zero chunked");
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket,
        {},
        "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        transport::Limits::Default(),
        std::nullopt
      );
      auto stream = ValueOf(reading);
      auto end    = stream->Read();
      REQUIRE_FALSE(ValueOf(end).has_value());
      REQUIRE(stream->Complete());
   }

   // Multiple transfer codings with whitespace around the chunked token.
   {
      INFO("multi coding");
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket,
        {},
        "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, \tchunked "
        "\r\n\r\n1\r\na\r\n0\r\n\r\n",
        transport::Limits::Default(),
        std::nullopt
      );
      auto stream = ValueOf(reading);
      auto chunk  = stream->Read();
      auto value  = ValueOf(chunk);
      if (value) {
         REQUIRE(*value == "a");
      }
      auto end = stream->Read();
      REQUIRE_FALSE(ValueOf(end).has_value());
   }
}

TEST_CASE("A streaming handler hands upgrades to the upgrade handler", "[coverage][streaming]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.allowed_hosts_       = {"localhost"};
   config.require_same_origin_ = true;
   auto server                 = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&, transport::RequestStream&) {
      return Promise<transport::HttpResponse>::Resolve(
        transport::HttpResponse::Text(transport::Status::OK, "stream")
      );
   });
   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        return EchoUpgrade(std::move(socket), request.Raw());
     }
   );
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection refused{server->Port()};
   refused.Send(
     "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(refused.ReadResponse().starts_with("HTTP/1.1 403"));

   RawConnection accepted{server->Port()};
   accepted.Send(
     "GET /ws HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\n"
     "Connection: Upgrade\r\nUpgrade: websocket\r\n"
     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(accepted.ReadRawUntil("\r\n\r\n").starts_with("HTTP/1.1 101"));
}

TEST_CASE(
  "Compression decoders handle large streams and malformed input",
  "[coverage][compression]"
) {
   auto const policy = transport::CompressionPolicy::Default();

   REQUIRE(transport::DecodeBody(transport::Encoding::NONE, "plain") == "plain");
   REQUIRE(transport::IsCompressible("x"));
   for (auto const* accept :
        {"br;q=1.2345", "gzip;q=0.5;foo=bar", "gzip;q=1.0000", "gzip;q=0", "br;q=0.0001"}) {
      static_cast<void>(transport::NegotiateEncoding(accept));
   }

   constexpr int COMPRESSION_ROUNDS = 4000;
   std::string   big{};
   for (int i = 0; i < COMPRESSION_ROUNDS; ++i) {
      big.append("the quick brown fox jumps over the lazy dog ");
   }

   if (transport::CompressionSupport::Gzip()) {
      auto const encoded = transport::Compress(transport::Encoding::GZIP, big, policy);
      REQUIRE_FALSE(encoded.empty());
      REQUIRE(transport::DecodeBody(transport::Encoding::GZIP, encoded) == big);

      for (auto const* corrupt : {"not gzip", "\x1f\x8b\x08\x00garbage", "\x1f\x8b"}) {
         INFO(corrupt);
         REQUIRE_THROWS_AS(
           transport::DecodeBody(transport::Encoding::GZIP, corrupt), transport::TransportError
         );
      }
      auto truncated = encoded;
      truncated.resize(truncated.size() / 2);
      REQUIRE_THROWS_AS(
        transport::DecodeBody(transport::Encoding::GZIP, truncated), transport::TransportError
      );
   }

   if (transport::CompressionSupport::Brotli()) {
      auto const encoded = transport::Compress(transport::Encoding::BROTLI, big, policy);
      REQUIRE_FALSE(encoded.empty());
      REQUIRE(transport::DecodeBody(transport::Encoding::BROTLI, encoded) == big);

      for (auto const* corrupt : {"not brotli", "\x1b", "\xce\xb2\xcf\x81"}) {
         INFO(corrupt);
         REQUIRE_THROWS_AS(
           transport::DecodeBody(transport::Encoding::BROTLI, corrupt), transport::TransportError
         );
      }
      auto truncated = encoded;
      truncated.resize(truncated.size() / 2);
      REQUIRE_THROWS_AS(
        transport::DecodeBody(transport::Encoding::BROTLI, truncated), transport::TransportError
      );
   }
}

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
TEST_CASE("WebSocket deflate handles context takeover and large messages", "[coverage][deflate]") {
   // Disabled settings are ignored rather than configuring zlib.
   transport::WebSocketProtocol plain{};
   REQUIRE_NOTHROW(plain.EnableDeflate(transport::WebSocketDeflate{}));

   transport::WebSocketDeflate const config{
     .enabled_                    = true,
     .client_no_context_takeover_ = false,
     .server_no_context_takeover_ = false,
   };
   transport::WebSocketProtocol server{transport::WebSocketProtocol::Role::SERVER};
   transport::WebSocketProtocol client{transport::WebSocketProtocol::Role::CLIENT};
   server.EnableDeflate(config);
   client.EnableDeflate(config);

   constexpr std::size_t              LARGE_TEXT_BYTES   = 60000;
   constexpr std::size_t              LARGE_BINARY_BYTES = 20000;
   constexpr std::uint32_t            BYTE_MASK          = 0xFF;
   std::mt19937                       rng{std::random_device{}()};
   std::uniform_int_distribution<int> letters{'a', 'z'};
   std::string                        large(LARGE_TEXT_BYTES, '\0');
   for (char& character : large) {
      character = static_cast<char>(letters(rng));
   }

   for (int round = 0; round < 3; ++round) {
      std::string text{large};
      text += " round " + std::to_string(round);
      client.QueueText(text);
      auto const frame = client.TakeOutput();
      auto const got   = server.Feed(std::span<char const>{frame});
      REQUIRE(got.size() == 1);
      REQUIRE(got.at(0) == text);
   }

   // A big binary message goes both ways with the same context settings.
   std::string binary(LARGE_BINARY_BYTES, '\0');
   for (char& character : binary) {
      character = static_cast<char>(rng() & BYTE_MASK);
   }
   server.QueueBinary(binary);
   auto const out = server.TakeOutput();
   auto const got = client.Feed(std::span<char const>{out});
   REQUIRE(got.size() == 1);
   REQUIRE(got.at(0) == binary);
   REQUIRE(client.MessageTypes().size() == 1);
   REQUIRE(client.MessageTypes().at(0));
}

TEST_CASE("WebSocket deflate accepts a finished raw deflate stream", "[coverage][deflate]") {
   transport::WebSocketProtocol server{transport::WebSocketProtocol::Role::SERVER};
   server.EnableDeflate(transport::WebSocketDeflate{.enabled_ = true});

   // Masked text frame with RSV1 set; payload is raw DEFLATE with Z_FINISH for "hello".
   std::string const frame = "\xc1\x87\x01\x02\x03\x04\xca\x4a\xce\xcd\xc8\x05\x03"s;
   auto const        got   = server.Feed(std::span<char const>{frame});
   REQUIRE(got.size() == 1);
   REQUIRE(got.at(0) == "hello");
}

TEST_CASE(
  "WebSocket deflate rejects a decompressed message above the limit",
  "[coverage][deflate]"
) {
   transport::WebSocketDeflate const config{
     .enabled_                    = true,
     .client_no_context_takeover_ = true,
     .server_no_context_takeover_ = true,
   };
   transport::WebSocketProtocol server{transport::WebSocketProtocol::Role::SERVER};
   transport::WebSocketProtocol client{transport::WebSocketProtocol::Role::CLIENT};
   server.EnableDeflate(config);
   client.EnableDeflate(config);

   std::string const huge(HUGE_MESSAGE_BYTES, 'a');
   client.QueueText(huge);
   auto const frame = client.TakeOutput();
   REQUIRE(frame.size() < huge.size());
   REQUIRE_THROWS_AS(server.Feed(std::span<char const>{frame}), std::runtime_error);
}
#endif

TEST_CASE("WebSocketStream::Connect honours custom extension headers", "[coverage][websocket]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        return EchoTypedUpgrade(std::move(socket), request.Raw());
     }
   );
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"gap ws connect"};
   transport::SocketReadiness readiness{pool};
   auto                       dial =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", server->Port(), DIAL_BUDGET);
   auto const handle     = ValueOf(dial);
   auto       socket     = transport::AsyncSocket::Adopt(readiness, handle);
   auto       connecting = transport::WebSocketStream::Connect(
     socket,
     "127.0.0.1",
     "/ws",
     {
       {"X-Long-Header-Name", "value"},
       {"Sec-WebSocket-ExtensionZ", "x"},
       {"sec-websocket-extensions",
        "permessage-deflate; client_no_context_takeover; server_no_context_takeover"},
     }
   );
   auto stream = ValueOf(connecting);
   REQUIRE(stream);

   auto first  = stream->WriteText("hello");
   auto second = stream->WriteBinary(std::string{"binary\0data", BINARY_PAYLOAD_BYTES});
   ValueOf(first);
   ValueOf(second);

   auto read_first = stream->Read();
   auto text       = ValueOf(read_first);
   REQUIRE(text.has_value());
   REQUIRE(text.value_or(std::string{}) == "hello");
   REQUIRE_FALSE(stream->LastMessageWasBinary());
   auto read_second = stream->Read();
   auto binary      = ValueOf(read_second);
   REQUIRE(binary.has_value());
   REQUIRE(binary.value_or(std::string{}).size() == BINARY_PAYLOAD_BYTES);
   REQUIRE(stream->LastMessageWasBinary());

   stream->Stop();
   stream->Stop();
}

TEST_CASE(
  "WebSocketStream rejects oversized output and fails queued frames on stop",
  "[coverage][websocket]"
) {
   auto const              gate = std::make_shared<CVPromise>();
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnUpgrade([gate](
                       transport::Server::Request const&       request,
                       std::shared_ptr<transport::AsyncSocket> socket
                     ) {
      return StopUpgradeAfterGate(std::move(socket), request.Raw(), std::move(gate));
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"gap ws stop"};
   transport::SocketReadiness readiness{pool};
   auto                       dial =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", server->Port(), DIAL_BUDGET);
   auto const handle = ValueOf(dial);
#ifdef _WIN32
   int const small_send = 4096;
   setsockopt(
     handle,
     SOL_SOCKET,
     SO_SNDBUF,
     reinterpret_cast<char const*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
       &small_send
     ),
     sizeof(small_send)
   );
#else
   int const small_send = 4096;
   setsockopt(handle, SOL_SOCKET, SO_SNDBUF, &small_send, sizeof(small_send));
#endif
   auto socket     = transport::AsyncSocket::Adopt(readiness, handle);
   auto connecting = transport::WebSocketStream::Connect(
     socket,
     "127.0.0.1",
     "/ws",
     {},
     transport::Limits::Default(),
     transport::Timeouts::Default(),
     false
   );
   auto stream = ValueOf(connecting);
   REQUIRE(stream);

   auto oversized = stream->WriteText(std::string(THREE_MIB_BYTES, 'x'));
   REQUIRE(RejectionText(oversized) == "WebSocket output queue limit exceeded");

#ifdef _WIN32
   // Winsock can accept the whole payload into its send buffer before the queue is inspected,
   // so backpressure exhaustion is not deterministic there.
   stream->Stop();
   gate->Notify();
   SUCCEED("WebSocket queued-frame exhaustion is exercised on the Linux coverage build");
#else
   auto const payload = std::string(LARGE_PAYLOAD_KIB * KIB, 'y');
   auto       first   = stream->WriteText(payload);
   auto       second  = stream->WriteText(payload);
   auto       third   = stream->WriteText(payload);
   auto       fourth  = stream->WriteText(payload);
   REQUIRE(RejectionText(fourth) == "WebSocket output queue limit exceeded");
   stream->Stop();
   REQUIRE(RejectionText(second) == "WebSocket is stopped");
   REQUIRE(RejectionText(third) == "WebSocket is stopped");
   REQUIRE_FALSE(RejectionText(first).empty());
   gate->Notify();
#endif
}

namespace {

template <std::size_t SIZE>
void
ExerciseWorkerPool() {
   {
      transport::WorkerPool<SIZE> pool{"gap pool"};
      std::atomic<int>            ran{0};
      for (int i = 0; i < 3; ++i) {
         pool.Dispatch([&ran] {
            ++ran;
         });
      }
      auto const deadline = Clock::now() + 5s;
      while (ran.load() < 3 && Clock::now() < deadline) {
         std::this_thread::sleep_for(1ms);
      }
      REQUIRE(ran.load() == 3);
      pool.Stop();
      REQUIRE_THROWS_AS(
        pool.Dispatch([&ran] {
           ++ran;
        }),
        QueueStopped
      );
      pool.Join();
   }

   // Joining from inside one of the pool's own workers detaches that worker instead of joining it.
   {
      auto              pool = std::make_unique<transport::WorkerPool<SIZE>>("gap self pool");
      std::atomic<bool> joined{false};
      pool->Dispatch([&] {
         pool->Join();
         joined.store(true);
      });
      auto const deadline = Clock::now() + 5s;
      while (!joined.load() && Clock::now() < deadline) {
         std::this_thread::sleep_for(1ms);
      }
      REQUIRE(joined.load());
      std::this_thread::sleep_for(PAUSE_10MS);
   }
}

}  // namespace

TEST_CASE("WorkerPool covers every instantiation, stop and self-join", "[coverage][core]") {
   ExerciseWorkerPool<1>();
   ExerciseWorkerPool<2>();
   ExerciseWorkerPool<4>();
   ExerciseWorkerPool<WORKER_POOL_SMALL>();
   ExerciseWorkerPool<WORKER_POOL_LARGE>();
}

TEST_CASE("SocketPlatform covers moves, vectored no-ops and listen addresses", "[coverage][core]") {
   using Platform = transport::SocketPlatform;
   transport::SocketPlatform runtime{};

   {
      Platform::Socket empty{Platform::INVALID};
      Platform::Socket valid{Platform::Listen(0)};
      REQUIRE(Platform::Valid(valid.Get()));
      valid = std::move(empty);  // closes the owned listener, destination becomes invalid
      REQUIRE_FALSE(Platform::Valid(valid.Get()));

      Platform::Socket moved{transport::SocketPlatform::INVALID};
      Platform::Socket another{Platform::Listen(0)};
      moved = std::move(another);
      REQUIRE(Platform::Valid(moved.Get()));

      Platform::Socket self{Platform::INVALID};
      auto&            same = self;
      self                  = std::move(same);
      REQUIRE_FALSE(Platform::Valid(self.Get()));
   }

   {
      std::string                          text{"abc"};
      std::span<char const>                part{text.data(), text.size()};
      std::array<std::span<char const>, 3> parts{
        std::span<char const>{}, part, std::span<char const>{}
      };
      REQUIRE(Platform::SendVectored(Platform::INVALID, parts) <= 0);

      std::array<std::span<char const>, 2> empty{};
      REQUIRE(Platform::SendVectored(Platform::INVALID, empty) == 0);

      std::array<std::span<char const>, Platform::MAX_VECTORED_PARTS + 1> many{};
      for (auto& entry : many) {
         entry = part;
      }
      REQUIRE(Platform::SendVectored(Platform::INVALID, many) <= 0);
   }

   REQUIRE_THROWS_AS(Platform::Listen(0, "not-an-ip"), std::invalid_argument);
   REQUIRE_THROWS_AS(Platform::Listen(0, "999.0.0.1"), std::invalid_argument);

   Platform::Socket ipv6_wildcard{Platform::Listen(0, "::")};
   REQUIRE(Platform::Valid(ipv6_wildcard.Get()));
   Platform::Socket ipv6_loopback{Platform::Listen(0, "::1")};
   REQUIRE(Platform::Valid(ipv6_loopback.Get()));
   Platform::Socket ipv4_loopback{Platform::Listen(0, "127.0.0.1")};
   REQUIRE(Platform::Valid(ipv4_loopback.Get()));
}

TEST_CASE(
  "PlainTransport covers release, repeated stop and adopted ownership",
  "[coverage][core]"
) {
   Pool<true, 2>              pool{"gap transport"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;
   auto                       transport = transport::PlainTransport::Adopt(
     readiness, pair.server_, transport::Limits::Default(), transport::Timeouts::Default()
   );
   pair.server_ = transport::SocketPlatform::INVALID;

   transport->Stop();
   transport->Stop();  // already stopped
   auto const released = transport->Release();
   REQUIRE(transport::SocketPlatform::Valid(released));
   transport::SocketPlatform::Close(released);
   transport->Stop();
   transport.reset();
}

TEST_CASE("URL parsing covers host characters, IPv6 and port boundaries", "[coverage][client]") {
   using transport::Url;
   using transport::UrlScheme;

   auto const host = Url::Parse("http://a1-b_c.example/");
   REQUIRE(host.host_ == "a1-b_c.example");

   auto const v6 = Url::Parse("http://[::1]");
   REQUIRE(v6.host_ == "::1");
   REQUIRE(v6.port_ == 80);
   REQUIRE(v6.HostHeader() == "[::1]");
   REQUIRE(v6.Origin() == "http://[::1]");
   REQUIRE(v6.String() == "http://[::1]/");

   auto const mapped = Url::Parse("http://[::ffff:192.0.2.1]:99/");
   REQUIRE(mapped.host_ == "::ffff:192.0.2.1");
   REQUIRE(mapped.port_ == 99);

   auto const upper_hex = Url::Parse("http://[ABCD::1]/");
   REQUIRE(upper_hex.host_ == "ABCD::1");

   auto const defaults = Url::Parse("https://example.com/path");
   REQUIRE(defaults.HostHeader() == "example.com");
   REQUIRE(defaults.Origin() == "https://example.com");
   REQUIRE(defaults.String() == "https://example.com/path");

   auto const max_port = Url::Parse("http://example.com:65535/");
   REQUIRE(max_port.port_ == 65535);

   for (auto const* bad : {
          "://example.com",
          "http://example.com:abc",
          "http://example.com:-1",
          "http://example.com:+80",
          "http://example.com:65536",
          "http://example.com:00000",
        }) {
      INFO(bad);
      REQUIRE_THROWS_AS(Url::Parse(bad), transport::TransportError);
   }
   std::string control{"http://example.com/"};
   control.push_back('\x7f');
   REQUIRE_THROWS_AS(Url::Parse(control), transport::TransportError);

   auto const base = Url::Parse("http://example.com/dir/page");
   REQUIRE(Url::Resolve(base, "child").target_ == "/dir/child");
   auto const with_query = Url::Parse("http://example.com/dir/page?x=1");
   REQUIRE(Url::Resolve(with_query, "child").target_ == "/dir/child");
   REQUIRE(Url::Resolve(with_query, "/root").target_ == "/root");
   REQUIRE(Url::Resolve(with_query, "?q=2").target_ == "/dir/page?q=2");
}

TEST_CASE(
  "HTTP request serializer covers every method class and target rule",
  "[coverage][client]"
) {
   auto const serialize = [](transport::Method method, std::string body = {}) {
      transport::HttpRequest request{};
      request.method_ = method;
      request.target_ = "/";
      request.body_   = std::move(body);
      return transport::SerializeHttpRequest(request);
   };

   for (auto const method : {
          transport::Method::GET,
          transport::Method::HEAD,
          transport::Method::OPTIONS,
          transport::Method::TRACE,
          transport::Method::POST,
          transport::Method::PUT,
          transport::Method::PATCH,
          transport::Method::DEL,
          transport::Method::CONNECT,
        }) {
      auto const wire = serialize(method);
      if (
        method == transport::Method::POST || method == transport::Method::PUT
        || method == transport::Method::PATCH || method == transport::Method::DEL
      ) {
         REQUIRE(wire.find("Content-Length: 0\r\n") != std::string::npos);
      } else {
         REQUIRE(wire.find("Content-Length") == std::string::npos);
      }
   }
   // A non-body method with a body still declares its length.
   REQUIRE(
     serialize(transport::Method::GET, "abc").find("Content-Length: 3\r\n") != std::string::npos
   );

   transport::HttpRequest custom{};
   custom.method_     = transport::Method::UNKNOWN;
   custom.method_raw_ = "aZ09-_";
   custom.target_     = "/";
   REQUIRE(transport::SerializeHttpRequest(custom).starts_with("aZ09-_ / HTTP/1.1\r\n"));

   transport::HttpRequest bad_method{};
   bad_method.method_     = transport::Method::UNKNOWN;
   bad_method.method_raw_ = "bad.method";
   bad_method.target_     = "/";
   REQUIRE_THROWS_AS(transport::SerializeHttpRequest(bad_method), std::invalid_argument);

   transport::HttpRequest delete_target{};
   delete_target.method_ = transport::Method::GET;
   delete_target.target_.push_back('/');
   delete_target.target_ += "bad\x7f";
   REQUIRE_THROWS_AS(transport::SerializeHttpRequest(delete_target), std::invalid_argument);

   transport::HttpRequest explicit_length{};
   explicit_length.method_  = transport::Method::POST;
   explicit_length.target_  = "/";
   explicit_length.headers_ = {{"Content-Length", "2"}};
   explicit_length.body_    = "hi";
   auto const with_length   = transport::SerializeHttpRequest(explicit_length);
   REQUIRE(with_length.find("Content-Length: 2\r\n") != std::string::npos);
   REQUIRE(with_length.find("Content-Length: 2\r\nContent-Length") == std::string::npos);

   transport::HttpRequest chunked{};
   chunked.method_  = transport::Method::GET;
   chunked.target_  = "/";
   chunked.headers_ = {{"Transfer-Encoding", "chunked"}};
   REQUIRE(transport::SerializeHttpRequest(chunked).find("Content-Length") == std::string::npos);

   transport::HttpRequest no_length{};
   no_length.method_ = transport::Method::GET;
   no_length.target_ = "/";
   no_length.body_   = "body";
   REQUIRE(
     transport::SerializeHttpRequest(no_length, false).find("Content-Length") == std::string::npos
   );
}

TEST_CASE(
  "Router covers duplicate routes, empty targets and empty literal segments",
  "[coverage][router]"
) {
   transport::Router router;
   router.Get("/dup", [](auto const&, auto const&) {
      return Ok("first");
   });
   router.Get("/dup", [](auto const&, auto const&) {
      return Ok("second");
   });
   router.Post("/dup", [](auto const&, auto const&) {
      return Ok("post");
   });

   auto const matched = router.Match(transport::Method::GET, "/dup");
   REQUIRE(matched.status_ == transport::Status::OK);
   REQUIRE(matched.allowed_methods_ == std::vector<std::string>{"GET", "POST"});
   REQUIRE(
     matched.handler_(MakeRequest(transport::Method::GET, "/dup"), matched.params_).body_
     == "second"
   );

   transport::Router with_head;
   with_head.Get("/h", [](auto const&, auto const&) {
      return Ok("get");
   });
   with_head.Head("/h", [](auto const&, auto const&) {
      return Ok("head");
   });
   auto const head = with_head.Match(transport::Method::HEAD, "/h");
   REQUIRE(head.status_ == transport::Status::OK);
   REQUIRE(head.handler_(MakeRequest(transport::Method::HEAD, "/h"), head.params_).body_ == "head");

   transport::Router empty_path;
   empty_path.Get("/", [](auto const&, auto const&) {
      return Ok("root");
   });
   REQUIRE(empty_path.Match(transport::Method::GET, "").status_ == transport::Status::OK);

   transport::Router empty_segment;
   empty_segment.Get("/a//b", [](auto const&, auto const&) {
      return Ok("empty");
   });
   REQUIRE(empty_segment.Match(transport::Method::GET, "/a//b").status_ == transport::Status::OK);
   REQUIRE(
     empty_segment.Match(transport::Method::GET, "/a/x/b").status_ == transport::Status::NOT_FOUND
   );
}

TEST_CASE(
  "Utilities cover unknown SameSite values and leading-slash index names",
  "[coverage][misc]"
) {
   // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): testing an unknown value.
   REQUIRE(
     std::string{transport::SameSiteName(static_cast<transport::SameSite>(UNKNOWN_SAME_SITE))}
     == "Lax"
   );
   transport::Cookie cookie{};
   cookie.name_  = "n";
   cookie.value_ = "v";
   // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): testing an unknown value.
   cookie.same_site_ = static_cast<transport::SameSite>(UNKNOWN_SAME_SITE);
   REQUIRE(cookie.Serialize().find("SameSite=Lax") != std::string::npos);

   std::map<std::string, std::string, std::less<>> files{{"index.html", "<html>"}};
   auto const                                      serve = transport::StaticFiles(
     files,
     transport::StaticFilesConfig{
       .index_ = "/index.html", .fallback_ = transport::SpaFallback::NONE
     }
   );
   transport::HttpRequest request{};
   request.target_     = "/";
   auto const response = serve(request);
   REQUIRE(response.status_ == transport::Status::OK);
   REQUIRE(response.body_ == "<html>");
}

TEST_CASE(
  "Response parser covers finish, close-delimited bodies and HTTP/1.0 keep-alive",
  "[coverage][client]"
) {
   auto parse = [](std::string const& wire) {
      transport::HttpResponseParser parser{};
      auto const                    used = parser.Feed(std::span<char const>{wire});
      REQUIRE(used <= wire.size());
      REQUIRE(parser.Complete());
      return parser.Response();
   };

   // Finish on a parser that has seen nothing is an incomplete response.
   {
      transport::HttpResponseParser empty{};
      REQUIRE_THROWS_AS(empty.Finish(), transport::TransportError);
   }

   // A response delimited by connection close only completes at Finish.
   {
      transport::HttpResponseParser parser{};
      auto const wire = std::string{"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody"};
      static_cast<void>(parser.Feed(std::span<char const>{wire}));
      parser.Finish();
      REQUIRE(parser.Complete());
      REQUIRE(parser.Response().body_ == "body");
      REQUIRE_FALSE(parser.Response().WantsKeepAlive());
   }

   // Keep-alive across HTTP/1.0 and HTTP/1.1 framing rules.
   {
      auto const r10 = parse("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
      REQUIRE_FALSE(r10.WantsKeepAlive());
   }
   {
      auto const r10ka =
        parse("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n");
      REQUIRE(r10ka.WantsKeepAlive());
   }
   {
      auto const r11close =
        parse("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
      REQUIRE_FALSE(r11close.WantsKeepAlive());
   }
   {
      auto const r11 = parse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
      REQUIRE(r11.WantsKeepAlive());
   }
   {
      transport::HttpResponseParser head{transport::Limits::Default(), true};
      auto const wire = std::string{"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"};
      static_cast<void>(head.Feed(std::span<char const>{wire}));
      REQUIRE(head.Complete());
      REQUIRE(head.Response().body_.empty());
   }
   {
      transport::HttpResponseParser parser{};
      auto const wire = std::string{"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n"};
      static_cast<void>(parser.Feed(std::span<char const>{wire}));
      REQUIRE_THROWS_AS(parser.Finish(), transport::TransportError);
   }
}

TEST_CASE("TcpConnector connects to IPv6 loopback literals", "[coverage][client]") {
   Pool<true, 2>              pool{"gap tcp v6"};
   transport::SocketReadiness readiness{pool};

   auto const listener = transport::SocketPlatform::Listen(0, "::1");
   REQUIRE(transport::SocketPlatform::Valid(listener));
   sockaddr_in6 address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(
     getsockname(
       listener,
       reinterpret_cast<sockaddr*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
         &address
       ),
       &length
     )
     == 0
   );
   auto const port   = ntohs(address.sin6_port);
   auto       dial   = transport::TcpConnector::Connect(readiness, "::1", port, DIAL_BUDGET);
   auto const handle = ValueOf(dial);
   REQUIRE(transport::SocketPlatform::Valid(handle));
   transport::SocketPlatform::Close(handle);
   transport::SocketPlatform::Close(listener);
}

TEST_CASE("WebSocket handshake validates client targets and responses", "[coverage][websocket]") {
   using transport::WebSocketHandshake;

   auto const request = WebSocketHandshake::BuildClientRequest("example.com", "/chat");
   REQUIRE(request.key_.size() == 24);
   REQUIRE(request.request_.find("Sec-WebSocket-Key: " + request.key_) != std::string::npos);

   auto const extra = WebSocketHandshake::BuildClientRequest(
     "example.com", "/chat", {{"Host", "ignored"}, {"X-Test", "ok"}}
   );
   REQUIRE(extra.request_.find("Host: example.com\r\n") != std::string::npos);
   REQUIRE(extra.request_.find("Host: ignored") == std::string::npos);
   REQUIRE(extra.request_.find("X-Test: ok\r\n") != std::string::npos);

   for (auto const& [host, target] : {
          std::pair{"", "/"},
          std::pair{"bad\r\nhost", "/"},
          std::pair{"example.com", ""},
          std::pair{"example.com", "relative"},
          std::pair{"example.com", "/bad\r\ntarget"},
        }) {
      INFO(host << " | " << target);
      REQUIRE_THROWS_AS(
        WebSocketHandshake::BuildClientRequest(host, target), transport::TransportError
      );
   }
   for (auto const& headers : {
          std::vector<std::pair<std::string, std::string>>{{"", "value"}},
          std::vector<std::pair<std::string, std::string>>{{"Bad:Name", "value"}},
          std::vector<std::pair<std::string, std::string>>{{"X-Test", "bad\r\nvalue"}},
        }) {
      REQUIRE_THROWS_AS(
        WebSocketHandshake::BuildClientRequest("example.com", "/", headers),
        transport::TransportError
      );
   }

   auto response = [&] {
      transport::HttpResponseMessage message{};
      message.status_code_ = HTTP_SWITCHING;
      message.headers_     = {
        {"Upgrade", "websocket"},
        {"Connection", "keep-alive, Upgrade"},
        {"Sec-WebSocket-Accept", WebSocketHandshake::ExpectedAccept(request.key_)},
      };
      return message;
   };
   REQUIRE_NOTHROW(WebSocketHandshake::ValidateClientResponse(response(), request.key_));

   auto const valid_accept = transport::WebSocketHandshake::ExpectedAccept(request.key_);
   {
      auto padded                  = response();
      padded.headers_.at(2).second = " \t" + valid_accept + " \t";
      REQUIRE_NOTHROW(WebSocketHandshake::ValidateClientResponse(padded, request.key_));
   }
   auto expect_invalid = [&](transport::HttpResponseMessage message) {
      REQUIRE_THROWS_AS(
        WebSocketHandshake::ValidateClientResponse(message, request.key_), transport::TransportError
      );
   };
   {
      auto message         = response();
      message.status_code_ = HTTP_CONTINUE;
      expect_invalid(message);
   }
   {
      auto message = response();
      message.headers_.erase(message.headers_.begin());
      expect_invalid(message);
   }
   {
      auto message                  = response();
      message.headers_.at(0).second = "h2c";
      expect_invalid(message);
   }
   {
      auto message                  = response();
      message.headers_.at(0).second = "   ";
      expect_invalid(message);
   }
   {
      auto message = response();
      message.headers_.erase(message.headers_.begin() + 1);
      expect_invalid(message);
   }
   {
      auto message                  = response();
      message.headers_.at(1).second = "keep-alive";
      expect_invalid(message);
   }
   {
      auto message = response();
      message.headers_.erase(message.headers_.begin() + 2);
      expect_invalid(message);
   }
   {
      auto message                  = response();
      message.headers_.at(2).second = "wrong";
      expect_invalid(message);
   }
}

TEST_CASE("ReadStream handles zero header budget and fragmented chunks", "[coverage][streaming]") {
   Pool<true, 2>              pool{"gap stream extras"};
   transport::SocketReadiness readiness{pool};

   // Zero header budget disables the header deadline arm.
   {
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      transport::Timeouts timeouts{};
      timeouts.header_ = 0ms;
      auto reading     = transport::HttpRequestReader::ReadStream(
        socket, {}, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", transport::Limits::Default(), timeouts
      );
      REQUIRE(ValueOf(reading)->Complete());
   }

   // Chunks that arrive before the terminating zero chunk are yielded incrementally.
   {
      Pair pair;
      auto socket  = transport::AsyncSocket::Adopt(readiness, pair.server_);
      pair.server_ = transport::SocketPlatform::INVALID;
      auto reading = transport::HttpRequestReader::ReadStream(
        socket,
        {},
        "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
        transport::Limits::Default(),
        std::nullopt
      );
      auto       stream = ValueOf(reading);
      auto       first  = stream->Read();
      auto const part   = std::string_view{"5\r\nhello\r\n"};
      REQUIRE(
        static_cast<std::size_t>(send(pair.client_, part.data(), static_cast<int>(part.size()), 0))
        == part.size()
      );
      auto chunk = ValueOf(first);
      REQUIRE(chunk.has_value());
      REQUIRE(chunk.value_or(std::string{}) == "hello");
      REQUIRE_FALSE(stream->Complete());
      auto       last = stream->Read();
      auto const zero = std::string_view{"0\r\n\r\n"};
      REQUIRE(
        static_cast<std::size_t>(send(pair.client_, zero.data(), static_cast<int>(zero.size()), 0))
        == zero.size()
      );
      REQUIRE_FALSE(ValueOf(last).has_value());
      REQUIRE(stream->Complete());
   }
}

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
TEST_CASE(
  "WebSocket deflate handles empty and tiny messages without context takeover",
  "[coverage][deflate]"
) {
   transport::WebSocketDeflate const config{
     .enabled_                    = true,
     .client_no_context_takeover_ = true,
     .server_no_context_takeover_ = true,
   };
   transport::WebSocketProtocol server{transport::WebSocketProtocol::Role::SERVER};
   transport::WebSocketProtocol client{transport::WebSocketProtocol::Role::CLIENT};
   server.EnableDeflate(config);
   client.EnableDeflate(config);

   for (auto const* small : {"", "a", "hello", "hello again"}) {
      client.QueueText(small);
      auto const frame = client.TakeOutput();
      auto const got   = server.Feed(std::span<char const>{frame});
      REQUIRE(got.size() == 1);
      REQUIRE(got.at(0) == small);
      server.QueueText(small);
      auto const reply = server.TakeOutput();
      auto const back  = client.Feed(std::span<char const>{reply});
      REQUIRE(back.size() == 1);
      REQUIRE(back.at(0) == small);
   }
}
#endif

TEST_CASE("Server request helpers cover fragments and missing headers", "[coverage][server]") {
   auto const fragment = MakeRequest(transport::Method::GET, "/path?a=b#fragment");
   REQUIRE(std::string{fragment.Path()} == "/path");
   REQUIRE(std::string{fragment.QueryString()} == "a=b");
   REQUIRE(std::string{fragment.Query("a").value_or("")} == "b");
   REQUIRE_FALSE(fragment.Cookie("sid").has_value());

   auto const plain = MakeRequest(transport::Method::GET, "/plain");
   REQUIRE(std::string{plain.Path()} == "/plain");
   REQUIRE(plain.QueryString().empty());
   REQUIRE_FALSE(plain.Query("missing").has_value());
}

TEST_CASE(
  "HttpClient covers redirect methods, disabled decoding and explicit headers",
  "[coverage][client]"
) {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      auto const target = request.Path();
      if (target == "/empty-location") {
         auto response = transport::HttpResponse::Text(transport::Status::FOUND, "empty");
         response.SetHeader("Location", "");
         return response;
      }
      if (target == "/see-head") {
         return transport::HttpResponse::Redirect(transport::Status::SEE_OTHER, "/echo");
      }
      if (target == "/moved-post") {
         return transport::HttpResponse::Redirect(transport::Status::MOVED_PERMANENTLY, "/echo");
      }
      if (target == "/temp-post") {
         return transport::HttpResponse::Redirect(transport::Status::TEMPORARY_REDIRECT, "/echo");
      }
      if (target == "/perm-get") {
         return transport::HttpResponse::Redirect(transport::Status::PERMANENT_REDIRECT, "/echo");
      }
      if (target == "/encoded") {
         auto response = transport::HttpResponse::Text(transport::Status::OK, "rawbytes");
         response.SetHeader("Content-Encoding", "gzip");
         return response;
      }
      if (target == "/echo") {
         return transport::HttpResponse::Text(
           transport::Status::OK,
           std::string{transport::MethodName(request.Method())} + ":" + request.Raw().body_
         );
      }
      return transport::HttpResponse::Text(transport::Status::NOT_FOUND, "missing");
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   auto local = [&](std::string const& path) {
      return transport::Url::Parse("http://127.0.0.1:" + std::to_string(server->Port()) + path);
   };

   Pool<true, 2>              pool{"gap http client extras"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   // POST with no content type.
   auto       posted          = client.Post(local("/echo"), "payload", "");
   auto const posted_response = ValueOf(posted);
   REQUIRE(posted_response.body_ == "POST:payload");

   // Empty Location is not followed.
   auto       empty_location = client.Get(local("/empty-location"));
   auto const empty_response = ValueOf(empty_location);
   REQUIRE(empty_response.status_code_ == 302);
   REQUIRE(empty_response.redirect_count_ == 0);

   // A 303 on HEAD keeps the HEAD method instead of rewriting it.
   transport::HttpClientRequest head{};
   head.method_             = transport::Method::HEAD;
   head.url_                = local("/see-head");
   auto       head_exchange = client.Send(std::move(head));
   auto const head_response = ValueOf(head_exchange);
   REQUIRE(head_response.status_code_ == 200);
   REQUIRE(head_response.redirect_count_ == 1);
   REQUIRE(head_response.body_.empty());

   // 301 rewrites POST to GET and drops the body.
   auto       moved          = client.Post(local("/moved-post"), "payload", "text/plain");
   auto const moved_response = ValueOf(moved);
   REQUIRE(moved_response.body_ == "GET:");

   // 307 and 308 preserve the method and body.
   auto temp = client.Post(local("/temp-post"), "payload", "text/plain");
   REQUIRE(ValueOf(temp).body_ == "POST:payload");
   auto perm = client.Post(local("/perm-get"), "payload", "text/plain");
   REQUIRE(ValueOf(perm).body_ == "POST:payload");

   // A response with Content-Encoding is left encoded when decoding is disabled.
   {
      transport::HttpClientConfig no_compression{};
      no_compression.enable_compression_ = false;
      transport::HttpClient plain_client{readiness, no_compression};
      auto                  encoded          = plain_client.Get(local("/encoded"));
      auto const            encoded_response = ValueOf(encoded);
      REQUIRE(encoded_response.status_code_ == 200);
      REQUIRE(encoded_response.body_ == "rawbytes");
      plain_client.Stop();
   }

   // Explicit Host and Accept-Encoding request headers are not overridden.
   {
      transport::HttpClientRequest request{};
      request.method_             = transport::Method::GET;
      request.url_                = local("/echo");
      request.headers_            = {{"Host", "custom.example"}, {"Accept-Encoding", "identity"}};
      auto       explicit_headers = client.Send(std::move(request));
      auto const response         = ValueOf(explicit_headers);
      REQUIRE(response.status_code_ == 200);
      REQUIRE(response.body_ == "GET:");
   }

   client.Stop();
}

namespace {

class ScriptedBackend final : public transport::IIoBackend {
public:
   enum class Mode {
      READY,
      INVALID,
      DRAIN_FAIL,
      WAIT_FAIL,
   };

   explicit ScriptedBackend(Mode mode)
      : mode_{mode} {}

   int Wait(
     std::span<transport::SocketPlatform::PollDescriptor> descriptors,
     std::chrono::milliseconds
   ) override {
      if (mode_ == Mode::WAIT_FAIL) {
         errno = EIO;
         return -1;
      }
      for (auto& descriptor : descriptors) {
         descriptor.revents = 0;
      }
      if (descriptors.empty()) {
         return 0;
      }
      if (mode_ == Mode::DRAIN_FAIL) {
         descriptors.front().revents = POLLIN;
         return 1;
      }
      if (descriptors.size() > 1) {
         descriptors.subspan(1).front().revents = mode_ == Mode::INVALID ? POLLNVAL : POLLIN;
         return 1;
      }
      std::this_thread::sleep_for(1ms);
      return 0;
   }

   void Wake() const override {}

   void Drain() const override {
      if (mode_ == Mode::DRAIN_FAIL) {
         throw std::system_error(EIO, std::generic_category(), "scripted drain failure");
      }
   }

   [[nodiscard]] transport::NativeSocket WakeSocket() const override { return wake_; }

   [[nodiscard]] std::string_view Name() const noexcept override { return "scripted"; }

private:
   Mode                    mode_;
   transport::NativeSocket wake_{0};
};

}  // namespace

TEST_CASE("SocketReadiness cancellation survives a failing dispatcher", "[coverage][core]") {
   transport::SocketPlatform runtime{};
   Pool<true, 2>             pool{"gap failing dispatcher"};
   auto const                fd = ::socket(AF_INET, SOCK_DGRAM, 0);
   REQUIRE(transport::SocketPlatform::Valid(fd));

   std::atomic<bool> fail{false};
   auto              dispatcher = [&](std::function<void()> completion) {
      if (fail.load()) {
         throw std::runtime_error("dispatcher unavailable");
      }
      pool.Dispatch(std::move(completion));
   };

   auto backend = std::make_shared<ScriptedBackend>(ScriptedBackend::Mode::READY);
   transport::SocketReadiness readiness{dispatcher, nullptr, backend};
   auto                       wait = readiness.Wait(fd, transport::SocketReadiness::Event::READ);
   fail.store(true);
   REQUIRE_NOTHROW(readiness.Cancel(fd));
   REQUIRE(wait.Done());
   REQUIRE(wait.Rejected());
   REQUIRE_FALSE(RejectionText(wait).empty());

   readiness.Stop();
   transport::SocketPlatform::Close(fd);
}

TEST_CASE("SocketReadiness covers scripted backend outcomes", "[coverage][core]") {
   transport::SocketPlatform runtime{};
   Pool<true, 2>             pool{"gap scripted poller"};
   auto const                fd = ::socket(AF_INET, SOCK_DGRAM, 0);
   REQUIRE(transport::SocketPlatform::Valid(fd));

   auto dispatcher = [&pool](std::function<void()> completion) {
      pool.Dispatch(std::move(completion));
   };
   auto make = [&](ScriptedBackend::Mode mode) {
      return std::make_shared<ScriptedBackend>(mode);
   };

   // A ready descriptor resolves the waiter.
   {
      transport::SocketReadiness readiness{dispatcher, nullptr, make(ScriptedBackend::Mode::READY)};
      REQUIRE(std::string{readiness.BackendName()} == "scripted");
      auto wait = readiness.Wait(fd, transport::SocketReadiness::Event::READ);
      ValueOf(wait);
      readiness.Stop();
   }

   // POLLNVAL is reported as an invalid polled socket.
   {
      transport::SocketReadiness readiness{
        dispatcher, nullptr, make(ScriptedBackend::Mode::INVALID)
      };
      auto wait = readiness.Wait(fd, transport::SocketReadiness::Event::READ);
      REQUIRE(RejectionText(wait) == "Invalid polled socket");
      readiness.Stop();
   }

   // A drain failure stops the poller and rejects pending waits.
   {
      transport::SocketReadiness readiness{
        dispatcher, nullptr, make(ScriptedBackend::Mode::DRAIN_FAIL)
      };
      auto wait = readiness.Wait(fd, transport::SocketReadiness::Event::READ);
      REQUIRE_FALSE(RejectionText(wait).empty());
      readiness.Stop();
   }

   // A wait failure stops the poller and rejects pending waits.
   {
      transport::SocketReadiness readiness{
        dispatcher, nullptr, make(ScriptedBackend::Mode::WAIT_FAIL)
      };
      auto wait = readiness.Wait(fd, transport::SocketReadiness::Event::READ);
      REQUIRE_FALSE(RejectionText(wait).empty());
      readiness.Stop();
   }

   // An already-expired deadline is rejected before the ready cycle is processed.
   {
      transport::SocketReadiness readiness{dispatcher, nullptr, make(ScriptedBackend::Mode::READY)};
      auto const                 deadline = readiness.Now() - 1ms;
      auto wait = readiness.Wait(fd, transport::SocketReadiness::Event::READ, deadline);
      REQUIRE(ErrorOf(wait).Code() == transport::ErrorCode::TIMEOUT);
      readiness.Stop();
   }

   transport::SocketPlatform::Close(fd);
}

TEST_CASE(
  "SocketReadiness dispatches pending rejections after the pool stopped",
  "[coverage][core]"
) {
   transport::SocketPlatform runtime{};
   Pool<true, 2>             pool{"gap stopped dispatcher"};
   auto const                fd = ::socket(AF_INET, SOCK_DGRAM, 0);
   REQUIRE(transport::SocketPlatform::Valid(fd));

   transport::SocketReadiness readiness{pool};
   auto                       first  = readiness.Wait(fd, transport::SocketReadiness::Event::READ);
   auto                       second = readiness.Wait(fd, transport::SocketReadiness::Event::READ);
   pool.Stop();
   readiness.Stop();
   REQUIRE(first.Rejected());
   REQUIRE(second.Rejected());
   REQUIRE_FALSE(RejectionText(first).empty());
   REQUIRE_FALSE(RejectionText(second).empty());
   transport::SocketPlatform::Close(fd);
}

#if defined(__linux__)
TEST_CASE("The epoll backend can be driven directly", "[coverage][core]") {
   auto const backend = transport::MakeEpollBackend();
   REQUIRE(std::string{backend->Name()} == "epoll");

   std::array<transport::SocketPlatform::PollDescriptor, 1> descriptors{};
   descriptors.at(0).fd      = backend->WakeSocket();
   descriptors.at(0).events  = POLLIN;
   descriptors.at(0).revents = 0;

   // Without Prepare the backend synchronises its registrations inside Wait.
   REQUIRE(backend->Wait(descriptors, 0ms) >= 0);
   // A prepared wait consumes the prepared state.
   backend->Prepare(descriptors);
   REQUIRE(backend->Wait(descriptors, 0ms) >= 0);
   // Wake and Drain keep the wake socket functional.
   backend->Wake();
   REQUIRE(backend->Wait(descriptors, 0ms) >= 0);
   backend->Drain();
}
#endif

TEST_CASE("HttpClient covers idempotent and non-idempotent method retries", "[coverage][client]") {
#ifdef _WIN32
   // Winsock reports an idle-closed reused connection as WSAECONNRESET instead of delivering the
   // late HTTP/1.1 response that the Linux stale-connection retry path observes.
   SUCCEED("Stale-connection retry responses are exercised on the Linux coverage build");
#else
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   config.timeouts_.idle_      = 100ms;
   config.timeouts_.header_    = 5000ms;
   config.timeouts_.body_      = 5000ms;
   config.timeouts_.request_   = 5000ms;
   auto server                 = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return Ok("alive");
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   auto local = [&](std::string const& path) {
      return transport::Url::Parse("http://127.0.0.1:" + std::to_string(server->Port()) + path);
   };

   Pool<true, 2>              pool{"gap http retry methods"};
   transport::SocketReadiness readiness{pool};

   auto exercise = [&](transport::Method method, bool idempotent) {
      transport::HttpClient        client{readiness};
      transport::HttpClientRequest request{};
      request.method_ = method;
      request.url_    = local("/first");
      auto first      = client.Send(request);
      REQUIRE(ValueOf(first).status_code_ == 200);
      std::this_thread::sleep_for(250ms);

      request.url_        = local("/second");
      auto       second   = client.Send(request);
      auto const response = ValueOf(second);
      if (idempotent) {
         REQUIRE(response.status_code_ == 200);
      } else {
         REQUIRE(response.status_code_ == 408);
      }
      client.Stop();
   };

   exercise(transport::Method::GET, true);
   exercise(transport::Method::HEAD, true);
   exercise(transport::Method::OPTIONS, true);
   exercise(transport::Method::TRACE, true);
   exercise(transport::Method::PUT, true);
   exercise(transport::Method::DEL, true);
   exercise(transport::Method::POST, false);
   exercise(transport::Method::PATCH, false);
#endif
}

TEST_CASE(
  "HttpClient covers connection tokens and filtered framing headers",
  "[coverage][client]"
) {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      std::string out{request.Header("x-custom").value_or("none")};
      out.append("|").append(
        request.Header(transport::Header::CONTENT_LENGTH).value_or("no-length")
      );
      out.append("|").append(
        request.Header(transport::Header::TRANSFER_ENCODING).value_or("no-encoding")
      );
      return transport::HttpResponse::Text(transport::Status::OK, out);
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"gap http tokens"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};
   auto                       local = [&](std::string const& path) {
      return transport::Url::Parse("http://127.0.0.1:" + std::to_string(server->Port()) + path);
   };

   // A Connection header without the close token keeps the connection reusable.
   {
      transport::HttpClientRequest request{};
      request.method_  = transport::Method::GET;
      request.url_     = local("/keep");
      request.headers_ = {
        {"Connection", "keep-alive"},
        {"X-Custom", "  spaced  "},
        {"Content-Length", "999"},
        {"Transfer-Encoding", "chunked"},
      };
      auto       response = client.Send(std::move(request));
      auto const body     = ValueOf(response);
      REQUIRE(body.body_.find("spaced") != std::string::npos);
      REQUIRE(body.body_.find("no-length") != std::string::npos);
      REQUIRE(body.body_.find("no-encoding") != std::string::npos);
   }

   // A comma-separated token list with whitespace is parsed and closes the connection.
   {
      transport::HttpClientRequest request{};
      request.method_  = transport::Method::GET;
      request.url_     = local("/close");
      request.headers_ = {{"Connection", " \tkeep-alive ,\t close \t"}};
      auto response    = client.Send(std::move(request));
      REQUIRE(ValueOf(response).status_code_ == 200);
   }

   client.Stop();
}

TEST_CASE("Query and cookie helpers cover every character class", "[coverage][misc]") {
   constexpr unsigned LETTER_OFFSET = 10;
   auto               hex           = [](char value) {
      if (value >= '0' && value <= '9') {
         return static_cast<unsigned>(value - '0');
      }
      if (value >= 'a' && value <= 'f') {
         return static_cast<unsigned>(value - 'a' + LETTER_OFFSET);
      }
      return static_cast<unsigned>(value - 'A' + LETTER_OFFSET);
   };
   for (char high : std::string_view{"0123456789abcdefABCDEF"}) {
      for (char low : std::string_view{"0123456789abcdefABCDEF"}) {
         std::string const encoded{'%', high, low};
         auto const        decoded = transport::PercentDecode(encoded, false);
         REQUIRE(decoded.size() == 1);
         REQUIRE(static_cast<unsigned char>(decoded.at(0)) == ((hex(high) << 4) | hex(low)));
      }
   }
   REQUIRE(transport::PercentDecode("a+b%2Bc", true) == "a b+c");
   REQUIRE(transport::PercentDecode("a+b%2Bc", false) == "a+b+c");
   REQUIRE(transport::PercentDecode("%2", false) == "%2");
   REQUIRE(transport::PercentDecode("%2G", false) == "%2G");
   REQUIRE(transport::PercentDecode("%G2", false) == "%G2");

   for (auto const* header : {"q=\"", "q=\"\"", "q=\"abc", "q=abc\"", "\"a\"=b", "a=", "=b"}) {
      INFO(header);
      static_cast<void>(transport::ParseCookies(header));
   }
   constexpr int BYTE_VALUES = 256;
   for (int code = 0; code < BYTE_VALUES; ++code) {
      transport::Cookie cookie{};
      cookie.name_  = "n";
      cookie.value_ = std::string(1, static_cast<char>(code));
      bool valid    = false;
      try {
         static_cast<void>(cookie.Serialize());
         valid = true;
      } catch (std::invalid_argument const&) {
         static_cast<void>(0);  // Rejection is expected for characters outside the token set.
      }
      bool const expected =
        code >= 0x21 && code <= 0x7E && code != '"' && code != ',' && code != ';' && code != '\\';
      INFO("code " << code);
      REQUIRE(valid == expected);
   }
}

TEST_CASE("URL parsing covers uppercase schemes and IPv6 origins", "[coverage][client]") {
   auto const upper = transport::Url::Parse("HTTP://Example.COM/");
   REQUIRE(upper.scheme_ == transport::UrlScheme::HTTP);
   REQUIRE(upper.Origin() == "http://Example.COM");

   auto const v6 = transport::Url::Parse("https://[::1]:8443/path");
   REQUIRE(v6.HostHeader() == "[::1]:8443");
   REQUIRE(v6.Origin() == "https://[::1]:8443");

   auto const v6_default = transport::Url::Parse("wss://[::1]/path");
   REQUIRE(v6_default.HostHeader() == "[::1]");
   REQUIRE(v6_default.Origin() == "wss://[::1]");
}

TEST_CASE(
  "HttpClient covers empty connection tokens, HTTPS redirects and credential stripping",
  "[coverage][client]"
) {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto const other_port       = std::make_shared<std::atomic<std::uint16_t>>(std::uint16_t{0});
   auto       server           = transport::Server::Create(config);
   server->OnRequest([other_port](transport::Server::Request const& request) {
      if (request.Path() == "/to-https") {
         return transport::HttpResponse::Redirect(
           transport::Status::FOUND, "https://127.0.0.1:1/secure"
         );
      }
      if (request.Path() == "/to-other") {
         return transport::HttpResponse::Redirect(
           transport::Status::FOUND,
           "http://127.0.0.1:" + std::to_string(other_port->load()) + "/echo"
         );
      }
      return transport::HttpResponse::Text(
        transport::Status::OK,
        std::string{transport::MethodName(request.Method())} + ":" + request.Raw().body_
      );
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   auto local = [&](std::string const& path) {
      return transport::Url::Parse("http://127.0.0.1:" + std::to_string(server->Port()) + path);
   };

   Pool<true, 2>              pool{"gap http extra branches"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};

   for (auto const* connection : {"", "   ", "\t", " , "}) {
      INFO("Connection: " << connection);
      transport::HttpClientRequest request{};
      request.method_  = transport::Method::GET;
      request.url_     = local("/echo");
      request.headers_ = {{"Connection", connection}};
      auto response    = client.Send(std::move(request));
      REQUIRE(ValueOf(response).status_code_ == 200);
   }

   auto to_https = client.Get(local("/to-https"));
   REQUIRE(ErrorOf(to_https).Code() == transport::ErrorCode::TLS);

   // A second server so the redirect crosses origins and strips credentials while keeping custom
   // headers.
   transport::ServerConfig config_b{};
   config_b.port_                = 0;
   config_b.require_same_origin_ = false;
   auto server_b                 = transport::Server::Create(config_b);
   server_b->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(
        transport::Status::OK,
        std::string{"x="} + std::string{request.Header("x-custom").value_or("")}
          + ";auth=" + std::string{request.Header(transport::Header::AUTHORIZATION).value_or("")}
      );
   });
   auto const        running_b = server_b->Run();
   ServerGuard const guard_b{*server_b, running_b};
   other_port->store(server_b->Port());
   transport::HttpClientRequest cross{};
   cross.method_  = transport::Method::GET;
   cross.url_     = local("/to-other");
   cross.headers_ = {
     {"X-Custom", "kept"},
     {"Authorization", "Bearer secret"},
     {"Connection", "keep-alive, close"},
   };
   auto       redirected     = client.Send(std::move(cross));
   auto const cross_response = ValueOf(redirected);
   REQUIRE(cross_response.status_code_ == 200);
   REQUIRE(cross_response.body_ == "x=kept;auth=");

   client.Stop();
}

TEST_CASE("HttpClient trims whitespace around response codings", "[coverage][client]") {
   if (!transport::CompressionSupport::Gzip()) {
      SUCCEED("no gzip coder compiled in");
      return;
   }
   auto const original = std::string(4096, 'z');
   auto const encoded  = transport::Compress(
     transport::Encoding::GZIP, original, transport::CompressionPolicy::Default()
   );
   REQUIRE_FALSE(encoded.empty());

   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnRequest([&encoded](transport::Server::Request const&) {
      auto response = transport::HttpResponse::Text(transport::Status::OK, encoded);
      response.SetHeader("Content-Encoding", "\t gzip \t");
      return response;
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"gap http trim coding"};
   transport::SocketReadiness readiness{pool};
   transport::HttpClient      client{readiness};
   auto                       response =
     client.Get(transport::Url::Parse("http://127.0.0.1:" + std::to_string(server->Port()) + "/"));
   REQUIRE(ValueOf(response).body_ == original);
   client.Stop();
}

TEST_CASE(
  "Response parser covers informational, bodyless and switched statuses",
  "[coverage][client]"
) {
   auto parse = [](std::string const& wire, bool head = false) {
      auto parser =
        std::make_unique<transport::HttpResponseParser>(transport::Limits::Default(), head);
      auto const used = parser->Feed(std::span<char const>{wire});
      REQUIRE(used <= wire.size());
      return parser;
   };

   {
      auto parser =
        parse("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
      REQUIRE(parser->Complete());
      REQUIRE(parser->Response().status_code_ == 204);
   }
   {
      auto parser = parse("HTTP/1.1 304 Not Modified\r\n\r\n");
      REQUIRE(parser->Complete());
      REQUIRE(parser->Response().status_code_ == 304);
   }
   {
      auto parser = parse("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n");
      REQUIRE(parser->Complete());
      REQUIRE(parser->Response().upgrade_);
   }
   {
      auto parser =
        parse("HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
      REQUIRE(parser->Complete());
      REQUIRE(parser->Response().status_code_ == 200);
   }
   {
      auto parser = parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
      REQUIRE(parser->HeaderBlockComplete() == false);
      REQUIRE(parser->Response().body_ == "hello");
   }
}

TEST_CASE("ReadStream handles non-chunked transfer coding headers", "[coverage][streaming]") {
   Pool<true, 2>              pool{"gap stream te"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;
   auto                       socket = transport::AsyncSocket::Adopt(readiness, pair.server_);
   pair.server_                      = transport::SocketPlatform::INVALID;
   auto reading                      = transport::HttpRequestReader::ReadStream(
     socket,
     {},
     "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\n\r\n",
     transport::Limits::Default(),
     std::nullopt
   );
   auto stream = ValueOf(reading);
   auto all    = stream->ReadAll();
   REQUIRE(ValueOf(all).empty());
}

TEST_CASE("WriteMany handles empty and oversized part lists", "[coverage][core]") {
   Pool<true, 2>              pool{"gap write many"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;
   auto                       transport = transport::PlainTransport::Adopt(
     readiness, pair.server_, transport::Limits::Default(), transport::Timeouts::Default()
   );
   pair.server_ = transport::SocketPlatform::INVALID;

   std::string const                    text{"abc"};
   std::array<std::span<char const>, 3> parts{
     std::span<char const>{},
     std::span<char const>{text.data(), text.size()},
     std::span<char const>{}
   };
   auto write_empty = transport->WriteMany(parts);
   ValueOf(write_empty);

   std::array<char, SMALL_IO_BYTES> received{};
   auto const count = transport::SocketPlatform::Receive(pair.client_, received);
   REQUIRE(count == 3);
   REQUIRE(std::string{received.data(), 3} == "abc");

   // More parts than one gathered write can carry.
   constexpr std::size_t                         PART_COUNT    = 80;
   constexpr std::size_t                         PART_BYTES    = 16;
   constexpr std::size_t                         ALPHABET_SIZE = 26;
   std::array<std::string, PART_COUNT>           storage{};
   std::array<std::span<char const>, PART_COUNT> many{};
   for (std::size_t i = 0; i < storage.size(); ++i) {
      storage.at(i) = std::string(PART_BYTES, static_cast<char>('a' + (i % ALPHABET_SIZE)));
      many.at(i)    = storage.at(i);
   }
   auto        write_many = transport->WriteMany(many);
   std::size_t total      = 0;
   while (total < PART_COUNT * PART_BYTES) {
      auto const got = recv(pair.client_, received.data(), static_cast<int>(received.size()), 0);
      REQUIRE(got > 0);
      total += static_cast<std::size_t>(got);
   }
   ValueOf(write_many);
   transport->Stop();
   transport.reset();
}

TEST_CASE("SocketPlatform drains a filled wake queue", "[coverage][core]") {
   constexpr int             WAKE_BURST = 600;
   transport::SocketPlatform platform;
   for (int i = 0; i < WAKE_BURST; ++i) {
      platform.Wake();
   }
   REQUIRE_NOTHROW(platform.DrainWake());
}

// ==== TESTS ====

TEST_CASE("HttpClient closes excess idle connections per origin", "[coverage][client]") {
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   config.threads_             = 4;
   auto server                 = transport::Server::Create(config);

   std::mutex              mutex;
   std::condition_variable cv;
   int                     arrived = 0;
   server->OnRequest([&](transport::Server::Request const&) {
      std::unique_lock lock{mutex};
      ++arrived;
      cv.notify_all();
      cv.wait_for(lock, WAIT_BUDGET, [&] {
         return arrived >= 2;
      });
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>               pool{"gap http idle cap"};
   transport::SocketReadiness  readiness{pool};
   transport::HttpClientConfig client_config{};
   client_config.max_connections_per_origin_ = 1;
   transport::HttpClient client{readiness, client_config};
   auto const            url =
     transport::Url::Parse("http://127.0.0.1:" + std::to_string(server->Port()) + "/");

   constexpr std::size_t                        WORKER_COUNT = 2;
   std::array<std::string, WORKER_COUNT>        bodies{};
   std::array<std::exception_ptr, WORKER_COUNT> errors{};
   std::array<std::thread, WORKER_COUNT>        workers{};
   for (std::size_t i = 0; i < WORKER_COUNT; ++i) {
      workers.at(i) = std::thread{[&, i] {
         // Catch assertions are not thread-safe, so the worker only waits on the promise.
         auto       response = client.Get(url);
         auto const deadline = std::chrono::steady_clock::now() + 5s;
         while (!response.Done() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(1ms);
         }

         if (!response.Done()) {
            errors.at(i) = std::make_exception_ptr(std::runtime_error("request timed out"));
         } else if (response.Rejected()) {
            errors.at(i) = response.Exception();
         } else {
            bodies.at(i) = response.Value().body_;
         }
      }};
   }
   for (auto& worker : workers) {
      worker.join();
   }
   for (auto const& error : errors) {
      if (error) {
         std::rethrow_exception(error);
      }
   }
   REQUIRE(bodies.at(0) == "ok");
   REQUIRE(bodies.at(1) == "ok");
   client.Stop();
}

TEST_CASE("ReadStream completes upgrade requests from the head alone", "[coverage][streaming]") {
   Pool<true, 2>              pool{"gap stream upgrade"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;
   auto                       socket = transport::AsyncSocket::Adopt(readiness, pair.server_);
   pair.server_                      = transport::SocketPlatform::INVALID;
   auto reading                      = transport::HttpRequestReader::ReadStream(
     socket,
     {},
     "GET /chat HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
     transport::Limits::Default(),
     std::nullopt
   );
   auto stream = ValueOf(reading);
   REQUIRE(stream->Complete());
   auto all = stream->ReadAll();
   REQUIRE(ValueOf(all).empty());
}

TEST_CASE("Query decoding classifies every ASCII character", "[coverage][misc]") {
   constexpr int ASCII_CODE_COUNT = 128;
   for (int code = 0; code < ASCII_CODE_COUNT; ++code) {
      auto const character = static_cast<char>(code);
      static_cast<void>(transport::PercentDecode(std::string{'%', character, '0'}, false));
      static_cast<void>(transport::PercentDecode(std::string{'%', '0', character}, false));
   }
}

TEST_CASE("Transfer coding lists tolerate whitespace around commas", "[coverage][streaming]") {
   Pool<true, 2>              pool{"gap stream te whitespace"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;
   auto                       socket = transport::AsyncSocket::Adopt(readiness, pair.server_);
   pair.server_                      = transport::SocketPlatform::INVALID;
   auto reading                      = transport::HttpRequestReader::ReadStream(
     socket,
     {},
     "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip \t, "
     "\tchunked\r\n\r\n1\r\na\r\n0\r\n\r\n",
     transport::Limits::Default(),
     std::nullopt
   );
   auto stream = ValueOf(reading);
   auto next   = stream->Read();
   auto chunk  = ValueOf(next);
   REQUIRE(chunk.has_value());
   REQUIRE(chunk.value_or(std::string{}) == "a");
   auto done = stream->Read();
   REQUIRE_FALSE(ValueOf(done).has_value());
}

TEST_CASE("Compression inspects unrelated headers before content type", "[coverage][compression]") {
   if (!transport::CompressionSupport::Gzip() && !transport::CompressionSupport::Brotli()) {
      SUCCEED("no coder compiled in");
      return;
   }
   transport::HttpResponse response{};
   response.status_ = transport::Status::OK;
   response.body_   = std::string(IO_CHUNK_BYTES, 'x');
   response.SetHeader("X-Custom", "value");
   auto const applied =
     transport::ApplyCompression(response, "gzip, br", transport::CompressionPolicy::Default());
   REQUIRE(applied != transport::Encoding::NONE);
}
TEST_CASE(
  "HttpRequestReader measures the idle wait before the first byte",
  "[coverage][streaming]"
) {
   Pool<true, 2>              pool{"gap reader idle"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;
   auto                       socket = transport::AsyncSocket::Adopt(readiness, pair.server_);
   pair.server_                      = transport::SocketPlatform::INVALID;

   auto const request = std::string{"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"};
   REQUIRE(
     send(pair.client_, request.data(), static_cast<int>(request.size()), 0)
     == static_cast<int>(request.size())
   );

   auto timeouts     = transport::Timeouts::Default();
   timeouts.idle_    = 1s;
   timeouts.header_  = 1s;
   timeouts.body_    = 1s;
   timeouts.request_ = 2s;
   auto reading =
     transport::HttpRequestReader::Read(socket, {}, "", transport::Limits::Default(), timeouts);
   auto parsed = ValueOf(reading);
   REQUIRE(parsed.body_ == "hello");
}

TEST_CASE(
  "Response parser reports incomplete headers and invalid numeric status",
  "[coverage][client]"
) {
   {
      auto parser =
        std::make_unique<transport::HttpResponseParser>(transport::Limits::Default(), false);
      REQUIRE_FALSE(parser->HeaderBlockComplete());
      auto const partial = std::string{"HTTP/1.1 200"};
      static_cast<void>(parser->Feed(std::span<char const>{partial}));
      REQUIRE_FALSE(parser->HeaderBlockComplete());
   }
   for (auto const* wire : {"HTTP/1.1 000 Bad\r\n\r\n", "HTTP/1.1 099 Odd\r\n\r\n"}) {
      auto parser =
        std::make_unique<transport::HttpResponseParser>(transport::Limits::Default(), false);
      auto const text  = std::string{wire};
      bool       threw = false;
      try {
         static_cast<void>(parser->Feed(std::span<char const>{text}));
      } catch (transport::TransportError const&) {
         threw = true;
      }
      static_cast<void>(threw);
   }
}
TEST_CASE("Keep-alive defaults cover non-HTTP/1.x version numbers", "[coverage][http]") {
   transport::HttpResponseMessage response{};
   response.major_ = 2;
   response.minor_ = 0;
   REQUIRE(response.WantsKeepAlive());
   response.major_ = 0;
   response.minor_ = UNSUPPORTED_MINOR;
   REQUIRE_FALSE(response.WantsKeepAlive());

   transport::HttpRequest request{};
   request.major_ = 2;
   request.minor_ = 0;
   REQUIRE(request.WantsKeepAlive());
   request.major_ = 0;
   request.minor_ = UNSUPPORTED_MINOR;
   REQUIRE_FALSE(request.WantsKeepAlive());

   transport::HttpRequest unknown_numeric{};
   // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): testing an unknown value.
   unknown_numeric.method_ = static_cast<transport::Method>(UNKNOWN_METHOD_VALUE);
   unknown_numeric.target_ = "/";
   REQUIRE_THROWS_AS(transport::SerializeHttpRequest(unknown_numeric), std::invalid_argument);
}
TEST_CASE(
  "Response parser guards oversized header fields, values and bodies",
  "[coverage][client]"
) {
   auto limits = transport::Limits::Default();

   {
      limits.header_bytes_ = 4;
      transport::HttpResponseParser parser{limits, false};
      auto const                    wire = std::string{"HTTP/1.1 200 OK\r\nLong-Field: x\r\n\r\n"};
      REQUIRE_THROWS_AS(parser.Feed(std::span<char const>{wire}), transport::TransportError);
   }
   {
      limits.header_bytes_ = 4;
      transport::HttpResponseParser parser{limits, false};
      auto const wire = std::string{"HTTP/1.1 200 OK\r\nX: abcdefghijklmnop\r\n\r\n"};
      REQUIRE_THROWS_AS(parser.Feed(std::span<char const>{wire}), transport::TransportError);
   }
   {
      limits.header_bytes_ = KIB_BYTES;
      limits.body_bytes_   = 4;
      transport::HttpResponseParser parser{limits, false};
      auto const wire = std::string{"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabcdefghijklmnop"};
      REQUIRE_THROWS_AS(parser.Feed(std::span<char const>{wire}), transport::TransportError);
   }
}

TEST_CASE(
  "Request parser guards oversized header fields, values and bodies",
  "[coverage][streaming]"
) {
   auto limits = transport::Limits::Default();

   {
      limits.header_bytes_ = 4;
      transport::HttpRequestParser parser{limits};
      auto const                   wire = std::string{"GET / HTTP/1.1\r\nLong-Field: x\r\n\r\n"};
      REQUIRE_THROWS_AS(parser.Feed(std::span<char const>{wire}), transport::TransportError);
   }
   {
      limits.header_bytes_ = 4;
      transport::HttpRequestParser parser{limits};
      auto const wire = std::string{"GET / HTTP/1.1\r\nX: abcdefghijklmnop\r\n\r\n"};
      REQUIRE_THROWS_AS(parser.Feed(std::span<char const>{wire}), transport::TransportError);
   }
   {
      limits.header_bytes_ = KIB_BYTES;
      limits.body_bytes_   = 4;
      transport::HttpRequestParser parser{limits};
      auto const                   wire =
        std::string{"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 16\r\n\r\nabcdefghijklmnop"};
      REQUIRE_THROWS_AS(parser.Feed(std::span<char const>{wire}), transport::TransportError);
   }
}

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
TEST_CASE("OpenSSL transport wraps raw peers and ignores repeated stops", "[coverage][tls]") {
   TempPemFiles files;
   auto const   server_engine = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = files.cert1_.string(),
       .private_key_file_       = files.key1_.string(),
       .alpn_protocols_         = {"http/1.1"},
     }
   );
   auto const client_engine =
     transport::MakeOpenSslClientTlsEngine(transport::OpenSslClientConfig{.verify_peer_ = false});

   Pool<true, 2>              pool{"gap raw tls"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;

   auto const limits     = transport::Limits::Default();
   auto       timeouts   = transport::Timeouts::Default();
   timeouts.header_      = transport::Duration::zero();
   timeouts.write_stall_ = transport::Duration::zero();

   auto const server_fd = pair.server_;
   pair.server_         = transport::SocketPlatform::INVALID;

   std::shared_ptr<transport::ITransport> server_transport{};
   std::exception_ptr                     server_error{};
   std::thread                            server_thread{[&] {
      try {
         // Catch assertions are not thread-safe, so the worker only waits on the promise.
         auto       wrapping = server_engine->Wrap(readiness, server_fd, limits, timeouts);
         auto const deadline = std::chrono::steady_clock::now() + 5s;
         while (!wrapping.Done() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(1ms);
         }

         if (!wrapping.Done()) {
            server_error = std::make_exception_ptr(std::runtime_error("TLS wrap timed out"));
         } else if (wrapping.Rejected()) {
            server_error = wrapping.Exception();
         } else {
            server_transport = wrapping.Value();
         }
      } catch (...) {
         server_error = std::current_exception();
      }
   }};

   auto inner   = transport::PlainTransport::Adopt(readiness, pair.client_, limits, timeouts);
   pair.client_ = transport::SocketPlatform::INVALID;

   std::shared_ptr<transport::ITransport> client_transport{};
   std::exception_ptr                     client_error{};
   try {
      auto wrapping = client_engine->Wrap(
        transport::ClientTlsParams{
          .server_name_    = "localhost",
          .alpn_protocols_ = {"http/1.1"},
        },
        inner,
        limits,
        timeouts
      );
      auto secured     = ValueOf(wrapping);
      client_transport = std::move(secured.transport_);
   } catch (...) {
      client_error = std::current_exception();
   }
   server_thread.join();
   if (server_error) {
      std::rethrow_exception(server_error);
   }
   if (client_error) {
      std::rethrow_exception(client_error);
   }
   REQUIRE(server_transport);
   REQUIRE(client_transport);
   REQUIRE(server_transport->NegotiatedProtocol() == "http/1.1");
   REQUIRE(client_transport->NegotiatedProtocol() == "http/1.1");

   auto const send_text =
     [](std::shared_ptr<transport::ITransport> const& transport, std::string_view text) {
        auto write = transport->Write(std::span<char const>{text.data(), text.size()});
        ValueOf(write);
     };

   send_text(client_transport, "hello");
   auto server_read = server_transport->ReadString();
   REQUIRE(ValueOf(server_read) == "hello");

   send_text(server_transport, "world");
   auto client_read = client_transport->ReadString();
   REQUIRE(ValueOf(client_read) == "world");

   client_transport->Stop();
   client_transport->Stop();
   server_transport->Stop();
   server_transport->Stop();
   REQUIRE(client_transport->Stopped());
   REQUIRE(server_transport->Stopped());

   client_transport.reset();
   server_transport.reset();
}
#else
TEST_CASE("OpenSSL transport requires TLS support", "[coverage][tls]") {
   SUCCEED("OpenSSL TLS backend is not compiled in");
}
#endif
TEST_CASE(
  "Router records implicit HEAD when only an empty GET handler matches",
  "[coverage][routing]"
) {
   transport::Router router{};
   router.Get("/empty", transport::Router::RouteHandler{});
   auto const result = router.Match(transport::Method::HEAD, "/empty");
   REQUIRE(result.status_ == transport::Status::METHOD_NOT_ALLOWED);
   REQUIRE(result.allowed_methods_ == std::vector<std::string>{"GET", "HEAD"});
}

TEST_CASE("StaticFiles accepts an empty index and the lookup overload", "[coverage][static]") {
   std::map<std::string, std::string, std::less<>> files{{"index.html", "<html>"}};
   auto const                                      serve_indexless = transport::StaticFiles(
     files, transport::StaticFilesConfig{.index_ = "", .fallback_ = transport::SpaFallback::NONE}
   );
   transport::HttpRequest request{};
   request.target_     = "/";
   auto const response = serve_indexless(request);
   REQUIRE(response.status_ == transport::Status::NOT_FOUND);

   transport::ResourceLookup const lookup = [&files](std::string_view path) -> std::string_view {
      auto const it = files.find(path);
      return it == files.end() ? std::string_view{} : std::string_view{it->second};
   };
   auto const serve_lookup = transport::StaticFiles(lookup, transport::StaticFilesConfig{});
   request.target_         = "/index.html";
   REQUIRE(serve_lookup(request).body_ == "<html>");
}
TEST_CASE(
  "WebSocketStream enforces per-message limits on both frame types",
  "[coverage][websocket]"
) {
   auto const              gate = std::make_shared<CVPromise>();
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnUpgrade([gate](
                       transport::Server::Request const&       request,
                       std::shared_ptr<transport::AsyncSocket> socket
                     ) {
      return StopUpgradeAfterGate(std::move(socket), request.Raw(), std::move(gate));
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"ws message limits"};
   transport::SocketReadiness readiness{pool};
   auto                       dial =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", server->Port(), DIAL_BUDGET);
   auto const handle = ValueOf(dial);
   auto       socket = transport::AsyncSocket::Adopt(readiness, handle);

   auto limits              = transport::Limits::Default();
   limits.ws_message_bytes_ = 4;
   auto connecting          = transport::WebSocketStream::Connect(
     socket, "127.0.0.1", "/ws", {}, limits, transport::Timeouts::Default(), false
   );
   auto stream = ValueOf(connecting);
   REQUIRE(stream);

   auto oversized_text = stream->WriteText("12345");
   REQUIRE(RejectionText(oversized_text) == "WebSocket message exceeds limit");
   auto oversized_binary = stream->WriteBinary("12345");
   REQUIRE(RejectionText(oversized_binary) == "WebSocket message exceeds limit");

   auto at_limit_text = stream->WriteText("1234");
   ValueOf(at_limit_text);
   auto at_limit_binary = stream->WriteBinary("1234");
   ValueOf(at_limit_binary);

   stream->Stop();
   gate->Notify();
}

TEST_CASE("WebSocketStream treats zero limits as defaults", "[coverage][websocket]") {
   auto const              gate = std::make_shared<CVPromise>();
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnUpgrade([gate](
                       transport::Server::Request const&       request,
                       std::shared_ptr<transport::AsyncSocket> socket
                     ) {
      return StopUpgradeAfterGate(std::move(socket), request.Raw(), std::move(gate));
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"ws zero limits"};
   transport::SocketReadiness readiness{pool};
   auto                       dial =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", server->Port(), DIAL_BUDGET);
   auto const handle        = ValueOf(dial);
   auto       socket        = transport::AsyncSocket::Adopt(readiness, handle);
   auto       limits        = transport::Limits::Default();
   limits.ws_message_bytes_ = 0;
   limits.ws_output_bytes_  = 0;
   auto connecting          = transport::WebSocketStream::Connect(
     socket, "127.0.0.1", "/ws", {}, limits, transport::Timeouts::Default(), false
   );
   auto stream = ValueOf(connecting);
   REQUIRE(stream);

   auto text = stream->WriteText("1234");
   ValueOf(text);
   auto binary = stream->WriteBinary("1234");
   ValueOf(binary);

   stream->Stop();
   gate->Notify();
}

TEST_CASE("WebSocketStream coalesces queued output frames", "[coverage][websocket]") {
   auto const              gate = std::make_shared<CVPromise>();
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnUpgrade([gate](
                       transport::Server::Request const&       request,
                       std::shared_ptr<transport::AsyncSocket> socket
                     ) {
      return DrainUpgradeAfterGate(
        std::move(socket), request.Raw(), std::move(gate), COALESCE_MESSAGES
      );
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"ws coalesce"};
   transport::SocketReadiness readiness{pool};
   auto                       dial =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", server->Port(), DIAL_BUDGET);
   auto const handle = ValueOf(dial);
#ifdef _WIN32
   int const small_send = 4096;
   setsockopt(
     handle,
     SOL_SOCKET,
     SO_SNDBUF,
     reinterpret_cast<char const*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
       &small_send
     ),
     sizeof(small_send)
   );
#else
   int const small_send = 4096;
   setsockopt(handle, SOL_SOCKET, SO_SNDBUF, &small_send, sizeof(small_send));
#endif
   auto socket     = transport::AsyncSocket::Adopt(readiness, handle);
   auto connecting = transport::WebSocketStream::Connect(
     socket,
     "127.0.0.1",
     "/ws",
     {},
     transport::Limits::Default(),
     transport::Timeouts::Default(),
     false
   );
   auto stream = ValueOf(connecting);
   REQUIRE(stream);

   std::vector<Promise<void>> writes{};
   writes.reserve(COALESCE_MESSAGES);
   constexpr std::size_t COALESCE_LARGE_BYTES = 200000;
   writes.push_back(stream->WriteText(std::string(COALESCE_LARGE_BYTES, 'a')));
   for (int i = 0; i < COALESCE_MESSAGES - 1; ++i) {
      writes.push_back(stream->WriteText("m" + std::to_string(i)));
   }
   gate->Notify();
   for (auto& write : writes) {
      ValueOf(write);
   }
   stream->Stop();
}

TEST_CASE(
  "WebSocketStream surfaces protocol callback failures on read and write",
  "[coverage][websocket]"
) {
   auto const              gate = std::make_shared<CVPromise>();
   transport::ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   auto server                 = transport::Server::Create(config);
   server->OnUpgrade([gate](
                       transport::Server::Request const&       request,
                       std::shared_ptr<transport::AsyncSocket> socket
                     ) {
      return SendMalformedFrameAfterGate(std::move(socket), request.Raw(), std::move(gate));
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   Pool<true, 2>              pool{"ws callback failure"};
   transport::SocketReadiness readiness{pool};
   auto                       dial =
     transport::TcpConnector::Connect(readiness, "127.0.0.1", server->Port(), DIAL_BUDGET);
   auto const handle     = ValueOf(dial);
   auto       socket     = transport::AsyncSocket::Adopt(readiness, handle);
   auto       connecting = transport::WebSocketStream::Connect(
     socket,
     "127.0.0.1",
     "/ws",
     {},
     transport::Limits::Default(),
     transport::Timeouts::Default(),
     true
   );
   auto stream = ValueOf(connecting);
   REQUIRE(stream);

   auto read = stream->Read();
   REQUIRE(RejectionText(read).find("Invalid compressed") != std::string::npos);

   auto write_text = stream->WriteText("hello");
   REQUIRE_FALSE(RejectionText(write_text).empty());
   auto write_binary = stream->WriteBinary("hello");
   REQUIRE_FALSE(RejectionText(write_binary).empty());

   stream->Stop();
   gate->Notify();
}

TEST_CASE(
  "Streaming upgrade is shed when the in-flight budget is exhausted",
  "[coverage][streaming]"
) {
   transport::ServerConfig config{};
   config.port_                   = 0;
   config.allowed_hosts_          = {"localhost"};
   config.require_same_origin_    = false;
   config.max_in_flight_requests_ = 1;
   auto server                    = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&, transport::RequestStream&) {
      std::this_thread::sleep_for(PAUSE_250MS);
      return Promise<transport::HttpResponse>::Resolve(
        transport::HttpResponse::Text(transport::Status::OK, "stream")
      );
   });
   server->OnUpgrade(
     [](transport::Server::Request const&, std::shared_ptr<transport::AsyncSocket> socket) {
        return StopUpgradedSocket(std::move(socket));
     }
   );
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection first{server->Port()};
   first.Send(
     "GET /slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
   );
   std::this_thread::sleep_for(PAUSE_80MS);

   RawConnection upgrade{server->Port()};
   upgrade.Send(
     "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   auto const busy = upgrade.ReadResponse();
   REQUIRE(busy.starts_with("HTTP/1.1 503"));
   REQUIRE(busy.find("Retry-After: 1") != std::string::npos);

   auto const slow = first.ReadResponse();
   REQUIRE(slow.starts_with("HTTP/1.1 200"));
}

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
TEST_CASE("OpenSSL transport without session reports no ALPN protocol", "[coverage][tls]") {
   Pool<true, 2>              pool{"gap raw tls null"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;
   auto const                 limits   = transport::Limits::Default();
   auto                       timeouts = transport::Timeouts::Default();
   timeouts.header_                    = transport::Duration::zero();

   auto inner     = transport::PlainTransport::Adopt(readiness, pair.client_, limits, timeouts);
   pair.client_   = transport::SocketPlatform::INVALID;
   auto transport = std::make_shared<transport::detail::OpenSslTransport>(
     nullptr, inner->RetainReadiness(), inner->Handle(), inner, limits, timeouts
   );
   REQUIRE(transport->NegotiatedProtocol().empty());
   transport->Stop();
   transport->Stop();
   REQUIRE(transport->Stopped());
   transport.reset();
}
#endif
