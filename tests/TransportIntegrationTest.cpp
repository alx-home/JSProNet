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

#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/http/HttpRequestReader.h>
#include <jspronet/websocket/WebSocketStream.h>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <sys/socket.h>
#endif

#include <catch2/catch_test_macros.hpp>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

constexpr std::size_t  KIB                     = 1024;
constexpr std::size_t  LARGE_MESSAGE_BYTES     = 2 * KIB * KIB;
constexpr std::size_t  LARGE_PART_BYTES        = 128 * KIB;
constexpr std::size_t  READ_CHUNK_BYTES        = 16 * KIB;
constexpr std::size_t  RESPONSE_BUFFER_BYTES   = 256;
constexpr std::uint8_t BINARY_FRAME_FIN_OPCODE = 0x82;
constexpr std::uint8_t MASKED_FRAME_BIT        = 0x80;
constexpr std::size_t  MASK_BYTES              = 4;

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
sockaddr*
SockAddr(sockaddr_in& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

class SocketHandle {
public:
   explicit SocketHandle(
     transport::NativeSocket value = transport::SocketPlatform::INVALID
   ) noexcept
      : value_{value} {}
   SocketHandle(SocketHandle const&)            = delete;
   SocketHandle& operator=(SocketHandle const&) = delete;
   SocketHandle(SocketHandle&&)                 = delete;
   SocketHandle& operator=(SocketHandle&&)      = delete;
   /** @brief Close the owned socket, if any. */
   ~SocketHandle() {
      if (transport::SocketPlatform::Valid(value_)) {
         transport::SocketPlatform::Close(value_);
      }
   }
   /** @brief Transfer socket ownership to the caller. */
   transport::NativeSocket Release() {
      return std::exchange(value_, transport::SocketPlatform::INVALID);
   }
   transport::NativeSocket value_{transport::SocketPlatform::INVALID};
};

class StreamPair {
public:
   /** @brief Create connected loopback TCP sockets. */
   StreamPair() {
      listener_.value_ = transport::SocketPlatform::Listen(0);
      REQUIRE(transport::SocketPlatform::Valid(listener_.value_));
      sockaddr_in address{};
#ifdef _WIN32
      int length = sizeof(address);
#else
      socklen_t length = sizeof(address);
#endif
      REQUIRE(getsockname(listener_.value_, SockAddr(address), &length) == 0);
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      client_.value_          = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

      if (client_.value_ == transport::SocketPlatform::INVALID) {
         throw std::runtime_error("socket() failed");
      }

      if (::connect(client_.value_, SockAddr(address), sizeof(address)) != 0) {
         throw std::runtime_error("connect() failed");
      }

      server_.value_ = transport::SocketPlatform::Accept(listener_.value_);
      REQUIRE(transport::SocketPlatform::Valid(server_.value_));
   }
   SocketHandle listener_;
   SocketHandle client_;
   SocketHandle server_;
};

class IntegrationFlow {
public:
   /**
    * @brief Parse, upgrade, receive and reply using the actual asynchronous socket.
    * @param socket Server side of the loopback connection.
    * @return Promise completed when the reply is sent.
    */
   static Promise<void> Server(std::shared_ptr<transport::AsyncSocket> socket) {
      auto request = co_await transport::HttpRequestReader::Read(socket);
      auto stream  = co_await transport::WebSocketStream::Accept(socket, std::move(request));
      if ((co_await stream->Read()) != "hello" || (co_await stream->Read()) != "") {
         throw std::runtime_error("Unexpected WebSocket messages");
      }
      co_await stream->WriteText("world");
      if ((co_await stream->Read()).has_value()) {
         throw std::runtime_error("Expected WebSocket close");
      }
   }

   /**
    * @brief Send an upgrade and frame together, then verify the response and reply.
    * @param socket Client side of the loopback connection.
    * @return Promise completed when the expected response is received.
    */
   static Promise<void> Client(std::shared_ptr<transport::AsyncSocket> socket) {
      using namespace std::string_literals;
      auto const request = "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                           "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                           "Sec-WebSocket-Version: 13\r\n\r\n"s
                           + "\x81\x85\x01\x02\x03\x04\x69\x67\x6f\x68\x6e"
                             "\x81\x80\x01\x02\x03\x04"s;
      auto const expected =
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"s
        + "\x81\x05world"s;
      co_await socket->Write(request);
      std::string input;
      while (input.size() < expected.size()) {
         auto data = co_await socket->Read();
         if (data.empty()) {
            throw std::runtime_error("EOF during response");
         }
         input += data;
      }
      if (input != expected) {
         throw std::runtime_error("Unexpected WebSocket response");
      }
      for (auto const& [sent, reply] :
           {std::pair{"\x89\x81\x01\x02\x03\x04\x79"s, "\x8a\x01x"s},
            std::pair{"\x88\x80\x01\x02\x03\x04"s, "\x88\x00"s}}) {
         co_await socket->Write(sent);
         std::string control;
         while (control.size() < reply.size()) {
            auto data = co_await socket->Read();
            if (data.empty()) {
               throw std::runtime_error("EOF before control reply");
            }
            control += data;
         }
         if (control != reply) {
            throw std::runtime_error("Unexpected WebSocket control reply");
         }
      }
   }
};

class QueueLimitFlow {
public:
   static Promise<void> Server(std::shared_ptr<transport::AsyncSocket> socket) {
      transport::HttpRequest request;
      request.method_  = transport::Method::GET;
      request.major_   = 1;
      request.minor_   = 1;
      request.headers_ = {
        {"Host", "localhost"},
        {"Upgrade", "websocket"},
        {"Connection", "Upgrade"},
        {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
        {"Sec-WebSocket-Version", "13"}
      };

      auto stream         = co_await transport::WebSocketStream::Accept(socket, std::move(request));
      bool rejected_limit = false;
      try {
         co_await stream->WriteText(std::string(LARGE_MESSAGE_BYTES, 'x'));
      } catch (std::runtime_error const& error) {
         if (std::string_view{error.what()} != "WebSocket output queue limit exceeded") {
            throw;
         }
         rejected_limit = true;
      }
      if (!rejected_limit || stream->Stopped()) {
         throw std::runtime_error("Output limit did not preserve the stream");
      }

      co_await stream->WriteText("ok");
      stream->Stop();
      stream->Stop();

      bool rejected_stopped = false;
      try {
         co_await stream->WriteText("late");
      } catch (std::runtime_error const& error) {
         if (std::string_view{error.what()} != "WebSocket is stopped") {
            throw;
         }
         rejected_stopped = true;
      }
      if (!rejected_stopped || !stream->Stopped()) {
         throw std::runtime_error("Stopped stream accepted a write");
      }
   }
};

template <typename T>
bool
DoneWithin(Promise<T> const& promise) {
   auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
   while (!promise.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
   }
   return promise.Done();
}

}  // namespace

TEST_CASE("HTTP upgrade and WebSocket frames use asynchronous loopback sockets", "[transport]") {
   Pool<true, 2>              pool{"transport integration"};
   transport::SocketReadiness readiness{pool};
   StreamPair                 pair;
   auto       server     = transport::AsyncSocket::Adopt(readiness, pair.server_.Release());
   auto       client     = transport::AsyncSocket::Adopt(readiness, pair.client_.Release());
   auto       server_job = Promise<void>{[server] {
      return IntegrationFlow::Server(server);
   }};
   auto       client_job = Promise<void>{[client] {
      return IntegrationFlow::Client(client);
   }};
   auto const deadline   = std::chrono::steady_clock::now() + std::chrono::seconds(5);
   while ((!server_job.Done() || !client_job.Done())
          && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
   }
   bool const server_done = server_job.Done();
   bool const client_done = client_job.Done();
   server->Stop();
   client->Stop();
   auto const cleanup_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
   while ((!server_job.Done() || !client_job.Done())
          && std::chrono::steady_clock::now() < cleanup_deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
   }
   REQUIRE(server_done);
   REQUIRE(client_done);
   REQUIRE(server_job.Resolved());
   REQUIRE(client_job.Resolved());
}

TEST_CASE("A restarted listener can bind while its old connections linger", "[transport]") {
   transport::SocketPlatform platform;
   std::uint16_t             port{};
   {
      StreamPair  pair;
      sockaddr_in address{};
#ifdef _WIN32
      int length = sizeof(address);
#else
      socklen_t length = sizeof(address);
#endif
      REQUIRE(getsockname(pair.listener_.value_, SockAddr(address), &length) == 0);
      port = ntohs(address.sin_port);

      // The server closes first, so its side of the connection lingers in TIME_WAIT.
      {
         transport::SocketPlatform::Socket server{pair.server_.Release()};
      }
      char byte{};
      REQUIRE(transport::SocketPlatform::Receive(pair.client_.value_, {&byte, 1}) == 0);
   }

   SocketHandle listener{};
   REQUIRE_NOTHROW(listener.value_ = transport::SocketPlatform::Listen(port));
   REQUIRE(transport::SocketPlatform::Valid(listener.value_));
}

TEST_CASE(
  "WebSocket output limit rejects large messages without closing the stream",
  "[transport]"
) {
   Pool<true, 2>              pool{"WebSocket output limit"};
   transport::SocketReadiness readiness{pool};
   StreamPair                 pair;
   auto socket = transport::AsyncSocket::Adopt(readiness, pair.server_.Release());
   auto job    = Promise<void>{[socket] {
      return QueueLimitFlow::Server(socket);
   }};

   auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
   while (!job.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
   }
   bool const done = job.Done();
   socket->Stop();
   REQUIRE(done);
   REQUIRE(job.Resolved());
}

TEST_CASE("TCP listeners reject duplicate binds and report empty accepts", "[transport]") {
   transport::SocketPlatform platform;
   SocketHandle              listener{transport::SocketPlatform::Listen(0)};
   sockaddr_in               address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   REQUIRE(getsockname(listener.value_, SockAddr(address), &length) == 0);
   REQUIRE(
     transport::SocketPlatform::Accept(listener.value_) == transport::SocketPlatform::INVALID
   );
   REQUIRE_THROWS_AS(
     transport::SocketPlatform::Socket{transport::SocketPlatform::Listen(ntohs(address.sin_port))},
     std::system_error
   );
   REQUIRE_THROWS_AS(
     transport::SocketPlatform::Accept(transport::SocketPlatform::INVALID), std::system_error
   );
}

TEST_CASE("Native socket owners transfer ownership and close on scope exit", "[transport]") {
   using Socket = transport::SocketPlatform::Socket;
   transport::SocketPlatform platform;
   Socket                    replacement{transport::SocketPlatform::Listen(0)};
   auto const                replaced_native = replacement.Get();
   transport::NativeSocket   original_native{};
   {
      Socket original{transport::SocketPlatform::Listen(0)};
      original_native = original.Get();
      Socket moved{std::move(original)};
      REQUIRE(moved.Get() == original_native);

      // Both owners on the left-hand side are emptied by the moves; letting them go out of scope
      // here proves it: a non-empty moved-from owner would close the transferred handle.
      replacement = std::move(moved);
   }
   REQUIRE(replacement.Get() == original_native);

   sockaddr_in address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif
   // The handle `replacement` held before the assignment was closed by the assignment.
   REQUIRE(getsockname(replaced_native, SockAddr(address), &length) != 0);
   // The transferred handle is still open: neither moved-from owner closed it on scope exit.
   REQUIRE(getsockname(original_native, SockAddr(address), &length) == 0);

   auto unwind = [&] {
      Socket owner{replacement.Release()};
      throw std::runtime_error("scope exit");
   };
   REQUIRE_THROWS_AS(unwind(), std::runtime_error);
   REQUIRE_FALSE(transport::SocketPlatform::Valid(replacement.Get()));
   REQUIRE(getsockname(original_native, SockAddr(address), &length) != 0);
}

TEST_CASE("WebSocket streams handle EOF and stopped socket operations", "[transport]") {
   Pool<true, 2>              pool{"WebSocket shutdown"};
   transport::SocketReadiness readiness{pool};
   StreamPair                 pair;
   auto                   socket = transport::AsyncSocket::Adopt(readiness, pair.server_.Release());
   transport::HttpRequest request;
   request.method_  = transport::Method::GET;
   request.major_   = 1;
   request.minor_   = 1;
   request.headers_ = {
     {"Host", "localhost"},
     {"Upgrade", "websocket"},
     {"Connection", "Upgrade"},
     {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
     {"Sec-WebSocket-Version", "13"}
   };
   auto accepted = transport::WebSocketStream::Accept(socket, std::move(request));
   if (!DoneWithin(accepted)) {
      socket->Stop();
      FAIL("WebSocket upgrade did not finish");
   }
   REQUIRE(accepted.Resolved());
   auto stream = accepted.Value();

   SECTION("EOF ends a read") {
      std::array<char, RESPONSE_BUFFER_BYTES> response{};
      std::string                             received;
      while (received.find("\r\n\r\n") == std::string::npos) {
         auto const count = transport::SocketPlatform::Receive(pair.client_.value_, response);
         REQUIRE(count > 0);
         received.append(response.data(), static_cast<std::size_t>(count));
      }
      auto read = stream->Read();
      {
         SocketHandle client{pair.client_.Release()};
      }
      if (!DoneWithin(read)) {
         stream->Stop();
         FAIL("WebSocket read did not finish after EOF");
      }
      REQUIRE(read.Resolved());
      REQUIRE_FALSE(read.Value().has_value());
   }
   SECTION("stopping the stream rejects a pending read") {
      auto read = stream->Read();
      stream->Stop();
      REQUIRE(DoneWithin(read));
      REQUIRE(read.Rejected());
      REQUIRE(stream->Stopped());
   }
   SECTION("socket write failure stops the stream") {
      socket->Stop();
      auto write = stream->WriteText("message");
      REQUIRE(DoneWithin(write));
      REQUIRE(write.Rejected());
      REQUIRE(stream->Stopped());
   }
   SECTION("binary messages round-trip with their frame type") {
      std::array<char, RESPONSE_BUFFER_BYTES> response{};
      std::string                             received;
      while (received.find("\r\n\r\n") == std::string::npos) {
         auto const count = transport::SocketPlatform::Receive(pair.client_.value_, response);
         REQUIRE(count > 0);
         received.append(response.data(), static_cast<std::size_t>(count));
      }

      // A masked binary frame from the client: FIN + opcode 0x2, mask 01 02 03 04. The payload
      // is not valid UTF-8 on purpose - that is what separates binary from text.
      std::string const                          payload{"\x00\x01\xff\xfe", 4};
      auto const                                 payload_bytes = std::span{payload};
      std::array<std::uint8_t, MASK_BYTES> const mask{0x01, 0x02, 0x03, 0x04};
      std::string                                frame{};
      frame.push_back(static_cast<char>(BINARY_FRAME_FIN_OPCODE));
      frame.push_back(static_cast<char>(MASKED_FRAME_BIT | payload_bytes.size()));
      for (auto const mask_byte : mask) {
         frame.push_back(static_cast<char>(mask_byte));
      }
      for (std::size_t i = 0; i < payload_bytes.size(); ++i) {
         frame.push_back(
           static_cast<char>(
             static_cast<unsigned char>(payload_bytes.subspan(i).front()) ^ mask.at(i % mask.size())
           )
         );
      }

      auto read = stream->Read();
      static_cast<void>(transport::SocketPlatform::Send(pair.client_.value_, frame));
      REQUIRE(DoneWithin(read));
      REQUIRE(read.Resolved());
      REQUIRE(read.Value() == payload);
      REQUIRE(stream->LastMessageWasBinary());

      auto write = stream->WriteBinary(payload);
      REQUIRE(DoneWithin(write));
      REQUIRE(write.Resolved());

      // Server frames are unmasked: FIN + binary opcode, the length, then the payload.
      std::string echoed{};
      while (echoed.size() < 2 + payload.size()) {
         auto const count = transport::SocketPlatform::Receive(pair.client_.value_, response);
         REQUIRE(count > 0);
         echoed.append(response.data(), static_cast<std::size_t>(count));
      }
      REQUIRE(static_cast<unsigned char>(echoed.at(0)) == BINARY_FRAME_FIN_OPCODE);
      REQUIRE(static_cast<unsigned char>(echoed.at(1)) == payload.size());
      REQUIRE(echoed.substr(2, payload.size()) == payload);
   }
}

TEST_CASE("HTTP reader rejects incomplete requests at EOF", "[transport]") {
   Pool<true, 2>              pool{"HTTP EOF"};
   transport::SocketReadiness readiness{pool};
   StreamPair                 pair;
   auto              socket  = transport::AsyncSocket::Adopt(readiness, pair.server_.Release());
   auto              read    = transport::HttpRequestReader::Read(socket);
   std::string const partial = "GET / HTTP/1.1\r\nHost:";
   REQUIRE(
     transport::SocketPlatform::Send(pair.client_.value_, partial)
     == static_cast<int>(partial.size())
   );
   {
      SocketHandle client{pair.client_.Release()};
   }
   if (!DoneWithin(read)) {
      socket->Stop();
      FAIL("HTTP reader did not finish after EOF");
   }
   REQUIRE(read.Rejected());
}

TEST_CASE("A gathered write keeps part order and resumes mid-part after a stall", "[transport]") {
   Pool<true, 2>              pool{"gathered write"};
   transport::SocketReadiness readiness{pool};
   StreamPair                 pair;
   auto socket = transport::AsyncSocket::Adopt(readiness, pair.server_.Release());

   // Four 128 KiB parts with an empty one in the middle. The total is far past any socket buffer,
   // so the send stalls and the resume has to continue in the middle of a part rather than at a
   // part boundary - which is the whole difficulty of a gathered write.
   std::vector<std::string> parts{};
   std::string              expected{};
   for (std::size_t i = 0; i < 4; ++i) {
      parts.emplace_back(LARGE_PART_BYTES, static_cast<char>('a' + i));
      expected += parts.back();
      if (i == 1) {
         parts.emplace_back();
      }
   }

   std::string received{};
   auto        reader = std::thread([&] {
      std::array<char, READ_CHUNK_BYTES> buffer{};
      while (received.size() < expected.size()) {
         auto const count = transport::SocketPlatform::Receive(pair.client_.value_, buffer);
         if (count <= 0) {
            return;
         }
         received.append(buffer.data(), static_cast<std::size_t>(count));
      }
   });

   auto write = socket->WriteMany(std::move(parts));
   auto done  = DoneWithin(write);
   reader.join();

   REQUIRE(done);
   REQUIRE(write.Resolved());
   REQUIRE(received.size() == expected.size());
   REQUIRE(received == expected);
}
