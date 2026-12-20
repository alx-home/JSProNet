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
 * @file IocpTransportTest.cpp
 * @brief Tests for the completion-port transport.
 *
 * Only built where completion ports exist. The tests use real loopback sockets rather than a mock,
 * because the thing under test *is* the interaction with the kernel: posting an operation, getting
 * a completion, and settling exactly once.
 */

#include <jspronet/core/Error.h>
#include <jspronet/core/Proactor.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/Transport.h>

#include <catch2/catch_test_macros.hpp>

#if JSPRONET_HAS_IOCP

#   include <ws2tcpip.h>

#   include <array>
#   include <bit>
#   include <chrono>
#   include <cstddef>
#   include <cstdint>
#   include <memory>
#   include <string>
#   include <thread>

namespace {

using namespace std::chrono_literals;

constexpr std::size_t               KIB                   = 1024;
constexpr std::size_t               SMALL_BUFFER_BYTES    = 16;
constexpr std::size_t               GATHER_BUFFER_BYTES   = 64;
constexpr std::size_t               EXPECTED_GATHER_BYTES = 16;
constexpr std::size_t               LARGE_PART_BYTES      = 128 * KIB;
constexpr std::size_t               READ_CHUNK_BYTES      = 16 * KIB;
constexpr std::chrono::milliseconds DEFAULT_WAIT_BUDGET{10'000};
constexpr std::chrono::milliseconds LARGE_TRANSFER_BUDGET{30'000};
constexpr std::chrono::milliseconds SHORT_HEADER_TIMEOUT{150};

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
sockaddr*
SockAddr(sockaddr_in& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

/** @brief Connected loopback sockets, closed on destruction. */
class Pair {
public:
   Pair()
      : listener_{transport::SocketPlatform::Listen(0)} {
      REQUIRE(transport::SocketPlatform::Valid(listener_));

      sockaddr_in address{};
      int         length = sizeof(address);
      REQUIRE(getsockname(listener_, SockAddr(address), &length) == 0);

      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      client_                 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(connect(client_, SockAddr(address), sizeof(address)) == 0);
      server_ = transport::SocketPlatform::Accept(listener_);
      REQUIRE(transport::SocketPlatform::Valid(server_));
   }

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

   /** @brief Owns the socket runtime (`WSAStartup`); the statics below need it up first. */
   transport::SocketPlatform platform_{};
   transport::NativeSocket   listener_{transport::SocketPlatform::INVALID};
   transport::NativeSocket   client_{transport::SocketPlatform::INVALID};
   transport::NativeSocket   server_{transport::SocketPlatform::INVALID};
};

/** @brief Build a transport over the server end of a loopback pair. */
std::shared_ptr<transport::ITransport>
MakeTransport(
  std::shared_ptr<transport::IIoProactor> proactor,
  transport::NativeSocket                 socket,
  transport::Timeouts                     timeouts = transport::Timeouts::Default()
) {
   auto const handle = socket;
   return transport::MakeIocpTransport(
     std::move(proactor), handle, transport::Limits::Local(), std::move(timeouts)
   );
}

/** @brief Wait for a promise with a bound, so a regression fails instead of hanging. */
template <class T>
bool
DoneWithin(Promise<T> const& promise, std::chrono::milliseconds budget = DEFAULT_WAIT_BUDGET) {
   auto const deadline = std::chrono::steady_clock::now() + budget;
   while (!promise.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   return promise.Done();
}

}  // namespace

TEST_CASE("The completion transport carries data in both directions", "[iocp]") {
   auto const proactor = transport::MakeIocpProactor(2);
   REQUIRE(proactor->Threads() == 2);

   Pair pair{};
   auto transport = MakeTransport(proactor, pair.server_);

   // Send from the peer, read through the transport.
   std::string const payload = "hello completion port";
   REQUIRE(
     transport::SocketPlatform::Send(pair.client_, std::span<char const>{payload})
     == static_cast<int>(payload.size())
   );

   auto read = transport->ReadString();
   REQUIRE(DoneWithin(read));
   REQUIRE(read.Resolved());
   REQUIRE(read.Value() == payload);

   // And back the other way.
   auto write = transport->Write(std::string_view{"pong"});
   REQUIRE(DoneWithin(write));
   REQUIRE(write.Resolved());

   std::array<char, SMALL_BUFFER_BYTES> buffer{};
   REQUIRE(transport::SocketPlatform::Receive(pair.client_, buffer) == 4);
   REQUIRE(std::string{buffer.data(), 4} == "pong");

   transport->Stop();
}

TEST_CASE("A gathered write keeps part order across the completion path", "[iocp]") {
   auto const proactor = transport::MakeIocpProactor(1);
   Pair       pair{};
   auto       transport = MakeTransport(proactor, pair.server_);

   std::vector<std::string>           parts{"header:", "body:", "tail"};
   std::vector<std::span<char const>> views{};
   for (auto const& part : parts) {
      views.emplace_back(part);
   }

   auto write = transport->WriteMany(views);
   REQUIRE(DoneWithin(write));
   REQUIRE(write.Resolved());

   // Non-blocking with a deadline: an unbounded blocking `Receive` would turn a write that produced
   // nothing into a hung test instead of a failing one.
   transport::SocketPlatform::Nonblocking(pair.client_);

   std::string                           received{};
   std::array<char, GATHER_BUFFER_BYTES> buffer{};
   auto const                            deadline = std::chrono::steady_clock::now() + 10s;
   // 7 + 5 + 4 bytes.
   while (received.size() < EXPECTED_GATHER_BYTES && std::chrono::steady_clock::now() < deadline) {
      auto const count = transport::SocketPlatform::Receive(pair.client_, buffer);
      if (count > 0) {
         received.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   REQUIRE(received == "header:body:tail");

   transport->Stop();
}

TEST_CASE("A large transfer resumes inside a part rather than at its boundary", "[iocp]") {
   auto const proactor = transport::MakeIocpProactor(1);
   Pair       pair{};
   auto       transport = MakeTransport(proactor, pair.server_);

   // Well past any socket buffer, so the post completes partially and the loop has to resume.
   std::vector<std::string>           parts{};
   std::string                        expected{};
   std::vector<std::span<char const>> views{};
   for (std::size_t i = 0; i < 3; ++i) {
      parts.emplace_back(LARGE_PART_BYTES, static_cast<char>('a' + i));
      expected += parts.back();
   }
   for (auto const& part : parts) {
      views.emplace_back(part);
   }

   std::string received{};
   auto        reader = std::thread([&] {
      std::array<char, READ_CHUNK_BYTES> buffer{};
      while (received.size() < expected.size()) {
         auto const count = transport::SocketPlatform::Receive(pair.client_, buffer);
         if (count <= 0) {
            return;
         }
         received.append(buffer.data(), static_cast<std::size_t>(count));
      }
   });

   auto write = transport->WriteMany(views);
   auto done  = DoneWithin(write, LARGE_TRANSFER_BUDGET);
   reader.join();

   REQUIRE(done);
   REQUIRE(write.Resolved());
   REQUIRE(received == expected);

   transport->Stop();
}

TEST_CASE("A read that misses its deadline reports TIMEOUT", "[iocp]") {
   auto const proactor = transport::MakeIocpProactor(1);

   // A tight header deadline, with a peer that never sends: the timer cancels the posted receive.
   transport::Timeouts timeouts{};
   timeouts.header_ = SHORT_HEADER_TIMEOUT;

   Pair pair{};
   auto transport = MakeTransport(proactor, pair.server_, timeouts);

   auto read = transport->ReadString();
   REQUIRE(DoneWithin(read));
   REQUIRE(read.Rejected());

   auto const error = read.Exception();
   REQUIRE(error);
   try {
      std::rethrow_exception(error);
   } catch (transport::TransportError const& failure) {
      REQUIRE(failure.Code() == transport::ErrorCode::TIMEOUT);
   }

   transport->Stop();
}

TEST_CASE("Stopping rejects an outstanding read with CANCELLED", "[iocp]") {
   auto const proactor = transport::MakeIocpProactor(1);
   Pair       pair{};
   auto       transport = MakeTransport(proactor, pair.server_);

   auto read = transport->ReadString();
   transport->Stop();

   REQUIRE(DoneWithin(read));
   REQUIRE(read.Rejected());

   auto const error = read.Exception();
   REQUIRE(error);
   try {
      std::rethrow_exception(error);
   } catch (transport::TransportError const& failure) {
      REQUIRE(failure.Code() == transport::ErrorCode::CANCELLED);
   }

   REQUIRE(transport->Stopped());
   REQUIRE_THROWS_AS(transport->Read(std::span<char>{}), transport::TransportError);
}

TEST_CASE("A peer closing the connection reads as end of stream", "[iocp]") {
   auto const proactor = transport::MakeIocpProactor(1);
   Pair       pair{};
   auto       transport = MakeTransport(proactor, pair.server_);

   // Closing the peer must resolve the read with zero bytes, not hang: the upper layers turn an
   // empty read into `END_OF_STREAM`.
   auto read = transport->ReadString();
   transport::SocketPlatform::Close(pair.client_);
   pair.client_ = transport::SocketPlatform::INVALID;

   auto done = DoneWithin(read);
   if (!done) {
      transport->Stop();
   }

   REQUIRE(done);
   REQUIRE(read.Resolved());
   REQUIRE(read.Value().empty());

   transport->Stop();
}

#endif
