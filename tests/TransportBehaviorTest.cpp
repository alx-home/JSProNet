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

#include <jspronet/core/Acceptor.h>
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/core/Transport.h>

#include <promise/Pool.h>
#include <promise/promise.h>

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <chrono>
#include <string>
#include <thread>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

constexpr std::size_t SMALL_IO_BYTES     = 8;
constexpr int         DRAIN_DELAY_MS     = 200;
constexpr int         RESET_SETTLE_MS    = 50;
constexpr std::size_t KIB_BYTES          = 1024;
constexpr std::size_t GATHER_PART_BYTES  = 32 * KIB_BYTES;
constexpr std::size_t SINGLE_WRITE_BYTES = 64 * KIB_BYTES;
constexpr std::size_t RESET_WRITE_BYTES  = 256 * KIB_BYTES;

template <typename T>
void
WaitDone(Promise<T>& promise) {
   auto const deadline = Clock::now() + 5000ms;
   while (!promise.Done() && Clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(promise.Done());
}

struct Pair {
   transport::NativeSocket client_{transport::SocketPlatform::INVALID};
   transport::NativeSocket server_{transport::SocketPlatform::INVALID};
   transport::NativeSocket listener_{transport::SocketPlatform::INVALID};

   Pair()
      : listener_{transport::SocketPlatform::Listen(0)} {
      constexpr int ACCEPT_POLL_ATTEMPTS = 2000;
      sockaddr_in   address{};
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
      auto const port = ntohs(address.sin_port);

      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(port);
      client_ = static_cast<transport::NativeSocket>(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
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

      for (int attempt = 0;
           attempt < ACCEPT_POLL_ATTEMPTS && !transport::SocketPlatform::Valid(server_);
           ++attempt) {
         server_ = transport::SocketPlatform::Accept(listener_);
         if (!transport::SocketPlatform::Valid(server_)) {
            std::this_thread::sleep_for(1ms);
         }
      }
      REQUIRE(transport::SocketPlatform::Valid(server_));
   }

   Pair(Pair const&)            = delete;
   Pair& operator=(Pair const&) = delete;
   Pair(Pair&&)                 = delete;
   Pair& operator=(Pair&&)      = delete;

   ~Pair() {
      if (transport::SocketPlatform::Valid(listener_)) {
         transport::SocketPlatform::Close(listener_);
      }
      if (transport::SocketPlatform::Valid(client_)) {
         transport::SocketPlatform::Close(client_);
      }
      if (transport::SocketPlatform::Valid(server_)) {
         transport::SocketPlatform::Close(server_);
      }
   }

   transport::NativeSocket ReleaseClient() {
      return std::exchange(client_, transport::SocketPlatform::INVALID);
   }
   transport::NativeSocket ReleaseServer() {
      return std::exchange(server_, transport::SocketPlatform::INVALID);
   }
};

void
ShrinkSendBuffer(transport::NativeSocket socket) {
   int const size = 4096;
   setsockopt(
     socket,
     SOL_SOCKET,
     SO_SNDBUF,
     reinterpret_cast<char const*>(&size),  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
     sizeof(size)
   );
}

void
DrainSocket(transport::NativeSocket socket, std::size_t expected) {
   constexpr std::size_t               DRAIN_CHUNK_BYTES = 16384;
   std::array<char, DRAIN_CHUNK_BYTES> buffer{};
   std::size_t                         received = 0;
   auto const                          deadline = Clock::now() + 5000ms;
   while (received < expected && Clock::now() < deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         received += static_cast<std::size_t>(count);
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }
}

class RecordingTransport final : public transport::ITransport {
public:
   Promise<std::size_t> Read(std::span<char>) noexcept(false) override {
      return Promise<std::size_t>::Resolve(0);
   }
   Promise<std::string> ReadString() noexcept(false) override {
      return Promise<std::string>::Resolve(std::string{});
   }
   Promise<void> Write(std::span<char const> data) noexcept(false) override {
      written_.append(data.data(), data.size());
      return Promise<void>::Resolve();
   }
   void               Stop() noexcept override { stopped_ = true; }
   [[nodiscard]] bool Stopped() const noexcept override { return stopped_; }

   std::string written_{};
   bool        stopped_{false};
};

}  // namespace

TEST_CASE("PlainTransport rejects operations after Stop", "[transport]") {
   Pool<true, 2>              pool{"transport stop test"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;

   auto outbound = transport::PlainTransport::Adopt(readiness, pair.ReleaseClient());
   auto inbound  = transport::PlainTransport::Adopt(readiness, pair.ReleaseServer());

   outbound->Stop();
   outbound->Stop();
   REQUIRE(outbound->Stopped());

   std::array<char, SMALL_IO_BYTES>     buffer{};
   auto                                 read        = outbound->Read(buffer);
   auto                                 read_string = outbound->ReadString();
   auto                                 write = outbound->Write(std::span<char const>{"data"});
   std::string                          part{"part"};
   std::array<std::span<char const>, 1> parts{std::span<char const>{part}};
   auto                                 many = outbound->WriteMany(parts);
   for (auto* base :
        {static_cast<void*>(&read),
         static_cast<void*>(&read_string),
         static_cast<void*>(&write),
         static_cast<void*>(&many)}) {
      static_cast<void>(base);
   }
   auto const deadline = Clock::now() + 5000ms;
   while ((!read.Done() || !read_string.Done() || !write.Done() || !many.Done())
          && Clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }
   REQUIRE(read.Done());
   REQUIRE(read.Rejected());
   REQUIRE(read_string.Done());
   REQUIRE(read_string.Rejected());
   REQUIRE(write.Done());
   REQUIRE(write.Rejected());
   REQUIRE(many.Done());
   REQUIRE(many.Rejected());

   inbound->Stop();
}

TEST_CASE("PlainTransport outlives a destroyed SocketReadiness facade", "[transport]") {
   // Transports hold a retained lease on the poller state: a worker thread or deferred coroutine
   // can still release a transport after the owner scope has destroyed the readiness facade.
   transport::SocketPlatform                  runtime{};
   Pool<true, 2>                              pool{"transport lifetime test"};
   Pair                                       pair;
   std::shared_ptr<transport::PlainTransport> transport;

   {
      transport::SocketReadiness readiness{pool};
      transport = transport::PlainTransport::Adopt(readiness, pair.ReleaseClient());
   }

   // The facade is gone; the poller is stopped, so new operations reject instead of touching a
   // destroyed object or hanging on a dead poller. The peer keeps the socket open so the read
   // really needs readiness rather than observing EOF.
   std::array<char, SMALL_IO_BYTES> buffer{};
   auto                             read = transport->Read(buffer);
   WaitDone(read);
   REQUIRE(read.Rejected());

   transport->Stop();
   transport.reset();
}

TEST_CASE("PlainTransport handles empty and large gathered writes", "[transport]") {
   Pool<true, 2>              pool{"transport write test"};
   transport::SocketReadiness readiness{pool};

   SECTION("empty parts resolve without sending") {
      Pair        pair;
      auto        outbound = transport::PlainTransport::Adopt(readiness, pair.ReleaseClient());
      std::string empty{};
      std::array<std::span<char const>, 2> parts{
        std::span<char const>{empty}, std::span<char const>{}
      };
      auto promise = outbound->WriteMany(parts);
      WaitDone(promise);
      REQUIRE(promise.Resolved());
      outbound->Stop();
   }

   SECTION("large gathered write waits for writability and resumes mid-part") {
      Pair pair;
      ShrinkSendBuffer(pair.client_);
      auto        outbound = transport::PlainTransport::Adopt(readiness, pair.ReleaseClient());
      auto        server   = pair.ReleaseServer();
      std::string first(GATHER_PART_BYTES, 'a');
      std::string second(GATHER_PART_BYTES, 'b');
      std::array<std::span<char const>, 2> parts{
        std::span<char const>{first}, std::span<char const>{second}
      };
      auto const  total = first.size() + second.size();
      std::thread drain{[server, total] {
         std::this_thread::sleep_for(std::chrono::milliseconds{DRAIN_DELAY_MS});
         DrainSocket(server, total);
         transport::SocketPlatform::Close(server);
      }};
      auto        promise = outbound->WriteMany(parts);
      WaitDone(promise);
      REQUIRE(promise.Resolved());
      drain.join();
      outbound->Stop();
   }

   SECTION("large single write waits for writability") {
      Pair pair;
      ShrinkSendBuffer(pair.client_);
      auto        outbound = transport::PlainTransport::Adopt(readiness, pair.ReleaseClient());
      auto        server   = pair.ReleaseServer();
      std::string payload(SINGLE_WRITE_BYTES, 'c');
      std::thread drain{[server, size = payload.size()] {
         std::this_thread::sleep_for(std::chrono::milliseconds{DRAIN_DELAY_MS});
         DrainSocket(server, size);
         transport::SocketPlatform::Close(server);
      }};
      auto        promise = outbound->Write(std::span<char const>{payload});
      WaitDone(promise);
      REQUIRE(promise.Resolved());
      drain.join();
      outbound->Stop();
   }

   SECTION("send after peer reset reports an error") {
      Pair   pair;
      auto   outbound = transport::PlainTransport::Adopt(readiness, pair.ReleaseClient());
      auto   server   = pair.ReleaseServer();
      linger reset{};
      reset.l_onoff  = 1;
      reset.l_linger = 0;
      setsockopt(
        server,
        SOL_SOCKET,
        SO_LINGER,
        reinterpret_cast<char const*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
          &reset
        ),
        sizeof(reset)
      );
      transport::SocketPlatform::Close(server);
      std::this_thread::sleep_for(std::chrono::milliseconds{RESET_SETTLE_MS});
      constexpr int REJECT_POLL_ATTEMPTS = 16;
      std::string   payload(RESET_WRITE_BYTES, 'd');
      bool          rejected = false;
      for (int attempt = 0; attempt < REJECT_POLL_ATTEMPTS && !rejected; ++attempt) {
         auto promise = outbound->Write(std::span<char const>{payload});
         WaitDone(promise);
         rejected = promise.Rejected();
      }
      auto many_parts = std::array<std::span<char const>, 2>{
        std::span<char const>{payload}, std::span<char const>{payload}
      };
      bool many_rejected = false;
      for (int attempt = 0; attempt < REJECT_POLL_ATTEMPTS && !many_rejected; ++attempt) {
         auto promise = outbound->WriteMany(many_parts);
         WaitDone(promise);
         many_rejected = promise.Rejected();
      }
      outbound->Stop();
      REQUIRE(rejected);
      REQUIRE(many_rejected);
   }
}

TEST_CASE("The default ITransport::WriteMany writes parts in order", "[transport]") {
   auto                                 transport = std::make_shared<RecordingTransport>();
   std::array<std::string, 3>           strings{"one", "", "two"};
   std::array<std::span<char const>, 3> parts{
     std::span<char const>{strings.at(0)},
     std::span<char const>{strings.at(1)},
     std::span<char const>{strings.at(2)}
   };
   auto promise = transport->WriteMany(parts);
   WaitDone(promise);
   REQUIRE(promise.Resolved());
   REQUIRE(transport->written_ == "onetwo");
}

TEST_CASE("AsyncSocket direct construction and stopped wrapper operations", "[transport]") {
   Pool<true, 2>              pool{"async socket direct test"};
   transport::SocketReadiness readiness{pool};
   Pair                       pair;

   auto socket = std::make_shared<transport::AsyncSocket>(readiness, pair.ReleaseClient());
   transport::SocketPlatform::Close(pair.ReleaseServer());
   REQUIRE(socket->NegotiatedProtocol().empty());
   auto read = socket->Read();
   WaitDone(read);
   REQUIRE(read.Resolved());
   REQUIRE(read.Value().empty());

   socket->Stop();

   auto write = socket->Write("data");
   WaitDone(write);
   REQUIRE(write.Rejected());
}

TEST_CASE("Acceptor WaitNext returns STOPPED after Stop", "[transport]") {
   Pool<true, 2>              pool{"acceptor stop test"};
   transport::SocketReadiness readiness{pool};
   auto const                 listener = transport::SocketPlatform::Listen(0);
   {
      transport::Acceptor acceptor{readiness, listener};
      acceptor.Stop();
      auto promise = acceptor.WaitNext();
      WaitDone(promise);
      REQUIRE(promise.Resolved());
      REQUIRE(promise.Value().outcome_ == transport::AcceptOutcome::STOPPED);
   }
}
