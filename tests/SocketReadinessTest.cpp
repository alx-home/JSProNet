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

#ifdef _WIN32
#   include <winsock2.h>
#   include <ws2tcpip.h>
#   ifndef NDEBUG
#      include <windows.h>
#   endif
#else
#   include <arpa/inet.h>
#   include <sys/socket.h>
#   include <unistd.h>
#   if !defined(NDEBUG) && (defined(__linux__) || defined(__APPLE__))
#      include <pthread.h>
#   endif
#endif

#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/core/AsyncSocket.h>
#include <jspronet/core/IoBackend.h>
#include <jspronet/core/Observability.h>
#include <catch2/catch_test_macros.hpp>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <thread>

namespace {

constexpr std::size_t WORD_BYTES             = 5;
constexpr std::size_t POOL_THREADS           = 10;
constexpr int         CANCEL_LOOP_ITERATIONS = 50;

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
sockaddr*
SockAddr(sockaddr_in& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

/** @brief Build an enum from its raw representation, including values with no enumerator. */
template <typename ENUM, typename RAW>
[[nodiscard]] ENUM
FromRaw(RAW raw) noexcept {
   return std::bit_cast<ENUM>(raw);
}

class Datagram {
public:
   transport::NativeSocket socket_;
   sockaddr_in             address_{};

   Datagram(Datagram const&)            = delete;
   Datagram& operator=(Datagram const&) = delete;
   Datagram(Datagram&&)                 = delete;
   Datagram& operator=(Datagram&&)      = delete;

   Datagram()
      : socket_(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)) {
      REQUIRE(transport::SocketPlatform::Valid(socket_));
      address_.sin_family      = AF_INET;
      address_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      REQUIRE(bind(socket_, SockAddr(address_), sizeof(address_)) == 0);
#ifdef _WIN32
      int length = sizeof(address_);
#else
      socklen_t length = sizeof(address_);
#endif
      REQUIRE(getsockname(socket_, SockAddr(address_), &length) == 0);
   }
   ~Datagram() {
      if (socket_ == transport::SocketPlatform::INVALID) {
         return;
      }
#ifdef _WIN32
      closesocket(socket_);
#else
      close(socket_);
#endif
   }
};

class PromiseCheck {
public:
   template <class T>
   static bool DoneWithin(Promise<T> const& promise) {
      auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
      while (!promise.Done() && std::chrono::steady_clock::now() < deadline) {
         std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }

      return promise.Done();
   }
};

}  // namespace

TEST_CASE("Asynchronous socket reads, writes and cancels", "[transport]") {
   Pool<true, 2>              pool{"socket operation test"};
   transport::SocketReadiness readiness{pool};
   Datagram                   receiver;
   Datagram                   sender;
   REQUIRE(connect(sender.socket_, SockAddr(receiver.address_), sizeof(receiver.address_)) == 0);
   REQUIRE(connect(receiver.socket_, SockAddr(sender.address_), sizeof(sender.address_)) == 0);

   auto socket      = transport::AsyncSocket::Adopt(readiness, receiver.socket_);
   receiver.socket_ = transport::SocketPlatform::INVALID;
   auto input       = socket->Read();
   auto duplicate   = socket->Read();
   REQUIRE(PromiseCheck::DoneWithin(duplicate));
   REQUIRE(duplicate.Rejected());
   REQUIRE(send(sender.socket_, "hello", 5, 0) == 5);
   REQUIRE(PromiseCheck::DoneWithin(input));
   REQUIRE(input.Resolved());
   REQUIRE(input.Value() == "hello");

   auto output = socket->Write("world");
   REQUIRE(PromiseCheck::DoneWithin(output));
   REQUIRE(output.Resolved());
   std::array<char, WORD_BYTES> buffer{};
   REQUIRE(recv(sender.socket_, buffer.data(), static_cast<int>(buffer.size()), 0) == 5);
   REQUIRE(std::string(buffer.begin(), buffer.end()) == "world");

   auto pending = socket->Read();
   socket->Stop();
   REQUIRE(PromiseCheck::DoneWithin(pending));
   REQUIRE(pending.Rejected());
   auto after_stop = socket->Read();
   REQUIRE(PromiseCheck::DoneWithin(after_stop));
   REQUIRE(after_stop.Rejected());
}

TEST_CASE("Socket readiness resolves without blocking pool workers", "[transport]") {
   Pool<true, 1>              pool{"socket readiness test"};
   transport::SocketReadiness readiness{pool};
   Datagram                   receiver;
   Datagram                   sender;

   std::atomic<bool> resumed{false};
   std::atomic<bool> resumed_on_pool{false};
   auto              readable = Promise<void>{[&]() -> Promise<void> {
      co_await readiness.Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
      resumed_on_pool = std::this_thread::get_id() == pool.ThreadIds().at(0);
      resumed         = true;
   }};
   auto writable = readiness.Wait(sender.socket_, transport::SocketReadiness::Event::WRITE);
   REQUIRE(PromiseCheck::DoneWithin(writable));
   REQUIRE(writable.Resolved());
   REQUIRE_FALSE(readable.Done());

   char const message = 'x';
   REQUIRE(
     sendto(sender.socket_, &message, 1, 0, SockAddr(receiver.address_), sizeof(receiver.address_))
     == 1
   );
   REQUIRE(PromiseCheck::DoneWithin(readable));
   REQUIRE(readable.Resolved());
   REQUIRE(resumed);
   REQUIRE(resumed_on_pool);
   readiness.Cancel(receiver.socket_);
   readiness.Cancel(sender.socket_);
}

TEST_CASE("Repeated cancellation releases the socket before it is closed", "[transport]") {
   Pool<true, POOL_THREADS>   pool{"socket readiness test"};
   transport::SocketReadiness readiness{pool};

   // One socket for the whole loop, deliberately. `Cancel` removes the waiter synchronously, but
   // the reactor's snapshot - what `epoll_ctl` is still iterating - is only rebuilt on the poller
   // thread, so closing a descriptor immediately after cancelling races it, which TSan reports
   // inside `close`. Keeping the descriptor alive for the duration is what the library's contract
   // asks for anyway ("the socket must remain valid until cancellation or completion") and it is
   // also how a real connection behaves: it is cancelled, then closed once the transport is gone.
   Datagram receiver;

   for (int i = 0; i < CANCEL_LOOP_ITERATIONS; ++i) {
      auto wait = readiness.Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
      readiness.Cancel(receiver.socket_);
      REQUIRE(PromiseCheck::DoneWithin(wait));
      REQUIRE(wait.Rejected());
   }
}

TEST_CASE("Socket readiness cancels pending waits and stops", "[transport]") {
   Pool<true, POOL_THREADS>   pool{"socket readiness test"};
   transport::SocketReadiness readiness{pool};
   Datagram                   receiver;

#ifdef _WIN32
   auto invalid = readiness.Wait(INVALID_SOCKET, transport::SocketReadiness::Event::READ);
#else
   auto invalid = readiness.Wait(-2, transport::SocketReadiness::Event::READ);
#endif
   REQUIRE(invalid.Rejected());

   auto invalid_event =
     readiness.Wait(receiver.socket_, FromRaw<transport::SocketReadiness::Event>(-1));
   REQUIRE(invalid_event.Rejected());

   auto cancelled = readiness.Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
   readiness.Cancel(receiver.socket_);
   REQUIRE(PromiseCheck::DoneWithin(cancelled));
   REQUIRE(cancelled.Rejected());

   auto stopped = readiness.Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
   readiness.Stop();
   REQUIRE(PromiseCheck::DoneWithin(stopped));
   REQUIRE(stopped.Rejected());
   auto after_stop = readiness.Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
   REQUIRE(after_stop.Rejected());
}

TEST_CASE("Invalid socket adoption and nonblocking setup fail explicitly", "[transport]") {
   Pool<true, 1>              pool{"invalid socket"};
   transport::SocketReadiness readiness{pool};
   REQUIRE_THROWS_AS(
     transport::AsyncSocket::Adopt(readiness, transport::SocketPlatform::INVALID),
     std::invalid_argument
   );
   REQUIRE_THROWS_AS(
     transport::SocketPlatform::Nonblocking(transport::SocketPlatform::INVALID), std::system_error
   );
}

TEST_CASE("An expired wait is counted as expired", "[transport]") {
   // A deadline that fires is normal traffic - a slow peer, a stopped handler - so it is a counter,
   // not an error. Without this the metric would always read zero and an operator would have no
   // signal that clients are timing out at all.
   Pool<true, 4>              pool{"expiry counter"};
   auto const                 metrics = std::make_shared<transport::Metrics>();
   transport::SocketReadiness readiness{pool, metrics};

   Datagram receiver;

   auto const expired = readiness.Wait(
     receiver.socket_,
     transport::SocketReadiness::Event::READ,
     std::chrono::steady_clock::now() + std::chrono::milliseconds{5}
   );
   REQUIRE(PromiseCheck::DoneWithin(expired));
   REQUIRE(expired.Rejected());

   REQUIRE(metrics->Get(transport::Metric::WAITS_EXPIRED) == 1);

   readiness.Cancel(receiver.socket_);
}

TEST_CASE("An invalid socket is rejected before it reaches the poller", "[transport]") {
   // Replaces an earlier test that closed a registered descriptor from another thread to provoke
   // `POLLNVAL`. That is exactly the usage the library forbids - "the socket must remain valid
   // until cancellation or completion" - and closing it races with the poller's own `epoll_ctl`,
   // which TSan reported as a genuine data race in the test itself. Asserting the documented
   // contract is worth more than a flaky reproduction of an unsupported pattern.
   Pool<true, 4>              pool{"invalid registration"};
   transport::SocketReadiness readiness{pool};

   auto invalid =
     readiness.Wait(transport::SocketPlatform::INVALID, transport::SocketReadiness::Event::READ);
   REQUIRE(PromiseCheck::DoneWithin(invalid));
   REQUIRE(invalid.Rejected());

   readiness.Stop();
}

TEST_CASE("A stopped pool can reject and destroy readiness on the poller thread", "[transport]") {
   Pool<true, 1>     pool{"stopped completion pool"};
   auto              readiness = std::make_unique<transport::SocketReadiness>(pool);
   Datagram          receiver;
   Datagram          sender;
   std::atomic<bool> cancelled{false};

   auto second   = readiness->Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
   auto observer = Promise<void>{[&]() -> Promise<void> {
      try {
         co_await readiness->Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
      } catch (QueueStopped const&) {
         readiness->Cancel(receiver.socket_);
         readiness.reset();
         cancelled = true;
      }
   }};

   pool.Stop();
   char const message = 'x';
   REQUIRE(
     sendto(sender.socket_, &message, 1, 0, SockAddr(receiver.address_), sizeof(receiver.address_))
     == 1
   );
   REQUIRE(PromiseCheck::DoneWithin(observer));
   REQUIRE(observer.Resolved());
   REQUIRE(cancelled);
   REQUIRE(PromiseCheck::DoneWithin(second));
   REQUIRE(second.Rejected());
}

#if !defined(NDEBUG) && (defined(_WIN32) || defined(__linux__) || defined(__APPLE__))
TEST_CASE("Socket readiness poller has a debug thread name", "[transport]") {
   Pool<true, 1>              pool{"thread name test"};
   transport::SocketReadiness readiness{pool};
   Datagram                   receiver;
   Datagram                   sender;
   std::atomic<bool>          named{false};

   auto observer = Promise<void>{[&]() -> Promise<void> {
      try {
         co_await readiness.Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
      } catch (QueueStopped const&) {
#   ifdef _WIN32
         PWSTR description = nullptr;
         if (SUCCEEDED(GetThreadDescription(GetCurrentThread(), &description))) {
            named = description && std::wstring_view{description} == L"SocketReadiness";
            LocalFree(description);
         }
#   else
         constexpr std::size_t                      THREAD_NAME_BUFFER_BYTES = 16;
         std::array<char, THREAD_NAME_BUFFER_BYTES> description{};
         if (pthread_getname_np(pthread_self(), description.data(), description.size()) == 0) {
            named = std::string_view{description.data()} == "SocketReadiness";
         }
#   endif
      }
   }};

   pool.Stop();
   char const message = 'x';
   REQUIRE(
     sendto(sender.socket_, &message, 1, 0, SockAddr(receiver.address_), sizeof(receiver.address_))
     == 1
   );
   REQUIRE(PromiseCheck::DoneWithin(observer));
   REQUIRE(observer.Resolved());
   REQUIRE(named);

   // The receiver is a raw descriptor registered with the poller, so the test owes the same
   // cancellation a transport does before it closes: `Cancel` is what waits for the poller to
   // publish a revision without this socket, and closing first would race `epoll_ctl`.
   readiness.Cancel(receiver.socket_);
}
#endif

TEST_CASE(
  "Concurrent stop tolerates a stopped-pool continuation stopping the poller",
  "[transport]"
) {
   Pool<true, 1>              pool{"stopped completion pool"};
   transport::SocketReadiness readiness{pool};
   Datagram                   receiver;
   std::atomic<bool>          continued{false};

   auto observer = Promise<void>{[&]() -> Promise<void> {
      try {
         co_await readiness.Wait(receiver.socket_, transport::SocketReadiness::Event::READ);
      } catch (QueueStopped const&) {
         readiness.Stop();
         continued = true;
      }
   }};

   pool.Stop();
   std::jthread stopper{[&] {
      readiness.Stop();
   }};
   REQUIRE(PromiseCheck::DoneWithin(observer));
   REQUIRE(observer.Resolved());
   REQUIRE(continued);
}
