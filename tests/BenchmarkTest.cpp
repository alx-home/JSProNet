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
#include <catch2/internal/catch_stdstreams.hpp>

#include <chrono>
#include <algorithm>
#include <cstddef>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <time.h>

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

/** @brief The parsed form of `kRequest`, so a handshake benchmark measures only the handshake. */
transport::HttpRequest const&
UpgradeRequest() {
   static transport::HttpRequest const REQUEST = [] {
      transport::HttpRequestParser parser{};
      static_cast<void>(parser.Feed(std::span<char const>{kRequest}));
      return parser.Request();
   }();

   return REQUEST;
}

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
           "loopback connect failed with error "
           + std::to_string(transport::SocketPlatform::LastError())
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

// The measured bodies are named functions rather than lambdas so the wall-clock benchmarks (Catch2)
// and the CPU measurements below time exactly the same code.

/** @brief Parse the 2 KiB upgrade request in one call. */
std::size_t
ParseRequestOnce() {
   transport::HttpRequestParser parser{};
   auto const                   consumed = parser.Feed(std::span<char const>{kRequest});
   return consumed + parser.Request().headers_.size();
}

/** @brief Parse the 2 KiB upgrade request in 64 B chunks, the streaming worst case. */
std::size_t
ParseRequestChunkedOnce() {
   transport::HttpRequestParser parser{};
   auto const                   request = std::span<char const>{kRequest};
   for (std::size_t offset = 0; offset < request.size(); offset += 64) {
      static_cast<void>(
        parser.Feed(request.subspan(offset, std::min<std::size_t>(64, request.size() - offset)))
      );
   }

   return parser.Request().headers_.size();
}

/** @brief Compute the `Sec-WebSocket-Accept` response for a parsed upgrade request. */
std::size_t
HandshakeOnce() {
   return transport::WebSocketHandshake::Accept(UpgradeRequest()).size();
}

/** @brief Decode one 1 KiB unmasked text frame. */
std::size_t
FeedFrameOnce() {
   transport::WebSocketProtocol protocol{};
   return protocol.Feed(std::span<char const>{kFrame}).size();
}

/** @brief Queue and serialize one 1 KiB masked text frame. */
std::size_t
QueueTextOnce() {
   transport::WebSocketProtocol protocol{};
   protocol.QueueText(std::string(1024, 'x'));
   return protocol.TakeOutput().size();
}

/** @brief Serialize a 4 KiB HTTP response. */
std::size_t
SerializeOnce() {
   return MakeResponse().Serialize().size();
}

/** @brief Wall-clock and CPU time consumed while running a measured body. */
struct CpuTiming {
   /** @brief Elapsed wall-clock time. */
   std::chrono::nanoseconds wall{};
   /** @brief CPU time charged to the whole process, all threads included. */
   std::chrono::nanoseconds process{};
   /** @brief CPU time charged to the calling thread only. */
   std::chrono::nanoseconds thread{};
   /** @brief Number of measured iterations. */
   std::size_t iterations{};
};

/** @brief CPU time consumed by every thread of this process so far. */
std::chrono::nanoseconds
ProcessCpuTime() noexcept {
#ifdef _WIN32
   FILETIME creation{};
   FILETIME exit{};
   FILETIME kernel{};
   FILETIME user{};
   if (!GetProcessTimes(GetCurrentProcess(), &creation, &exit, &kernel, &user)) {
      return {};
   }

   auto const to_nanoseconds = [](FILETIME const& time) {
      ULARGE_INTEGER value{};
      value.LowPart  = time.dwLowDateTime;
      value.HighPart = time.dwHighDateTime;
      return std::chrono::nanoseconds{value.QuadPart * 100};
   };

   return to_nanoseconds(kernel) + to_nanoseconds(user);
#else
   timespec time{};
   if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &time) != 0) {
      return {};
   }

   return std::chrono::seconds{time.tv_sec} + std::chrono::nanoseconds{time.tv_nsec};
#endif
}

/** @brief CPU time consumed by the calling thread so far. */
std::chrono::nanoseconds
ThreadCpuTime() noexcept {
#ifdef _WIN32
   FILETIME creation{};
   FILETIME exit{};
   FILETIME kernel{};
   FILETIME user{};
   if (!GetThreadTimes(GetCurrentThread(), &creation, &exit, &kernel, &user)) {
      return {};
   }

   auto const to_nanoseconds = [](FILETIME const& time) {
      ULARGE_INTEGER value{};
      value.LowPart  = time.dwLowDateTime;
      value.HighPart = time.dwHighDateTime;
      return std::chrono::nanoseconds{value.QuadPart * 100};
   };

   return to_nanoseconds(kernel) + to_nanoseconds(user);
#else
   timespec time{};
   if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &time) != 0) {
      return {};
   }

   return std::chrono::seconds{time.tv_sec} + std::chrono::nanoseconds{time.tv_nsec};
#endif
}

/**
 * @brief Time a body until CPU accounting is well above the clock's granularity.
 *
 * The operating system updates process CPU counters on a coarse timer (about 15 ms on Windows), so
 * a single fast call would read as zero. Running until a fixed amount of CPU time has accumulated
 * and dividing keeps the per-operation figure accurate, and the wall-clock ceiling stops a slow
 * body from running forever.
 *
 * @param body Operation to repeat.
 *
 * @return Wall and CPU time per iteration, and the iteration count.
 */
CpuTiming
MeasureCpu(std::function<void()> const& body) {
   constexpr auto kMinimumCpu  = 60ms;
   constexpr auto kMaximumWall = 4s;

   auto const process_before = ProcessCpuTime();
   auto const thread_before  = ThreadCpuTime();
   auto const wall_before    = std::chrono::steady_clock::now();

   CpuTiming timing{};
   do {
      for (int i = 0; i < 32; ++i) {
         body();
         ++timing.iterations;
      }
   } while (
     (ProcessCpuTime() - process_before) < kMinimumCpu
     && (std::chrono::steady_clock::now() - wall_before) < kMaximumWall
   );

   timing.wall    = std::chrono::steady_clock::now() - wall_before;
   timing.process = ProcessCpuTime() - process_before;
   timing.thread  = ThreadCpuTime() - thread_before;
   return timing;
}

/** @brief Print one CPU-measurement row, normalised per iteration. */
void
ReportCpuRow(std::string_view name, CpuTiming const& timing) {
   auto const per_iteration = [&](std::chrono::nanoseconds total) {
      return static_cast<double>(total.count()) / static_cast<double>(timing.iterations);
   };

   auto const wall    = per_iteration(timing.wall);
   auto const process = per_iteration(timing.process);
   auto const thread  = per_iteration(timing.thread);
   auto const per_core =
     process > 0 ? 1e9 / process : 0.0;  // operations one fully busy core can sustain

   Catch::cout() << std::left << std::setw(42) << name << std::right << std::fixed
                 << std::setprecision(1) << std::setw(12) << wall << std::setw(12) << process
                 << std::setprecision(2) << std::setw(10) << (wall > 0 ? process / wall : 0.0)
                 << std::setprecision(1) << std::setw(12) << thread << std::setprecision(0)
                 << std::setw(14) << per_core << '\n';
}

/** @brief Print the header that ReportCpuRow() aligns to. */
void
ReportCpuHeader() {
   Catch::cout() << std::left << std::setw(42) << "benchmark" << std::right << std::setw(12)
                 << "wall ns" << std::setw(12) << "cpu ns" << std::setw(10) << "cpu/wall"
                 << std::setw(12) << "thread ns" << std::setw(14) << "ops/core-s" << '\n';
}

}  // namespace

TEST_CASE("Protocol encoding and decoding", "[benchmark]") {
   BENCHMARK("HttpRequestParser::Feed, 2 KiB request") { return ParseRequestOnce(); };

   BENCHMARK("HttpRequestParser::Feed, 2 KiB request in 64 B chunks") {
      return ParseRequestChunkedOnce();
   };

   BENCHMARK("WebSocketHandshake::Accept, SHA-1 + Base64") { return HandshakeOnce(); };

   BENCHMARK("WebSocketProtocol::Feed, 1 KiB text frame") { return FeedFrameOnce(); };

   BENCHMARK("WebSocketProtocol::QueueText, 1 KiB payload") { return QueueTextOnce(); };

   BENCHMARK("HttpResponse::Serialize, 4 KiB body") { return SerializeOnce(); };
}

TEST_CASE("Loopback transport", "[benchmark]") {
   Pool<true, 2>               pool{"benchmark pool"};
   transport::SocketReadiness  readiness{pool};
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

   auto const echo = [&](std::size_t size) {
      Settle(client->Write(std::string(size, 'p')));
      auto const payload = SettleValue(server->Read());
      Settle(server->Write(payload));
      return SettleValue(client->Read()).size();
   };

   BENCHMARK("AsyncSocket round trip, 64 B echo") { return echo(64); };

   BENCHMARK("AsyncSocket round trip, 16 KiB echo") { return echo(16 * 1024); };

   client->Stop();
   server->Stop();
}

TEST_CASE("CPU usage per operation", "[cpu][benchmark]") {
   // Validate the counters before trusting the table: a sleeping thread burns no CPU, a busy one
   // burns wall-clock-equivalent CPU, and work dispatched to another thread shows up as process CPU
   // without being charged to this thread.
   {
      auto const process_before = ProcessCpuTime();
      auto const thread_before  = ThreadCpuTime();
      std::this_thread::sleep_for(50ms);
      auto const process = ProcessCpuTime() - process_before;
      auto const thread  = ThreadCpuTime() - thread_before;
      REQUIRE(process < 15ms);
      REQUIRE(thread < 15ms);
   }
   {
      auto const process_before = ProcessCpuTime();
      auto const thread_before  = ThreadCpuTime();
      auto const until          = std::chrono::steady_clock::now() + 50ms;
      while (std::chrono::steady_clock::now() < until) {
      }
      auto const process = ProcessCpuTime() - process_before;
      auto const thread  = ThreadCpuTime() - thread_before;
      REQUIRE(process > 30ms);
      REQUIRE(thread > 30ms);
   }

   Catch::cout() << "\nCPU time per operation (process = all threads, thread = calling thread)\n";
   ReportCpuHeader();

   ReportCpuRow("HttpRequestParser::Feed, 2 KiB request", MeasureCpu([] {
                   static_cast<void>(ParseRequestOnce());
                }));
   ReportCpuRow("HttpRequestParser::Feed, 64 B chunks", MeasureCpu([] {
                   static_cast<void>(ParseRequestChunkedOnce());
                }));
   ReportCpuRow("WebSocketHandshake::Accept", MeasureCpu([] {
                   static_cast<void>(HandshakeOnce());
                }));
   ReportCpuRow("WebSocketProtocol::Feed, 1 KiB frame", MeasureCpu([] {
                   static_cast<void>(FeedFrameOnce());
                }));
   ReportCpuRow("WebSocketProtocol::QueueText, 1 KiB", MeasureCpu([] {
                   static_cast<void>(QueueTextOnce());
                }));
   ReportCpuRow("HttpResponse::Serialize, 4 KiB body", MeasureCpu([] {
                   static_cast<void>(SerializeOnce());
                }));

   Pool<true, 2>               pool{"cpu benchmark pool"};
   transport::SocketReadiness  readiness{pool};
   std::unique_ptr<StreamPair> pair;
   try {
      pair = std::make_unique<StreamPair>();
   } catch (LoopbackUnavailable const& error) {
      Catch::cout() << "(loopback rows skipped: " << error.what() << ")\n";
      return;
   }

   auto server = transport::AsyncSocket::Adopt(readiness, pair->ReleaseServer());
   auto client = transport::AsyncSocket::Adopt(readiness, pair->ReleaseClient());

   auto const echo = [&](std::size_t size) {
      Settle(client->Write(std::string(size, 'p')));
      auto const payload = SettleValue(server->Read());
      Settle(server->Write(payload));
      static_cast<void>(SettleValue(client->Read()));
   };

   ReportCpuRow("AsyncSocket round trip, 64 B echo", MeasureCpu([&] { echo(64); }));
   ReportCpuRow("AsyncSocket round trip, 16 KiB echo", MeasureCpu([&] { echo(16 * 1024); }));

   // Two threads (the pool worker running the coroutine and the poller) are busy per round trip, so
   // a cpu/wall above 1 is expected here and is the number that says how much CPU one echo costs.
   Catch::cout() << "cpu/wall > 1 means several threads were busy at once.\n\n";

   client->Stop();
   server->Stop();
}
