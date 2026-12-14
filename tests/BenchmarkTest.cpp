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
#include <jspronet/Compression.h>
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
#if JSPRONET_HAS_COMPRESSION
#   include <format>
#endif
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <new>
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

namespace allocation_probe {

/** @brief Live heap allocations, maintained by the replaced global operators below. */
extern std::atomic<std::size_t> live_allocations;
/** @brief Bytes held by live heap allocations. */
extern std::atomic<std::size_t> live_bytes;
/** @brief Number of allocation calls made while tracking was enabled. */
extern std::atomic<std::size_t> total_allocations;
/** @brief Bytes requested while tracking was enabled. */
extern std::atomic<std::size_t> total_bytes;
/** @brief Whether allocations are being counted. */
extern std::atomic<bool> tracking;

}  // namespace allocation_probe

namespace allocation_probe {

std::atomic<std::size_t> live_allocations{0};
std::atomic<std::size_t> live_bytes{0};
std::atomic<std::size_t> total_allocations{0};
std::atomic<std::size_t> total_bytes{0};
std::atomic<bool>        tracking{false};

/**
 * @brief Size of the header the replaced operators keep in front of each block.
 *
 * `malloc` returns storage aligned for any fundamental type on Windows x64 and glibc, so reserving
 * a 16 byte header preserves that alignment for the pointer handed back to the caller.
 */
constexpr std::size_t HEADER_SIZE = 16;

/** @brief Record an allocation, if counting is on. */
void
Record(std::size_t size) noexcept {
   if (tracking.load(std::memory_order_relaxed)) {
      live_allocations.fetch_add(1, std::memory_order_relaxed);
      live_bytes.fetch_add(size, std::memory_order_relaxed);
      total_allocations.fetch_add(1, std::memory_order_relaxed);
      total_bytes.fetch_add(size, std::memory_order_relaxed);
   }
}

/** @brief Record a deallocation, if counting is on. */
void
Release(std::size_t size) noexcept {
   if (tracking.load(std::memory_order_relaxed)) {
      live_allocations.fetch_sub(1, std::memory_order_relaxed);
      live_bytes.fetch_sub(size, std::memory_order_relaxed);
   }
}

}  // namespace allocation_probe

#if defined(_MSC_VER)
#   define JSPRONET_BENCH_NOINLINE __declspec(noinline)
#else
#   define JSPRONET_BENCH_NOINLINE __attribute__((noinline))
#endif

/**
 * @brief Start of the allocation that holds a pointer handed out by `operator new` below.
 *
 * `noinline` is load-bearing, not decoration. GCC assumes a `new` expression yields exactly the
 * requested size, so it reports `-Warray-bounds` and `-Wmismatched-new-delete` for the size header
 * this file deliberately stores *before* the returned pointer. Both are false positives - the
 * allocation is `size + HEADER_SIZE`, which the compiler cannot see across the replacement - and
 * both only survive inlining, so an opaque call stops the analysis at the boundary. Suppressing the
 * diagnostics instead would also hide a genuine mismatch the day one appeared.
 */
JSPRONET_BENCH_NOINLINE std::byte*
AllocationStart(void* pointer) noexcept {
   return static_cast<std::byte*>(pointer) - allocation_probe::HEADER_SIZE;
}

// The standard offers these as replaceable functions; replacing them here is what lets the
// benchmark state how many heap allocations a promise costs, instead of guessing from timings.
void*
operator new(std::size_t size) {
   auto* block = static_cast<std::byte*>(std::malloc(size + allocation_probe::HEADER_SIZE));
   if (!block) {
      throw std::bad_alloc{};
   }

   *reinterpret_cast<std::size_t*>(block) = size;
   allocation_probe::Record(size);
   return block + allocation_probe::HEADER_SIZE;
}

void*
operator new[](std::size_t size) {
   return operator new(size);
}

void
operator delete(void* pointer) noexcept {
   if (!pointer) {
      return;
   }

   auto* block = AllocationStart(pointer);
   auto  size  = *reinterpret_cast<std::size_t*>(block);
   allocation_probe::Release(size);
   std::free(block);
}

void
operator delete[](void* pointer) noexcept {
   operator delete(pointer);
}

void
operator delete(void* pointer, std::size_t) noexcept {
   operator delete(pointer);
}

void
operator delete[](void* pointer, std::size_t) noexcept {
   operator delete(pointer);
}

void*
operator new(std::size_t size, std::align_val_t) {
   return operator new(size);
}

void*
operator new[](std::size_t size, std::align_val_t) {
   return operator new(size);
}

void
operator delete(void* pointer, std::align_val_t) noexcept {
   operator delete(pointer);
}

void
operator delete[](void* pointer, std::align_val_t) noexcept {
   operator delete(pointer);
}

void
operator delete(void* pointer, std::size_t, std::align_val_t) noexcept {
   operator delete(pointer);
}

void
operator delete[](void* pointer, std::size_t, std::align_val_t) noexcept {
   operator delete(pointer);
}

namespace {

using namespace std::chrono_literals;

/** @brief A realistic 2 KiB HTTP/1.1 upgrade request, the shape this library parses per client. */
std::string const REQUEST = [] {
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
std::string const FRAME = [] {
   std::string frame = "\x81\xfe\x04\x00";
   frame.append(1024, 'x');
   return frame;
}();

/** @brief The parsed form of `REQUEST`, so a handshake benchmark measures only the handshake. */
transport::HttpRequest const&
UpgradeRequest() {
   static transport::HttpRequest const PARSED_REQUEST = [] {
      transport::HttpRequestParser parser{};
      static_cast<void>(parser.Feed(std::span<char const>{REQUEST}));
      return parser.Request();
   }();

   return PARSED_REQUEST;
}

/** @brief A serialized 4 KiB HTTP response, the shape this library writes per request. */
transport::HttpResponse
MakeResponse() {
   transport::HttpResponse response{};
   response.status_  = transport::Status::OK;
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

   /** @brief Client-side handle, kept for sending on the peer exactly as a remote client would. */
   [[nodiscard]] transport::NativeSocket Client() const noexcept { return client_; }

   /** @brief Server-side handle, kept when a test needs the raw descriptor. */
   [[nodiscard]] transport::NativeSocket Server() const noexcept { return server_; }

private:
   transport::NativeSocket listener_{transport::SocketPlatform::INVALID};
   transport::NativeSocket client_{transport::SocketPlatform::INVALID};
   transport::NativeSocket server_{transport::SocketPlatform::INVALID};
};

/** @brief Many loopback connections, kept as raw handles for poller-throughput measurement. */
class ConcurrentConnections {
public:
   /**
    * @brief Open `count` loopback connections.
    *
    * @param count Number of connections.
    */
   explicit ConcurrentConnections(std::size_t count) {
      pairs_.reserve(count);
      servers_.reserve(count);

      for (std::size_t i = 0; i < count; ++i) {
         auto pair = std::make_unique<StreamPair>();
         servers_.push_back(pair->Server());
         pairs_.push_back(std::move(pair));
      }
   }

   /** @brief Server-side handle of one connection, owned by this object. */
   [[nodiscard]] transport::NativeSocket Server(std::size_t index) const noexcept {
      return servers_[index];
   }

   /** @brief Client-side handle of one connection, owned by this object. */
   [[nodiscard]] transport::NativeSocket Client(std::size_t index) const noexcept {
      return pairs_[index]->Client();
   }

   /** @brief Number of connections. */
   [[nodiscard]] std::size_t Size() const noexcept { return servers_.size(); }

private:
   std::vector<std::unique_ptr<StreamPair>> pairs_{};
   std::vector<transport::NativeSocket>     servers_{};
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
   auto const                   consumed = parser.Feed(std::span<char const>{REQUEST});
   return consumed + parser.Request().headers_.size();
}

/** @brief Parse the 2 KiB upgrade request in 64 B chunks, the streaming worst case. */
std::size_t
ParseRequestChunkedOnce() {
   transport::HttpRequestParser parser{};
   auto const                   request = std::span<char const>{REQUEST};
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
   return protocol.Feed(std::span<char const>{FRAME}).size();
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

/** @brief Await one promise, so the coroutine plumbing is part of the measured body. */
Promise<void>
AwaitInner(WPromise<void> inner) {
   co_await inner;
}

/** @brief Create a promise, await it, then resolve it: one JSProNet wait, both ends. */
void
PromiseWait() {
   auto [promise, resolve, reject] = Promise<void>::Create();
   static_cast<void>(reject);

   WPromise<void> waiter{[inner = std::move(promise)]() {
      return AwaitInner(std::move(inner));
   }};
   static_cast<void>((*resolve)());
   waiter.WaitDone();
}

/** @brief Create a promise and resolve it with no waiter attached. */
void
PromiseCreateResolve() {
   auto [promise, resolve, reject] = Promise<void>::Create();
   static_cast<void>(promise);
   static_cast<void>(reject);
   static_cast<void>((*resolve)());
}

/**
 * @brief Await one value promise and return its value.
 *
 * @param inner Promise to await.
 *
 * @return The promise's value.
 */
template <class T>
Promise<T>
AwaitValue(WPromise<T> inner) {
   co_return co_await inner;
}

/** @brief A promise resolved once, reused so await and copy rows measure only their own cost. */
WPromise<int> const&
ResolvedPromise() {
   static WPromise<int> const PROMISE = Promise<int>::Resolve(41);
   return PROMISE;
}

/** @brief Create and destroy one resolved value promise. */
std::size_t
PromiseResolveValue() {
   auto promise = Promise<int>::Resolve(41);
   return static_cast<std::size_t>(promise.Value());
}

/** @brief Await an already-resolved value promise and read the value back. */
std::size_t
PromiseAwaitResolved() {
   WPromise<int> waiter{[inner = ResolvedPromise()]() {
      return AwaitValue(inner);
   }};
   waiter.WaitDone();
   return static_cast<std::size_t>(waiter.Value());
}

/** @brief One `Then` hop on an already-resolved promise. */
std::size_t
PromiseThenOnce() {
   auto chained = ResolvedPromise().Then([](int const& value) {
      return value + 1;
   });
   chained.WaitDone();
   return static_cast<std::size_t>(chained.Value());
}

/** @brief Copy and destroy a resolved promise handle, which only touches the shared state count. */
std::size_t
PromiseCopyOnce() {
   WPromise<int> copy{ResolvedPromise()};
   return static_cast<std::size_t>(copy.Value());
}

/** @brief Allocations and bytes attributed to one measured body. */
struct AllocationCount {
   /** @brief Number of `operator new` calls. */
   std::size_t allocations_{};
   /** @brief Bytes requested from `operator new`. */
   std::size_t bytes_{};
};

/**
 * @brief Count the allocations a body performs.
 *
 * @param body Body to run once.
 *
 * @return Allocations and bytes the body requested.
 */
template <class BODY>
AllocationCount
CountAllocations(BODY&& body) {
   auto const before_allocations = allocation_probe::total_allocations.load();
   auto const before_bytes       = allocation_probe::total_bytes.load();

   allocation_probe::tracking = true;
   body();
   allocation_probe::tracking = false;

   return AllocationCount{
     .allocations_ = allocation_probe::total_allocations.load() - before_allocations,
     .bytes_       = allocation_probe::total_bytes.load() - before_bytes,
   };
}

/** @brief Wall-clock and CPU time consumed while running a measured body. */
struct CpuTiming {
   /** @brief Elapsed wall-clock time. */
   std::chrono::nanoseconds wall_{};
   /** @brief CPU time charged to the whole process, all threads included. */
   std::chrono::nanoseconds process_{};
   /** @brief CPU time charged to the calling thread only. */
   std::chrono::nanoseconds thread_{};
   /** @brief Number of measured iterations. */
   std::size_t iterations_{};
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
   constexpr auto MINIMUM_CPU  = 60ms;
   constexpr auto MAXIMUM_WALL = 4s;

   auto const process_before = ProcessCpuTime();
   auto const thread_before  = ThreadCpuTime();
   auto const wall_before    = std::chrono::steady_clock::now();

   CpuTiming timing{};
   do {
      for (int i = 0; i < 32; ++i) {
         body();
         ++timing.iterations_;
      }
   } while ((ProcessCpuTime() - process_before) < MINIMUM_CPU
            && (std::chrono::steady_clock::now() - wall_before) < MAXIMUM_WALL);

   timing.wall_    = std::chrono::steady_clock::now() - wall_before;
   timing.process_ = ProcessCpuTime() - process_before;
   timing.thread_  = ThreadCpuTime() - thread_before;
   return timing;
}

/** @brief Print one CPU-measurement row, normalised per iteration and per unit of work. */
void
ReportCpuRow(std::string_view name, CpuTiming const& timing, std::size_t units = 1) {
   auto const per_iteration = [&](std::chrono::nanoseconds total) {
      return static_cast<double>(total.count())
             / (static_cast<double>(timing.iterations_) * static_cast<double>(units));
   };

   auto const wall    = per_iteration(timing.wall_);
   auto const process = per_iteration(timing.process_);
   auto const thread  = per_iteration(timing.thread_);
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

/** @brief Print one promise-layer row: time, CPU and the allocations the operation performed. */
void
ReportPromiseRow(std::string_view name, CpuTiming const& timing, AllocationCount counts) {
   auto const per_iteration = [&](std::chrono::nanoseconds total) {
      return static_cast<double>(total.count()) / static_cast<double>(timing.iterations_);
   };

   auto const wall    = per_iteration(timing.wall_);
   auto const process = per_iteration(timing.process_);

   Catch::cout() << std::left << std::setw(42) << name << std::right << std::fixed
                 << std::setprecision(1) << std::setw(12) << wall << std::setw(12) << process
                 << std::setprecision(2) << std::setw(10) << (wall > 0 ? process / wall : 0.0)
                 << std::setprecision(1) << std::setw(8) << static_cast<double>(counts.allocations_)
                 << std::setw(9) << static_cast<double>(counts.bytes_) << '\n';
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
      // A sleeping thread can still be charged the one 15.625 ms tick the run happened to straddle,
      // so the bound sits above a single tick; the spin below has to clear 30 ms to rule that out.
      REQUIRE(process < 25ms);
      REQUIRE(thread < 25ms);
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

#if JSPRONET_HAS_COMPRESSION
   // Content coding, reported both ways: the ratio is what the client stops downloading, the time
   // is what the server pays. A 100 KiB HTML body is representative of a UI server's assets.
   auto const compressible_body = [] {
      std::string html{};
      while (html.size() < 100 * 1024) {
         html.append(
           "<div class=\"panel\"><span class=\"label\">Altitude</span>"
           "<span class=\"value\">35000 ft</span></div>\n"
         );
      }

      return html;
   }();

   for (auto const encoding : {transport::Encoding::GZIP, transport::Encoding::BROTLI}) {
      auto const supported = encoding == transport::Encoding::GZIP
                               ? transport::CompressionSupport::Gzip()
                               : transport::CompressionSupport::Brotli();
      if (!supported) {
         continue;
      }

      auto const encoded =
        transport::Compress(encoding, compressible_body, transport::CompressionPolicy::Default());

      Catch::cout() << std::format(
        "{}: {} KiB -> {} KiB ({:.1f} % of the original)\n",
        transport::EncodingName(encoding),
        compressible_body.size() / 1024,
        encoded.size() / 1024,
        100.0 * static_cast<double>(encoded.size()) / static_cast<double>(compressible_body.size())
      );

      ReportCpuRow(
        std::string{"Compress 100 KiB HTML, "} + std::string{transport::EncodingName(encoding)},
        MeasureCpu([&] {
           auto const out = transport::Compress(
             encoding, compressible_body, transport::CompressionPolicy::Default()
           );
           static_cast<void>(out);
        })
      );
   }
#endif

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

   ReportCpuRow("AsyncSocket round trip, 64 B echo", MeasureCpu([&] {
                   echo(64);
                }));
   ReportCpuRow("AsyncSocket round trip, 16 KiB echo", MeasureCpu([&] {
                   echo(16 * 1024);
                }));

   // Two threads (the pool worker running the coroutine and the poller) are busy per round trip, so
   // a cpu/wall above 1 is expected here and is the number that says how much CPU one echo costs.
   Catch::cout() << "cpu/wall > 1 means several threads were busy at once.\n\n";

   client->Stop();
   server->Stop();
}
TEST_CASE("Gathered sends against one send per part", "[benchmark]") {
   // A readiness service owns the socket runtime (WSAStartup / no-op on POSIX); the raw sockets
   // below need it up even though they never wait on it.
   Pool<true, 2>              pool{"gathered send pool"};
   transport::SocketReadiness readiness{pool};
   static_cast<void>(readiness);

   std::unique_ptr<StreamPair> pair;
   try {
      pair = std::make_unique<StreamPair>();
   } catch (LoopbackUnavailable const& error) {
      SKIP("loopback connections are not permitted here: " << error.what());
   }

   auto const server_fd = pair->ReleaseServer();
   auto const client_fd = pair->Client();

   // The shape a WebSocket fan-out actually produces: a run of small frames queued together, each
   // already built in its own buffer. Concatenating them costs a copy of everything but the last
   // part; sending them separately costs one syscall each. Gathering costs neither.
   constexpr std::size_t                    PARTS      = 16;
   constexpr std::size_t                    PART_BYTES = 64;
   std::array<std::string, PARTS>           payloads{};
   std::array<std::span<char const>, PARTS> views{};
   for (std::size_t i = 0; i < PARTS; ++i) {
      payloads[i] = std::string(PART_BYTES, static_cast<char>('a' + (i % 26)));
      views[i]    = payloads[i];
   }

   std::size_t const total = PARTS * PART_BYTES;
   auto const        drain = [&] {
      std::size_t            got = 0;
      std::array<char, 1024> buffer{};
      while (got < total) {
         auto const count = transport::SocketPlatform::Receive(
           client_fd, std::span<char>{buffer.data(), buffer.size()}
         );
         if (count <= 0) {
            throw std::runtime_error("client drained a closed socket");
         }
         got += static_cast<std::size_t>(count);
      }
   };

   auto const per_part = [&] {
      for (auto const& view : views) {
         if (transport::SocketPlatform::Send(server_fd, view) <= 0) {
            throw std::runtime_error("send failed");
         }
      }
      drain();
   };

   auto const gathered = [&] {
      auto const sent = transport::SocketPlatform::SendVectored(
        server_fd, std::span<std::span<char const> const>{views.data(), views.size()}
      );
      if (sent <= 0) {
         throw std::runtime_error("gathered send failed");
      }
      drain();
   };

   per_part();
   gathered();

   ReportCpuRow("Send, 16 parts one call each", MeasureCpu(per_part));
   ReportCpuRow("SendVectored, 16 parts one call", MeasureCpu(gathered));
   Catch::cout() << "(same 1 KiB on the wire; the difference is 16 send syscalls against 1)\n\n";

   transport::SocketPlatform::Close(server_fd);
}

TEST_CASE("Cold readiness wait and poller throughput", "[benchmark]") {
   constexpr std::size_t SOCKETS = 64;

   Pool<true, 2>               pool{"cold path pool"};
   transport::SocketReadiness  readiness{pool};
   std::unique_ptr<StreamPair> pair;
   try {
      pair = std::make_unique<StreamPair>();
   } catch (LoopbackUnavailable const& error) {
      SKIP("loopback connections are not permitted here: " << error.what());
   }

   auto server    = transport::AsyncSocket::Adopt(readiness, pair->ReleaseServer());
   auto client_fd = pair->Client();

   auto const send_bytes = [&](std::size_t size) {
      std::string const payload(size, 'q');
      static_cast<void>(transport::SocketPlatform::Send(
        client_fd, std::span<char const>{payload.data(), payload.size()}
      ));
   };

   // Fast path: the bytes are already buffered, so `recv` succeeds on the first try and the
   // coroutine never yields. This is what the loopback echo benchmark above actually measures.
   BENCHMARK("AsyncSocket read, data already buffered") {
      send_bytes(64);
      auto read = server->Read();
      read.WaitDone();
      return read.Value().size();
   };

   // Cold path: the read parks on the poller, so the measurement covers the real asynchronous
   // machinery - poller wake, poll return, completion dispatch to the pool, coroutine resume.
   BENCHMARK("AsyncSocket read, socket not ready (poller wake)") {
      auto read = server->Read();
      send_bytes(64);
      read.WaitDone();
      return read.Value().size();
   };

   auto       connections = std::make_unique<ConcurrentConnections>(SOCKETS);
   auto const batch       = [&] {
      std::vector<WPromise<void>> waits{};
      waits.reserve(connections->Size());
      for (std::size_t i = 0; i < connections->Size(); ++i) {
         waits.push_back(
           readiness.Wait(connections->Server(i), transport::SocketReadiness::Event::READ)
         );
      }

      for (std::size_t i = 0; i < connections->Size(); ++i) {
         char const byte = 'z';
         auto const sent =
           transport::SocketPlatform::Send(connections->Client(i), std::span<char const>{&byte, 1});
         static_cast<void>(sent);
      }

      for (auto& wait : waits) {
         wait.WaitDone();
      }

      for (std::size_t i = 0; i < connections->Size(); ++i) {
         char       buffer{};
         auto const drained =
           transport::SocketPlatform::Receive(connections->Server(i), std::span<char>{&buffer, 1});
         static_cast<void>(drained);
      }
   };

   BENCHMARK("SocketReadiness batch, 64 sockets ready at once") { batch(); };

   Catch::cout() << "\nCPU cost of the asynchronous path\n";
   ReportCpuHeader();
   ReportCpuRow("AsyncSocket read, data already buffered", MeasureCpu([&] {
                   send_bytes(64);
                   auto read = server->Read();
                   read.WaitDone();
                }));
   ReportCpuRow("AsyncSocket read, poller wake", MeasureCpu([&] {
                   auto read = server->Read();
                   send_bytes(64);
                   read.WaitDone();
                }));
   ReportCpuRow("SocketReadiness batch, 64 sockets", MeasureCpu(batch), SOCKETS);

   // The batch row is divided by the socket count, so it is the cost of one readiness completion
   // when 64 sockets become readable in the same poll cycle.
   Catch::cout() << "(batch row is per socket: one poll cycle served " << SOCKETS << ")\n\n";

   server->Stop();
}

TEST_CASE("JSProCpp promise layer", "[promise][benchmark]") {
   // The allocation counter uses the replaced global operators, so prove it sees exactly one
   // allocation before reporting anything derived from it.
   {
      auto const before          = allocation_probe::total_allocations.load();
      allocation_probe::tracking = true;
      {
         auto probe = std::make_unique<int>(7);
         static_cast<void>(probe);
      }
      allocation_probe::tracking = false;
      REQUIRE(allocation_probe::total_allocations.load() - before == 1);
   }

   Catch::cout() << "\nJSProCpp promise layer, per operation\n";
   Catch::cout() << std::left << std::setw(42) << "operation" << std::right << std::setw(12)
                 << "wall ns" << std::setw(12) << "cpu ns" << std::setw(10) << "cpu/wall"
                 << std::setw(8) << "allocs" << std::setw(9) << "bytes" << '\n';

   ReportPromiseRow(
     "Create + resolve, no waiter",
     MeasureCpu([] {
        PromiseCreateResolve();
     }),
     CountAllocations([] {
        PromiseCreateResolve();
     })
   );
   ReportPromiseRow(
     "Promise<int>::Resolve(41)",
     MeasureCpu([] {
        static_cast<void>(PromiseResolveValue());
     }),
     CountAllocations([] {
        static_cast<void>(PromiseResolveValue());
     })
   );
   ReportPromiseRow(
     "Create + co_await + resolve (one wait)",
     MeasureCpu([] {
        PromiseWait();
     }),
     CountAllocations([] {
        PromiseWait();
     })
   );
   ReportPromiseRow(
     "co_await a pre-resolved promise",
     MeasureCpu([] {
        static_cast<void>(PromiseAwaitResolved());
     }),
     CountAllocations([] {
        static_cast<void>(PromiseAwaitResolved());
     })
   );
   ReportPromiseRow(
     "Then hop on a pre-resolved promise",
     MeasureCpu([] {
        static_cast<void>(PromiseThenOnce());
     }),
     CountAllocations([] {
        static_cast<void>(PromiseThenOnce());
     })
   );
   ReportPromiseRow(
     "WPromise copy of a pre-resolved promise",
     MeasureCpu([] {
        static_cast<void>(PromiseCopyOnce());
     }),
     CountAllocations([] {
        static_cast<void>(PromiseCopyOnce());
     })
   );

   BENCHMARK("Promise wait: create, await, resolve") { PromiseWait(); };
   BENCHMARK("co_await an already-resolved promise") { return PromiseAwaitResolved(); };
   BENCHMARK("Then hop on a resolved promise") { return PromiseThenOnce(); };

   Catch::cout() << "\n";
}
