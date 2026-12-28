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

// Peer comparison benchmark: measures JSProNet next to widely used C++ HTTP/WebSocket libraries on
// the same inputs, in the same process, on the same core. Built only when
// JSPRONET_BUILD_PEER_BENCHMARK=ON (Linux/GCC). Output is both a readable table and stable
// `PEER|metric|library|wall_ns|cpu_ns|cycles|iterations|rounds|ghz` lines consumed by
// scripts/update_benchmark_readme.py and cached prebuilt by the Benchmark workflow.

#define WIN32_EXPORT 1

#include <jspronet/http/Compression.h>
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/websocket/WebSocketHandshake.h>
#include <jspronet/websocket/WebSocketProtocol.h>

#include <httplib.h>

#include <picohttpparser.h>

#include <libdeflate.h>

#include <brotli/encode.h>
#include <zlib.h>

#include "HttpAppFrameworkImpl.h"
#include "HttpRequestImpl.h"
#include "HttpRequestParser.h"
#include "HttpResponseImpl.h"
#include "WebSocketConnectionImpl.h"

#include <drogon/HttpAppFramework.h>
#include <drogon/HttpTypes.h>
#include <drogon/utils/Utilities.h>

#include <trantor/net/InetAddress.h>
#include <trantor/net/TcpConnection.h>
#include <trantor/utils/MsgBuffer.h>
#include <trantor/utils/Utilities.h>

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <boost/beast/_experimental/test/stream.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/beast/websocket/detail/hybi13.hpp>

#include "HttpParser.h"
#include "WebSocketHandshake.h"
#include "WebSocketProtocol.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <sched.h>
#include <sys/resource.h>
#include <time.h>

namespace {

using namespace std::chrono_literals;

constexpr std::size_t   REQUEST_PADDING_BYTES     = 1800;
constexpr std::size_t   FRAME_PAYLOAD_BYTES       = 1024;
constexpr std::size_t   RESPONSE_BODY_BYTES       = 4096;
constexpr std::size_t   CHUNK_BYTES               = 64;
constexpr std::size_t   KIB                       = 1024;
constexpr std::size_t   COMPRESSIBLE_TARGET_BYTES = 100 * KIB;
constexpr int           MEASURE_INITIAL_BATCH     = 32;
constexpr int           MEASURE_MAX_BATCHES       = 32;
constexpr std::uint64_t CHAIN_MULTIPLIER          = 6364136223846793005ULL;
constexpr std::uint64_t CHAIN_INCREMENT           = 1442695040888963407ULL;
constexpr double        CYCLES_PER_CHAIN_STEP     = 4.0;
constexpr std::uint64_t WARMUP_SEED               = 0x243F6A8885A308D3ULL;
constexpr int           MEASUREMENT_NICE_LEVEL    = -5;

volatile std::size_t SINK = 0;

[[noreturn]] void
Fail(std::string const& message) {
   throw std::runtime_error{message};
}

void
Check(bool condition, char const* what) {
   if (!condition) {
      Fail(what);
   }
}

// --- timing harness, same method as tests/BenchmarkTest.cpp -------------------------------------

std::chrono::nanoseconds
ProcessCpuTime() noexcept {
   timespec time{};
   if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &time) != 0) {
      return {};
   }

   return std::chrono::seconds{time.tv_sec} + std::chrono::nanoseconds{time.tv_nsec};
}

long
CpuCapacity(int cpu) noexcept {
   try {
      std::string path = "/sys/devices/system/cpu/cpu" + std::to_string(cpu) + "/cpu_capacity";
      FILE*       file = std::fopen(path.c_str(), "r");
      if (!file) {
         return -1;
      }

      long value = -1;
      if (std::fscanf(file, "%ld", &value) != 1) {
         value = -1;
      }

      std::fclose(file);

      return value;
   } catch (...) {
      return -1;
   }
}

std::uint32_t
PinMeasurementThread() noexcept {
   cpu_set_t allowed{};
   CPU_ZERO(&allowed);
   if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
      return 0xFFFFFFFFu;
   }

   int  chosen{-1};
   long capacity{-1};
   for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
      if (!CPU_ISSET(cpu, &allowed)) {
         continue;
      }

      auto const current = CpuCapacity(cpu);
      if (chosen < 0 || current >= capacity) {
         chosen   = cpu;
         capacity = current;
      }
   }

   if (chosen < 0) {
      return 0xFFFFFFFFu;
   }

   cpu_set_t set{};
   CPU_ZERO(&set);
   CPU_SET(chosen, &set);
   if (sched_setaffinity(0, sizeof(set), &set) != 0) {
      return 0xFFFFFFFFu;
   }

   static_cast<void>(setpriority(PRIO_PROCESS, 0, MEASUREMENT_NICE_LEVEL));
   return static_cast<std::uint32_t>(chosen);
}

std::uint64_t
ChainSteps(std::uint64_t state, std::uint64_t steps) noexcept {
   for (std::uint64_t i = 0; i < steps; ++i) {
      state = (state * CHAIN_MULTIPLIER) + CHAIN_INCREMENT;
   }

   return state;
}

double
CalibrateClock() noexcept {
   constexpr std::uint64_t BATCH  = 1u << 16;
   constexpr auto          WARMUP = 5ms;
   constexpr auto          WINDOW = 20ms;

   auto       state      = static_cast<std::uint64_t>(WARMUP_SEED);
   auto const warm_start = std::chrono::steady_clock::now();
   for (;;) {
      state = ChainSteps(state, BATCH);
      if (std::chrono::steady_clock::now() - warm_start >= WARMUP) {
         break;
      }
   }

   auto const               start = std::chrono::steady_clock::now();
   std::uint64_t            steps = 0;
   std::chrono::nanoseconds elapsed{};
   for (;;) {
      state = ChainSteps(state, BATCH);
      steps += BATCH;
      elapsed = std::chrono::steady_clock::now() - start;

      if (elapsed >= WINDOW) {
         break;
      }
   }

   SINK                   = static_cast<std::size_t>(state);
   auto const nanoseconds = static_cast<double>(elapsed.count());
   return nanoseconds > 0.0 ? static_cast<double>(steps) * CYCLES_PER_CHAIN_STEP / nanoseconds
                            : 0.0;
}

struct CpuTiming {
   double      wall_ns_per_iteration{};
   double      cpu_ns_per_iteration{};
   double      cycles{};
   double      ghz{};
   std::size_t iterations{};
   std::size_t batches{};
   bool        valid{};
};

struct RowSpec {
   std::string_view      metric;
   std::string_view      library;
   std::function<void()> body;
};

double
Median(std::vector<double> values) {
   Check(!values.empty(), "median of empty sample set");
   auto const middle = values.begin() + static_cast<std::ptrdiff_t>(values.size() / 2);

   std::nth_element(values.begin(), middle, values.end());

   auto result = *middle;

   if (values.size() % 2 == 0) {
      auto const lower = *std::max_element(values.begin(), middle);
      result           = (result + lower) / 2.0;
   }

   return result;
}

// Times one row in batches. Batches grow until `budget` of process CPU time was consumed, the
// wall-time cap is hit, or enough batches have been collected. The per-iteration wall time of a
// round is the minimum over its batches rather than the mean of all iterations: on a shared
// runner the mean absorbs every transient deschedule, while the fastest batch shows the cost of
// the operation on this CPU. Mediating those per-round minimums across rotated rounds keeps the
// estimate stable and unbiased between libraries measured in the same process.
CpuTiming
MeasureCpu(std::function<void()> const& body, std::chrono::nanoseconds budget) {
   constexpr auto MAXIMUM_WALL = 8s;

   auto const ghz = CalibrateClock();
   CpuTiming  timing{};
   timing.ghz = ghz;

   std::size_t iterations{};
   int         batches{};
   auto const  start            = std::chrono::steady_clock::now();
   auto const  process_at_start = ProcessCpuTime();
   int         batch_size       = MEASURE_INITIAL_BATCH;
   double      last_batch_ns    = 0.0;
   double      fastest_batch_ns = std::numeric_limits<double>::max();

   for (;;) {
      auto const batch_start = std::chrono::steady_clock::now();
      for (int i = 0; i < batch_size; ++i) {
         body();
      }

      iterations += static_cast<std::size_t>(batch_size);
      last_batch_ns = static_cast<double>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                            std::chrono::steady_clock::now() - batch_start
      )
                                            .count());
      ++batches;
      fastest_batch_ns =
        std::min(fastest_batch_ns, last_batch_ns / static_cast<double>(batch_size));

      auto const cpu_elapsed  = ProcessCpuTime() - process_at_start;
      auto const wall_elapsed = std::chrono::steady_clock::now() - start;
      if (wall_elapsed >= MAXIMUM_WALL) {
         last_batch_ns = -1.0;
         break;
      }

      if (cpu_elapsed >= budget || batches >= MEASURE_MAX_BATCHES) {
         break;
      }

      if (last_batch_ns < 20'000'000.0) {
         batch_size = std::min(batch_size * 2, 16384);
      }
   }

   auto const cpu_ns = static_cast<double>((ProcessCpuTime() - process_at_start).count());

   timing.iterations            = iterations;
   timing.batches               = static_cast<std::size_t>(batches);
   timing.wall_ns_per_iteration = fastest_batch_ns;
   // CPU time is not charged while the thread is descheduled, so the mean over all iterations is
   // already robust and is kept alongside the minimum wall time.
   timing.cpu_ns_per_iteration = cpu_ns / static_cast<double>(iterations);
   timing.cycles               = timing.wall_ns_per_iteration * ghz;
   // A negative last-batch duration marks a round cut short by the wall-time cap.
   timing.valid = last_batch_ns >= 0.0;

   return timing;
}

// Measurement plan: every row is measured in PEER_ROUNDS rounds; within a round the rows are
// visited in a rotated order (round r starts at row r mod N) so no library is systematically first
// (warm cache) or last (cold cache). Each row's value is the median of its per-round minimum
// batch times. A
// round that hit the wall-time cap instead of the CPU budget (the process was descheduled, e.g.
// by a noisy neighbour on a shared runner) is dropped; a pass keeps its rounds only when at least
// PEER_MINIMUM_KEPT_ROUNDS of PEER_ROUNDS survived, otherwise it reports PASS|unstable and the
// workflow discards it.
constexpr int  PEER_ROUNDS              = 5;
constexpr auto PEER_BUDGET              = 80ms;
constexpr int  PEER_MINIMUM_KEPT_ROUNDS = 4;

void
ReportRow(RowSpec const& row, std::vector<CpuTiming> const& samples) {
   std::vector<double> wall;
   std::vector<double> cpu;
   std::vector<double> cycles;
   double              mean_ghz         = 0.0;
   std::size_t         total_iterations = 0;

   wall.reserve(samples.size());
   cpu.reserve(samples.size());
   cycles.reserve(samples.size());

   for (auto const& sample : samples) {
      wall.push_back(sample.wall_ns_per_iteration);
      cpu.push_back(sample.cpu_ns_per_iteration);
      cycles.push_back(sample.cycles);

      mean_ghz += sample.ghz;
      total_iterations += sample.iterations;
   }

   mean_ghz /= static_cast<double>(samples.size());

   auto const wall_median   = Median(wall);
   auto const cpu_median    = Median(cpu);
   auto const cycles_median = Median(cycles);

   std::cout << std::left << std::setw(44) << row.metric << std::setw(16) << row.library
             << std::right << std::fixed << std::setprecision(1) << std::setw(12) << wall_median
             << std::setw(12) << cpu_median << std::setw(14) << std::setprecision(0)
             << cycles_median << '\n';
   std::cout << "PEER|" << row.metric << '|' << row.library << '|' << std::fixed
             << std::setprecision(3) << wall_median << '|' << cpu_median << '|' << cycles_median
             << '|' << total_iterations << '|' << samples.size() << '|' << std::setprecision(3)
             << mean_ghz << '\n';
}

void
MeasureRows(std::vector<RowSpec>& rows) {
   std::vector<std::vector<CpuTiming>> samples(rows.size());
   int                                 kept_rounds = 0;
   for (int round = 0; round < PEER_ROUNDS; ++round) {
      std::vector<CpuTiming> round_samples(rows.size());
      bool                   round_ok = true;

      for (std::size_t offset = 0; offset < rows.size(); ++offset) {
         auto const index     = (offset + static_cast<std::size_t>(round)) % rows.size();
         round_samples[index] = MeasureCpu(rows[index].body, PEER_BUDGET);
         round_ok             = round_ok && round_samples[index].valid;
      }

      if (!round_ok) {
         continue;
      }

      for (std::size_t index = 0; index < rows.size(); ++index) {
         samples[index].push_back(round_samples[index]);
      }

      ++kept_rounds;
   }

   if (kept_rounds < PEER_MINIMUM_KEPT_ROUNDS) {
      std::cout << "PASS|unstable|kept_rounds=" << kept_rounds << "|rounds=" << PEER_ROUNDS << '\n';
      return;
   }

   for (std::size_t index = 0; index < rows.size(); ++index) {
      ReportRow(rows[index], samples[index]);
   }

   std::cout << "PASS|ok|kept_rounds=" << kept_rounds << "|rounds=" << PEER_ROUNDS << '\n';
}

// --- inputs, identical to tests/BenchmarkTest.cpp ------------------------------------------------

std::string const&
SampleRequest() {
   static std::string const REQUEST = [] {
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
      request += "Cookie: ";
      request.append(REQUEST_PADDING_BYTES, 'a');
      request += "\r\n\r\n";

      return request;
   }();

   return REQUEST;
}

std::string const&
WebSocketKey() {
   static std::string const KEY = "dGhlIHNhbXBsZSBub25jZQ==";
   return KEY;
}

std::string const&
ExpectedAcceptToken() {
   static std::string const TOKEN = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
   return TOKEN;
}

// One 1 KiB masked client text frame, as a server receives it (FIN|TEXT, MASK|126, 0x0400,
// mask 01 02 03 04, payload 'x' x 1024).
std::string const&
MaskedFrame() {
   static std::string const FRAME = [] {
      std::string frame;
      frame.reserve(8 + FRAME_PAYLOAD_BYTES);
      frame.push_back(static_cast<char>(0x81));
      frame.push_back(static_cast<char>(0x80 | 126));
      frame.push_back(static_cast<char>(0x04));
      frame.push_back(static_cast<char>(0x00));
      frame.append("\x01\x02\x03\x04", 4);

      for (std::size_t i = 0; i < FRAME_PAYLOAD_BYTES; ++i) {
         frame.push_back(static_cast<char>('x' ^ "\x01\x02\x03\x04"[i % 4]));
      }

      return frame;
   }();

   return FRAME;
}

std::string const&
QueuePayload() {
   static std::string const PAYLOAD(FRAME_PAYLOAD_BYTES, 'x');
   return PAYLOAD;
}

std::string const&
CompressibleHtml() {
   static std::string const HTML = [] {
      std::string html;
      while (html.size() < COMPRESSIBLE_TARGET_BYTES) {
         html.append(
           "<div class=\"panel\"><span class=\"label\">Altitude</span>"
           "<span class=\"value\">35000 ft</span></div>\n"
         );
      }

      return html;
   }();

   return HTML;
}

// --- JSProNet ------------------------------------------------------------------------------------

std::size_t
JspParseOnce() {
   transport::HttpRequestParser parser{};
   auto const                   request  = std::span<char const>{SampleRequest()};
   auto const                   consumed = parser.Feed(request);
   auto const&                  parsed   = parser.Request();

   Check(parser.Complete(), "JSProNet request not complete");
   Check(consumed == request.size(), "JSProNet consumed bytes");
   Check(parsed.target_ == "/vfrnav/socket", "JSProNet request target");

   return parsed.headers_.size();
}

std::size_t
JspParseChunkedOnce() {
   transport::HttpRequestParser parser{};
   auto const                   request = std::span<char const>{SampleRequest()};

   for (std::size_t offset = 0; offset < request.size(); offset += CHUNK_BYTES) {
      static_cast<void>(
        parser.Feed(request.subspan(offset, std::min(CHUNK_BYTES, request.size() - offset)))
      );
   }

   auto const& parsed = parser.Request();

   Check(parser.Complete(), "JSProNet chunked request not complete");
   Check(parsed.headers_.size() > 0, "JSProNet chunked headers");

   return parsed.headers_.size();
}

transport::HttpResponse const&
JspResponse() {
   static transport::HttpResponse const RESPONSE = [] {
      transport::HttpResponse response{};
      response.status_  = transport::Status::OK;
      response.headers_ = {
        {"Content-Type", "application/json"},
        {"Cache-Control", "no-store"},
      };
      response.body_.assign(RESPONSE_BODY_BYTES, 'r');

      return response;
   }();

   return RESPONSE;
}

std::size_t
JspSerializeOnce() {
   auto const out = JspResponse().Serialize();
   Check(out.size() > RESPONSE_BODY_BYTES, "JSProNet response too short");

   return out.size();
}

std::string
JspAcceptKeyOnce() {
   return transport::WebSocketHandshake::ExpectedAccept(WebSocketKey());
}

std::size_t
JspWsFeedOnce() {
   transport::WebSocketProtocol protocol{};
   auto const                   messages = protocol.Feed(std::span<char const>{MaskedFrame()});

   Check(messages.size() == 1, "JSProNet websocket message count");
   Check(messages[0].size() == FRAME_PAYLOAD_BYTES, "JSProNet websocket payload size");
   Check(messages[0][0] == 'x', "JSProNet websocket payload byte");

   return messages[0].size();
}

// Persistent protocol for the send row: a connection reuses its framing state for every message.
std::size_t
JspWsQueueOnce(transport::WebSocketProtocol& protocol) {
   protocol.QueueText(QueuePayload());
   auto const out = protocol.TakeOutput();

   Check(out.size() == 4 + FRAME_PAYLOAD_BYTES, "JSProNet queued frame size");
   Check(static_cast<unsigned char>(out[0]) == 0x81, "JSProNet queued frame opcode");

   return out.size();
}

// --- Boost.Beast / Asio (header-only)
// -------------------------------------------------------------

namespace beast = boost::beast;
namespace http  = beast::http;
namespace net   = boost::asio;
namespace ws    = beast::websocket;

std::size_t
BeastParseOnce() {
   http::request_parser<http::empty_body> parser{};
   parser.eager(true);
   beast::error_code ec{};
   auto const        request = net::buffer(SampleRequest());
   auto const        used    = parser.put(request, ec);

   Check(!ec, "Beast request parser error");
   Check(parser.is_done(), "Beast request not complete");
   Check(used == SampleRequest().size(), "Beast consumed bytes");
   Check(parser.get().count(http::field::host) == 1, "Beast host header");

   return parser.get().count(http::field::host);
}

std::size_t
BeastParseChunkedOnce() {
   // test::stream configured to deliver at most 64 B per read, like a socket trickling chunks.
   static net::io_context     context{};
   static beast::test::stream source{context};
   static bool                seeded = [] {
      source.append(SampleRequest());
      source.read_size(CHUNK_BYTES);
      return true;
   }();

   static_cast<void>(seeded);
   beast::error_code                      ec{};
   beast::flat_buffer                     buffer{};
   http::request_parser<http::empty_body> parser{};

   parser.eager(true);

   http::read(source, buffer, parser, ec);

   Check(!ec, "Beast chunked request parser error");
   Check(parser.is_done(), "Beast chunked request not complete");
   Check(parser.get().count(http::field::host) == 1, "Beast chunked host header");

   auto const result = parser.get().count(http::field::host);
   source.append(SampleRequest());

   return result;
}

struct BeastResponseFixture {
   net::io_context                   io_context{};
   beast::test::stream               app{io_context};
   beast::test::stream               remote{io_context};
   http::response<http::string_body> response{http::status::ok, 11};

   BeastResponseFixture() {
      app.connect(remote);
      response.set(http::field::content_type, "application/json");
      response.set(http::field::cache_control, "no-store");
      response.body().assign(RESPONSE_BODY_BYTES, 'r');
   }
};

std::size_t
BeastSerializeOnce(BeastResponseFixture& fixture) {
   beast::error_code ec{};
   fixture.remote.clear();

   http::write(fixture.app, fixture.response, ec);

   Check(!ec, "Beast response write error");

   auto const size = fixture.remote.str().size();
   Check(size > RESPONSE_BODY_BYTES, "Beast response too short");

   return size;
}

std::string
BeastAcceptKeyOnce() {
   ws::detail::sec_ws_accept_type accept{};
   ws::detail::make_sec_ws_accept(accept, WebSocketKey());

   Check(accept.size() == 28, "Beast accept key size");

   std::string out(accept.data(), accept.size());
   Check(out == ExpectedAcceptToken(), "Beast accept token");

   return out;
}

struct BeastWebSocketFixture {
   net::io_context                  io_context{};
   beast::test::stream              app{io_context};
   beast::test::stream              remote{io_context};
   ws::stream<beast::test::stream&> stream{app};
   beast::flat_buffer               buffer{};

   BeastWebSocketFixture() {
      app.connect(remote);
      std::string request = "GET / HTTP/1.1\r\n"
                            "Host: localhost\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                            "Sec-WebSocket-Version: 13\r\n\r\n";

      app.append(request);

      beast::error_code ec{};
      stream.accept(ec);

      Check(!ec, "Beast websocket accept failed");

      remote.clear();
      stream.text(true);
   }
};

std::size_t
BeastWsFeedOnce(BeastWebSocketFixture& fixture) {
   beast::error_code ec{};
   fixture.app.append(MaskedFrame());
   fixture.stream.read(fixture.buffer, ec);

   Check(!ec, "Beast websocket read error");
   Check(fixture.buffer.size() == FRAME_PAYLOAD_BYTES, "Beast websocket payload size");

   auto const* data = static_cast<char const*>(fixture.buffer.data().data());
   Check(data[0] == 'x', "Beast websocket first byte");

   auto const size = fixture.buffer.size();
   fixture.buffer.consume(size);

   return size;
}

std::size_t
BeastWsSendOnce(BeastWebSocketFixture& fixture) {
   beast::error_code ec{};
   fixture.remote.clear();
   fixture.stream.write(net::buffer(QueuePayload()), ec);

   Check(!ec, "Beast websocket write error");

   auto const size = fixture.remote.str().size();
   Check(size == 4 + FRAME_PAYLOAD_BYTES, "Beast websocket frame size");

   return size;
}

// --- uWebSockets (header-only parser, protocol and handshake) ------------------------------------

struct UwsFrameState {
   int messages{0};
};

struct UwsFrameImpl {
   static bool refusePayloadLength(uint64_t, uWS::WebSocketState<true>*, void*) { return false; }
   static bool setCompressed(uWS::WebSocketState<true>*, void*) { return false; }
   static void forceClose(uWS::WebSocketState<true>*, void*, std::string_view) {}

   static bool handleFragment(
     char*       data,
     std::size_t length,
     unsigned int,
     int  opCode,
     bool fin,
     uWS::WebSocketState<true>*,
     void* user
   ) {
      auto* state = static_cast<UwsFrameState*>(user);
      if (length == FRAME_PAYLOAD_BYTES && data[0] == 'x' && fin && opCode == uWS::TEXT) {
         ++state->messages;
      }

      return false;
   }
};

struct UwsParserBuffer {
   std::vector<char> bytes{};

   explicit UwsParserBuffer(std::size_t size)
      : bytes(size + 64, '\0') {}
};

std::size_t
UwsParseOnce() {
   auto const&            source = SampleRequest();
   static UwsParserBuffer buffer{source.size()};
   static uWS::HttpParser parser{};
   // HttpParser lowercases header names in place, so every request needs a fresh copy.
   std::memcpy(buffer.bytes.data(), source.data(), source.size());
   std::size_t seen   = 0;
   auto*       handle = static_cast<void*>(&seen);
   auto const  result = parser.consumePostPadded(
     buffer.bytes.data(),
     static_cast<unsigned int>(source.size()),
     handle,
     nullptr,
     [&](void* user, uWS::HttpRequest* request) {
        Check(request->getCaseSensitiveMethod() == "GET", "uWS request method");
        Check(request->getUrl() == "/vfrnav/socket", "uWS request target");
        Check(request->getHeader("host") == "localhost:8080", "uWS host header");

        seen = 1;
        return user;
     },
     [](void* user, std::string_view, uint64_t) {
        return user;
     }
   );

   Check(result.second == handle, "uWS request not handled");
   Check(seen == 1, "uWS request handler not called");

   return result.first;
}

std::size_t
UwsParseChunkedOnce() {
   auto const&            source = SampleRequest();
   static UwsParserBuffer buffer{std::max<std::size_t>(CHUNK_BYTES, source.size())};
   uWS::HttpParser        parser{};
   std::size_t            seen   = 0;
   auto*                  handle = static_cast<void*>(&seen);
   for (std::size_t offset = 0; offset < source.size(); offset += CHUNK_BYTES) {
      auto const length = std::min(CHUNK_BYTES, source.size() - offset);
      std::memcpy(buffer.bytes.data(), source.data() + offset, length);
      auto const result = parser.consumePostPadded(
        buffer.bytes.data(),
        static_cast<unsigned int>(length),
        handle,
        nullptr,
        [&](void* user, uWS::HttpRequest* request) {
           Check(request->getHeader("host") == "localhost:8080", "uWS chunked host header");
           seen = 1;
           return user;
        },
        [](void* user, std::string_view, uint64_t) {
           return user;
        }
      );

      Check(result.second == handle, "uWS chunked request handling");
   }

   Check(seen == 1, "uWS chunked request not completed");
   return seen;
}

std::string
UwsAcceptKeyOnce() {
   auto const key_text = WebSocketKey();
   char       key[24]{};

   std::memcpy(key, key_text.data(), key_text.size());

   char out[28]{};
   uWS::WebSocketHandshake::generate(key, out);

   Check(std::string_view(out, 28) == ExpectedAcceptToken(), "uWS accept token");
   return std::string(out, 28);
}

struct UwsFrameFixture {
   std::vector<char> buffer{};
   char*             frame{nullptr};

   UwsFrameFixture()
      : buffer(MaskedFrame().size() + 64, '\0') {
      frame = buffer.data() + 32;
      std::memcpy(frame, MaskedFrame().data(), MaskedFrame().size());
   }
};

std::size_t
UwsWsFeedOnce(UwsFrameFixture& fixture) {
   uWS::WebSocketState<true> state{};
   UwsFrameState             outcomes{};

   std::memcpy(fixture.frame, MaskedFrame().data(), MaskedFrame().size());

   uWS::WebSocketProtocol<true, UwsFrameImpl>::consume(
     fixture.frame, static_cast<unsigned int>(MaskedFrame().size()), &state, &outcomes
   );

   Check(outcomes.messages == 1, "uWS websocket message not decoded");

   return static_cast<std::size_t>(outcomes.messages);
}

std::size_t
UwsWsSendOnce(std::vector<char>& output) {
   auto const& payload = QueuePayload();
   auto const  length  = uWS::protocol::formatMessage<true>(
     output.data(),
     payload.data(),
     payload.size(),
     static_cast<uWS::OpCode>(1),
     payload.size(),
     false,
     true
   );

   Check(length == 4 + FRAME_PAYLOAD_BYTES, "uWS frame size");
   Check(static_cast<unsigned char>(output[4]) == 'x', "uWS frame payload");

   return length;
}

// --- Drogon (parser, response, websocket, compression) -------------------------------------------

class MockTcpConnection final : public trantor::TcpConnection {
public:
   explicit MockTcpConnection(trantor::EventLoop* loop)
      : loop_(loop)
      , local_{std::string{"127.0.0.1"}, 8080}
      , peer_{std::string{"127.0.0.1"}, 50000} {}

   void send(char const*, std::size_t length) override { last_size_ = length; }
   void send(void const*, std::size_t length) override { last_size_ = length; }
   void send(std::string const& msg) override { last_size_ = msg.size(); }
   void send(std::string&& msg) override { last_size_ = msg.size(); }
   void send(trantor::MsgBuffer const& buffer) override { last_size_ = buffer.readableBytes(); }
   void send(trantor::MsgBuffer&& buffer) override { last_size_ = buffer.readableBytes(); }
   void send(std::shared_ptr<std::string> const& msg) override {
      last_size_ = msg ? msg->size() : 0;
   }
   void send(std::shared_ptr<trantor::MsgBuffer> const& msg) override {
      last_size_ = msg ? msg->readableBytes() : 0;
   }
   void                    sendFile(char const*, long long, long long) override {}
   void                    sendFile(wchar_t const*, long long, long long) override {}
   void                    sendStream(std::function<std::size_t(char*, std::size_t)>) override {}
   trantor::AsyncStreamPtr sendAsyncStream(bool) override { return nullptr; }
   trantor::InetAddress const& localAddr() const override { return local_; }
   trantor::InetAddress const& peerAddr() const override { return peer_; }
   bool                        connected() const override { return false; }
   bool                        disconnected() const override { return true; }
   void setHighWaterMarkCallback(trantor::HighWaterMarkCallback const&, std::size_t) override {}
   void setTcpNoDelay(bool) override {}
   void shutdown() override {}
   void forceClose() override {}
   trantor::EventLoop*     getLoop() override { return loop_; }
   std::string             applicationProtocol() const override { return {}; }
   void                    keepAlive() override {}
   bool                    isKeepAlive() override { return false; }
   std::size_t             bytesSent() const override { return last_size_; }
   std::size_t             bytesReceived() const override { return 0; }
   bool                    isSSLConnection() const override { return false; }
   trantor::MsgBuffer*     getRecvBuffer() override { return nullptr; }
   trantor::CertificatePtr peerCertificate() const override { return nullptr; }
   trantor::CertificatePtr localCertificate() const override { return nullptr; }
   std::string             sniName() const override { return {}; }
   void                    startEncryption(
     trantor::TLSPolicyPtr,
     bool,
     std::function<void(trantor::TcpConnectionPtr const&)> = nullptr
   ) override {}
   void connectEstablished() override {}
   void connectDestroyed() override {}
   void enableKickingOff(std::size_t, std::shared_ptr<trantor::TimingWheel> const&) override {}
   void forwardToTLSBuffer(trantor::MsgBuffer*) override {}

   std::size_t last_size_{0};

private:
   trantor::EventLoop*  loop_;
   trantor::InetAddress local_;
   trantor::InetAddress peer_;
};

trantor::TcpConnectionPtr
DrogonConnection() {
   static trantor::TcpConnectionPtr const CONNECTION =
     std::make_shared<MockTcpConnection>(drogon::app().getLoop());

   return CONNECTION;
}

std::size_t
DrogonParseOnce() {
   drogon::HttpRequestParser parser{DrogonConnection()};
   parser.reset();
   trantor::MsgBuffer buffer{};
   auto const&        source = SampleRequest();

   buffer.append(source.data(), source.size());

   auto const result = parser.parseRequest(&buffer);
   Check(result == 1, "Drogon request not complete");

   auto const& request = parser.requestImpl();
   Check(request->methodString() == std::string_view{"GET"}, "Drogon request method");
   Check(request->path() == "/vfrnav/socket", "Drogon request path");
   Check(request->getHeader("host") == "localhost:8080", "Drogon host header");

   return request->headers().size();
}

std::size_t
DrogonParseChunkedOnce() {
   drogon::HttpRequestParser parser{DrogonConnection()};
   parser.reset();
   trantor::MsgBuffer buffer{};
   auto const&        source = SampleRequest();
   int                result = 0;

   for (std::size_t offset = 0; offset < source.size(); offset += CHUNK_BYTES) {
      auto const length = std::min(CHUNK_BYTES, source.size() - offset);
      buffer.append(source.data() + offset, length);
      result = parser.parseRequest(&buffer);

      if (result == 1) {
         break;
      }

      Check(result == 0, "Drogon chunked parse error");
   }

   Check(result == 1, "Drogon chunked request not complete");

   auto const& request = parser.requestImpl();
   Check(request->path() == "/vfrnav/socket", "Drogon chunked request path");

   return request->headers().size();
}

std::shared_ptr<drogon::HttpResponseImpl>
DrogonResponse() {
   static std::shared_ptr<drogon::HttpResponseImpl> const RESPONSE = [] {
      auto response =
        std::make_shared<drogon::HttpResponseImpl>(drogon::k200OK, drogon::CT_APPLICATION_JSON);
      response->addHeader("Cache-Control", "no-store");
      response->setBody(std::string(RESPONSE_BODY_BYTES, 'r'));

      return response;
   }();

   return RESPONSE;
}

std::size_t
DrogonSerializeOnce() {
   auto const         response = DrogonResponse();
   trantor::MsgBuffer buffer{};

   response->renderToBuffer(buffer);

   auto const size = buffer.readableBytes();
   Check(size > RESPONSE_BODY_BYTES, "Drogon response too short");

   return size;
}

std::string
DrogonAcceptKeyOnce() {
   std::string material{WebSocketKey()};
   material.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");

   auto const hash  = trantor::utils::sha1(material.data(), material.size());
   auto const token = drogon::utils::base64Encode(hash.bytes, sizeof(hash.bytes));

   Check(token == ExpectedAcceptToken(), "Drogon accept token");

   return token;
}

std::size_t
DrogonWsFeedOnce() {
   drogon::WebSocketMessageParser parser{};
   trantor::MsgBuffer             buffer{};
   buffer.append(MaskedFrame().data(), MaskedFrame().size());

   auto const ok = parser.parse(&buffer, true);
   Check(ok, "Drogon websocket parse error");

   std::string                  message;
   drogon::WebSocketMessageType type{};

   Check(parser.gotAll(message, type), "Drogon websocket message not complete");
   Check(message.size() == FRAME_PAYLOAD_BYTES, "Drogon websocket payload size");
   Check(message[0] == 'x', "Drogon websocket payload byte");

   return message.size();
}

std::size_t
DrogonWsSendOnce(drogon::WebSocketConnectionImpl& connection, MockTcpConnection& mock) {
   connection.send(QueuePayload(), drogon::WebSocketMessageType::Text);
   Check(mock.last_size_ == 4 + FRAME_PAYLOAD_BYTES, "Drogon websocket frame size");

   return mock.last_size_;
}

// --- picohttpparser ------------------------------------------------------------------------------

std::size_t
PicoParseOnce() {
   auto const& source     = SampleRequest();
   char const* method     = nullptr;
   std::size_t method_len = 0;
   char const* path       = nullptr;
   std::size_t path_len   = 0;
   int         minor      = 0;
   phr_header  headers[64]{};
   std::size_t header_count = 64;
   auto const  consumed     = phr_parse_request(
     source.data(),
     source.size(),
     &method,
     &method_len,
     &path,
     &path_len,
     &minor,
     headers,
     &header_count,
     0
   );

   Check(consumed == static_cast<int>(source.size()), "pico request not complete");
   Check(std::string_view{method, method_len} == "GET", "pico method");
   Check(std::string_view{path, path_len} == "/vfrnav/socket", "pico path");
   Check(header_count > 0, "pico headers");

   return header_count;
}

std::size_t
PicoParseChunkedOnce() {
   auto const& source     = SampleRequest();
   char const* method     = nullptr;
   std::size_t method_len = 0;
   char const* path       = nullptr;
   std::size_t path_len   = 0;
   int         minor      = 0;
   phr_header  headers[64]{};
   std::size_t header_count = 64;
   int         consumed     = 0;
   std::size_t filled       = 0;
   std::size_t last_len     = 0;

   while (filled < source.size()) {
      filled += std::min(CHUNK_BYTES, source.size() - filled);
      header_count = 64;
      consumed     = phr_parse_request(
        source.data(),
        filled,
        &method,
        &method_len,
        &path,
        &path_len,
        &minor,
        headers,
        &header_count,
        last_len
      );

      last_len = filled;
      if (consumed != -2) {
         break;
      }
   }

   Check(consumed == static_cast<int>(source.size()), "pico chunked request not complete");
   return header_count;
}

// --- cpp-httplib (header-only response writer; its request parser is private)
// ---------------------

httplib::Response const&
HttplibResponse() {
   static httplib::Response const RESPONSE = [] {
      httplib::Response response{};
      response.status = 200;
      response.set_header("Content-Type", "application/json");
      response.set_header("Cache-Control", "no-store");
      response.body.assign(RESPONSE_BODY_BYTES, 'r');

      return response;
   }();

   return RESPONSE;
}

std::size_t
HttplibSerializeOnce() {
   auto const&                   response = HttplibResponse();
   httplib::detail::BufferStream stream{};

   Check(httplib::detail::write_response_line(stream, response.status) > 0, "httplib status line");
   Check(httplib::detail::write_headers(stream, response.headers) > 0, "httplib headers");
   Check(
     httplib::detail::write_data(stream, response.body.data(), response.body.size()), "httplib body"
   );

   auto const size = stream.get_buffer().size();
   Check(size > RESPONSE_BODY_BYTES, "httplib response too short");

   return size;
}

// --- compression ---------------------------------------------------------------------------------

std::size_t
ZlibGzipOnce() {
   auto const& html = CompressibleHtml();
   z_stream    stream{};
   Check(
     deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, MAX_WBITS + 16, 8, Z_DEFAULT_STRATEGY)
       == Z_OK,
     "zlib init"
   );

   std::string out(compressBound(static_cast<uLong>(html.size())), '\0');
   stream.next_in   = reinterpret_cast<Bytef*>(const_cast<char*>(html.data()));
   stream.avail_in  = static_cast<uInt>(html.size());
   stream.next_out  = reinterpret_cast<Bytef*>(out.data());
   stream.avail_out = static_cast<uInt>(out.size());

   auto const result = deflate(&stream, Z_FINISH);
   auto const size   = stream.total_out;

   deflateEnd(&stream);

   Check(result == Z_STREAM_END, "zlib deflate result");
   Check(
     size > 0 && static_cast<unsigned char>(out[0]) == 0x1f
       && static_cast<unsigned char>(out[1]) == 0x8b,
     "zlib gzip header"
   );

   return size;
}

std::size_t
DrogonGzipOnce() {
   auto const& html = CompressibleHtml();
   auto const  out  = drogon::utils::gzipCompress(html.data(), html.size());

   Check(
     out.size() > 0 && static_cast<unsigned char>(out[0]) == 0x1f
       && static_cast<unsigned char>(out[1]) == 0x8b,
     "Drogon gzip header"
   );

   return out.size();
}

std::size_t
DrogonBrotliOnce() {
   auto const& html = CompressibleHtml();
   auto const  out  = drogon::utils::brotliCompress(html.data(), html.size());

   Check(out.size() > 0, "Drogon brotli output");

   return out.size();
}

struct LibdeflateFixture {
   libdeflate_compressor*    compressor{libdeflate_alloc_compressor(6)};
   std::size_t               capacity{0};
   std::vector<std::uint8_t> output{};

   LibdeflateFixture() {
      if (!compressor) {
         Fail("libdeflate compressor allocation failed");
      }

      capacity = libdeflate_gzip_compress_bound(compressor, CompressibleHtml().size());
      output.resize(capacity);
   }
   ~LibdeflateFixture() {
      if (compressor) {
         libdeflate_free_compressor(compressor);
      }
   }
};

std::size_t
LibdeflateGzipOnce(LibdeflateFixture& fixture) {
   auto const& html = CompressibleHtml();
   auto const  size = libdeflate_gzip_compress(
     fixture.compressor, html.data(), html.size(), fixture.output.data(), fixture.capacity
   );

   Check(
     size > 0 && fixture.output[0] == 0x1f && fixture.output[1] == 0x8b, "libdeflate gzip output"
   );

   return size;
}

struct BrotliFixture {
   std::size_t               capacity{0};
   std::vector<std::uint8_t> output{};

   BrotliFixture() {
      capacity = BrotliEncoderMaxCompressedSize(CompressibleHtml().size());
      output.resize(capacity);
   }
};

std::size_t
BrotliOnce(BrotliFixture& fixture) {
   auto const& html         = CompressibleHtml();
   auto        encoded_size = fixture.capacity;
   auto const  ok           = BrotliEncoderCompress(
     5,
     BROTLI_DEFAULT_WINDOW,
     BROTLI_DEFAULT_MODE,
     html.size(),
     reinterpret_cast<std::uint8_t const*>(html.data()),
     &encoded_size,
     fixture.output.data()
   );

   Check(ok == BROTLI_TRUE && encoded_size > 0, "brotli output");

   return encoded_size;
}

}  // namespace

int
main() {
   auto const cpu = PinMeasurementThread();
   auto const ghz = CalibrateClock();

   if (cpu == 0xFFFFFFFFu) {
      std::cout << "measurement thread not pinned";
   } else {
      std::cout << "measurement thread pinned to logical CPU " << cpu;
   }

   std::cout << std::fixed << std::setprecision(2) << ", clock " << ghz << " GHz\n";
   std::cout << std::left << std::setw(44) << "benchmark" << std::setw(16) << "library"
             << std::right << std::setw(12) << "wall ns" << std::setw(12) << "cpu ns"
             << std::setw(14) << "cycles" << '\n';

   try {
      // Correctness of every peer before timing anything.
      Check(BeastAcceptKeyOnce() == ExpectedAcceptToken(), "Beast accept token");
      Check(DrogonAcceptKeyOnce() == ExpectedAcceptToken(), "Drogon accept token");
      Check(UwsAcceptKeyOnce() == ExpectedAcceptToken(), "uWS accept token");
      Check(JspAcceptKeyOnce() == ExpectedAcceptToken(), "JSProNet accept token");

      static_cast<void>(JspParseOnce());
      static_cast<void>(JspParseChunkedOnce());
      static_cast<void>(BeastParseOnce());
      static_cast<void>(BeastParseChunkedOnce());
      static_cast<void>(DrogonParseOnce());
      static_cast<void>(DrogonParseChunkedOnce());
      static_cast<void>(UwsParseOnce());
      static_cast<void>(UwsParseChunkedOnce());
      static_cast<void>(PicoParseOnce());
      static_cast<void>(PicoParseChunkedOnce());

      static_cast<void>(JspSerializeOnce());
      BeastResponseFixture response_fixture{};
      static_cast<void>(BeastSerializeOnce(response_fixture));
      static_cast<void>(DrogonSerializeOnce());
      static_cast<void>(HttplibSerializeOnce());

      static_cast<void>(JspWsFeedOnce());
      BeastWebSocketFixture ws_receive_fixture{};
      static_cast<void>(BeastWsFeedOnce(ws_receive_fixture));
      static_cast<void>(DrogonWsFeedOnce());
      UwsFrameFixture frame_fixture{};
      static_cast<void>(UwsWsFeedOnce(frame_fixture));

      transport::WebSocketProtocol jsp_protocol{};
      static_cast<void>(JspWsQueueOnce(jsp_protocol));
      BeastWebSocketFixture ws_send_fixture{};
      static_cast<void>(BeastWsSendOnce(ws_send_fixture));
      auto mock_connection = std::make_shared<MockTcpConnection>(drogon::app().getLoop());
      drogon::WebSocketConnectionImpl drogon_ws{mock_connection, true};
      static_cast<void>(DrogonWsSendOnce(drogon_ws, *mock_connection));
      std::vector<char> uws_output(8 + FRAME_PAYLOAD_BYTES, '\0');
      static_cast<void>(UwsWsSendOnce(uws_output));

      static_cast<void>(ZlibGzipOnce());
      static_cast<void>(DrogonGzipOnce());
      LibdeflateFixture libdeflate_fixture{};
      static_cast<void>(LibdeflateGzipOnce(libdeflate_fixture));
      BrotliFixture brotli_fixture{};
      static_cast<void>(BrotliOnce(brotli_fixture));

      auto const jsp_gzip = transport::Compress(
        transport::Encoding::GZIP, CompressibleHtml(), transport::CompressionPolicy::Default()
      );
      Check(!jsp_gzip.empty(), "JSProNet gzip unsupported");
      if (!transport::CompressionSupport::Brotli()) {
         Fail("JSProNet brotli support is required for the peer benchmark (JSPRONET_BROTLI=ON)");
      }

      auto const jsp_brotli = transport::Compress(
        transport::Encoding::BROTLI, CompressibleHtml(), transport::CompressionPolicy::Default()
      );
      Check(!jsp_brotli.empty(), "JSProNet brotli unsupported");

      std::vector<RowSpec> rows;
      auto                 add =
        [&rows](std::string_view metric, std::string_view library, std::function<void()> body) {
           rows.push_back(RowSpec{metric, library, std::move(body)});
        };

      // HTTP request parsing.
      add("HTTP request parse, 2 KiB", "JSProNet", [] {
         SINK = JspParseOnce();
      });
      add("HTTP request parse, 2 KiB", "Boost.Beast", [] {
         SINK = BeastParseOnce();
      });
      add("HTTP request parse, 2 KiB", "Drogon", [] {
         SINK = DrogonParseOnce();
      });
      add("HTTP request parse, 2 KiB", "uWebSockets", [] {
         SINK = UwsParseOnce();
      });
      add("HTTP request parse, 2 KiB", "picohttpparser", [] {
         SINK = PicoParseOnce();
      });
      add("HTTP request parse, 64 B chunks", "JSProNet", [] {
         SINK = JspParseChunkedOnce();
      });
      add("HTTP request parse, 64 B chunks", "Boost.Beast", [] {
         SINK = BeastParseChunkedOnce();
      });
      add("HTTP request parse, 64 B chunks", "Drogon", [] {
         SINK = DrogonParseChunkedOnce();
      });
      add("HTTP request parse, 64 B chunks", "uWebSockets", [] {
         SINK = UwsParseChunkedOnce();
      });
      add("HTTP request parse, 64 B chunks", "picohttpparser", [] {
         SINK = PicoParseChunkedOnce();
      });

      // HTTP response serialization.
      add("HTTP response serialize, 4 KiB body", "JSProNet", [] {
         SINK = JspSerializeOnce();
      });
      add("HTTP response serialize, 4 KiB body", "Boost.Beast", [&] {
         SINK = BeastSerializeOnce(response_fixture);
      });
      add("HTTP response serialize, 4 KiB body", "Drogon", [] {
         SINK = DrogonSerializeOnce();
      });
      add("HTTP response serialize, 4 KiB body", "cpp-httplib", [] {
         SINK = HttplibSerializeOnce();
      });

      // WebSocket accept key (SHA-1 + Base64).
      add("WebSocket accept key, SHA-1 + Base64", "JSProNet", [] {
         SINK = JspAcceptKeyOnce().size();
      });
      add("WebSocket accept key, SHA-1 + Base64", "Boost.Beast", [] {
         SINK = BeastAcceptKeyOnce().size();
      });
      add("WebSocket accept key, SHA-1 + Base64", "Drogon", [] {
         SINK = DrogonAcceptKeyOnce().size();
      });
      add("WebSocket accept key, SHA-1 + Base64", "uWebSockets", [] {
         SINK = UwsAcceptKeyOnce().size();
      });

      // WebSocket receive: one masked 1 KiB client text frame decoded by each server parser.
      add("WebSocket receive, 1 KiB text frame", "JSProNet", [] {
         SINK = JspWsFeedOnce();
      });
      add("WebSocket receive, 1 KiB text frame", "Boost.Beast", [&] {
         SINK = BeastWsFeedOnce(ws_receive_fixture);
      });
      add("WebSocket receive, 1 KiB text frame", "Drogon", [] {
         SINK = DrogonWsFeedOnce();
      });
      add("WebSocket receive, 1 KiB text frame", "uWebSockets", [&] {
         SINK = UwsWsFeedOnce(frame_fixture);
      });

      // WebSocket send: one unmasked 1 KiB text frame produced by each server endpoint.
      add("WebSocket send, 1 KiB text payload", "JSProNet", [&] {
         SINK = JspWsQueueOnce(jsp_protocol);
      });
      add("WebSocket send, 1 KiB text payload", "Boost.Beast", [&] {
         SINK = BeastWsSendOnce(ws_send_fixture);
      });
      add("WebSocket send, 1 KiB text payload", "Drogon", [&] {
         SINK = DrogonWsSendOnce(drogon_ws, *mock_connection);
      });
      add("WebSocket send, 1 KiB text payload", "uWebSockets", [&] {
         SINK = UwsWsSendOnce(uws_output);
      });

      // Compression of the same 100 KiB HTML body.
      add("Compress 100 KiB HTML, gzip", "JSProNet", [] {
         SINK =
           transport::Compress(
             transport::Encoding::GZIP, CompressibleHtml(), transport::CompressionPolicy::Default()
           )
             .size();
      });
      add("Compress 100 KiB HTML, gzip", "zlib", [] {
         SINK = ZlibGzipOnce();
      });
      add("Compress 100 KiB HTML, gzip", "Drogon", [] {
         SINK = DrogonGzipOnce();
      });
      add("Compress 100 KiB HTML, gzip", "libdeflate", [&] {
         SINK = LibdeflateGzipOnce(libdeflate_fixture);
      });

      add("Compress 100 KiB HTML, brotli", "JSProNet", [] {
         SINK = transport::Compress(
                  transport::Encoding::BROTLI,
                  CompressibleHtml(),
                  transport::CompressionPolicy::Default()
         )
                  .size();
      });
      add("Compress 100 KiB HTML, brotli", "Drogon", [] {
         SINK = DrogonBrotliOnce();
      });
      add("Compress 100 KiB HTML, brotli", "Brotli", [&] {
         SINK = BrotliOnce(brotli_fixture);
      });

      MeasureRows(rows);
   } catch (std::exception const& error) {
      std::cerr << "peer benchmark failed: " << error.what() << '\n';
      return 1;
   }

   return 0;
}
