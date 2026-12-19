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
 * @file LoadTest.cpp
 * @brief Load and soak harness: `transport_load`.
 *
 * Not a Catch2 test. A leak or a descriptor left behind only shows up after thousands of
 * connections and seconds of steady traffic, which does not fit a unit test; this binary runs a
 * server and a non-blocking client fleet against it, then asserts on the numbers.
 *
 * What it checks, in this order:
 *   1. every connection is served, and the server's own counters agree with what the client saw,
 *   2. resident memory stabilises: growth after warm-up stays under a threshold, so a per-request
 *      leak fails the run instead of hiding in a long run,
 *   3. descriptors are released: the count returns to its baseline once the fleet is closed,
 *   4. shutdown is clean: `Drain()` reports nothing left and the run loop returns.
 *
 * Usage:
 *   transport_load [--connections N] [--duration SECONDS] [--ws] [--h2] [--body BYTES]
 *                  [--churn] [--iocp] [--quiet]
 *
 * Exit code is 0 on success, 1 on an assertion failure, 2 on a usage error.
 */

#include <jspronet/http/HttpResponse.h>
#include <jspronet/core/Observability.h>
#include <jspronet/core/Proactor.h>
#include <jspronet/server/Server.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/Types.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#   include <windows.h>
#   include <psapi.h>
#   include <dbghelp.h>
#else
#   include <arpa/inet.h>
#   include <cerrno>
#   include <dirent.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <unistd.h>
#endif

#if defined(__has_feature)
#   if __has_feature(address_sanitizer)
#      define JSPRONET_LOAD_ASAN 1
#   endif
#endif
#if defined(__SANITIZE_ADDRESS__) && !defined(JSPRONET_LOAD_ASAN)
#   define JSPRONET_LOAD_ASAN 1
#endif

#if JSPRONET_HAS_HTTP2
#   if defined(_WIN32)
// nghttp2's public header uses `ssize_t`, which its build configuration normally supplies.
#      include <basetsd.h>
#      if !defined(ssize_t)
using ssize_t = SSIZE_T;
#      endif
#      include <ws2tcpip.h>
#   endif
#   include <nghttp2/nghttp2.h>
#endif

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

/** @brief Body every HTTP response carries, so the client knows when a response is complete. */
constexpr std::string_view BODY = R"({"status":"ok"})";

#ifdef _WIN32
/**
 * @brief Print a symbolized stack when the process faults.
 *
 * A soak run that dies without output is useless: "heap corruption, some time in the first second"
 * says nothing about where. This walks the faulting thread's stack and resolves it against the PDBs
 * in the build tree, so a crash names its frames.
 */
LONG WINAPI
FaultHandler(EXCEPTION_POINTERS* info) {
   // Only the fatal ones: a first-chance C++ exception is handled and must not print.
   // `STATUS_HEAP_CORRUPTION` has no `EXCEPTION_` spelling in the SDK headers.
   constexpr DWORD HEAP_CORRUPTION = 0xC0000374u;

   auto const code = info->ExceptionRecord->ExceptionCode;
   if (
     code != HEAP_CORRUPTION && code != EXCEPTION_ACCESS_VIOLATION
     && code != EXCEPTION_STACK_OVERFLOW
   ) {
      return EXCEPTION_CONTINUE_SEARCH;
   }

   auto const process = GetCurrentProcess();
   SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
   SymInitialize(process, nullptr, TRUE);

   std::cerr << "\n=== fault 0x" << std::hex << code << std::dec << "\n";

   std::array<void*, 48> frames{};
   auto const            count = CaptureStackBackTrace(0, 48, frames.data(), nullptr);
   alignas(SYMBOL_INFO) std::array<std::byte, sizeof(SYMBOL_INFO) + 256> storage{};
   auto* symbol         = reinterpret_cast<SYMBOL_INFO*>(storage.data());
   symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
   symbol->MaxNameLen   = 255;

   for (WORD i = 0; i < count; ++i) {
      DWORD64 const address = reinterpret_cast<DWORD64>(frames[i]);
      DWORD64       offset  = 0;

      if (SymFromAddr(process, address, &offset, symbol)) {
         std::cerr << "  " << i << ": " << symbol->Name << " + 0x" << std::hex << offset << std::dec
                   << "\n";
      } else {
         std::cerr << "  " << i << ": 0x" << std::hex << address << std::dec << "\n";
      }
   }

   std::cerr.flush();
   return EXCEPTION_EXECUTE_HANDLER;
}
#endif

/**
 * @brief Resident set size in bytes.
 *
 * @return Bytes currently resident, or zero when the platform cannot report it.
 */
std::size_t
ResidentBytes() {
#ifdef _WIN32
   PROCESS_MEMORY_COUNTERS counters{};
   if (GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters))) {
      return counters.WorkingSetSize;
   }
   return 0;
#else
   auto* file = std::fopen("/proc/self/statm", "r");
   if (!file) {
      return 0;
   }

   long       total    = 0;
   long       resident = 0;
   auto const read     = std::fscanf(file, "%ld %ld", &total, &resident);
   std::fclose(file);

   if (read != 2) {
      return 0;
   }

   return static_cast<std::size_t>(resident) * static_cast<std::size_t>(::sysconf(_SC_PAGESIZE));
#endif
}

/**
 * @brief Open descriptor (or handle) count.
 *
 * @return Descriptors this process owns, or zero when it cannot be counted.
 */
std::size_t
DescriptorCount() {
#ifdef _WIN32
   DWORD count = 0;
   if (GetProcessHandleCount(GetCurrentProcess(), &count)) {
      return count;
   }
   return 0;
#else
   auto* directory = ::opendir("/proc/self/fd");
   if (!directory) {
      return 0;
   }

   std::size_t count = 0;
   while (auto* entry = ::readdir(directory)) {
      auto const name = std::string_view{entry->d_name};
      if (name != "." && name != "..") {
         ++count;
      }
   }

   ::closedir(directory);
   return count;
#endif
}

/** @brief Options parsed from the command line. */
struct Options {
   std::size_t connections_{1000};
   std::size_t duration_{30};
   std::size_t body_bytes_{0};
   bool        websocket_{false};
   bool        http2_{false};
   bool        churn_{false};
   bool        quiet_{false};
   /** @brief Whether to drive connections through a completion port (Windows only). */
   bool proactor_{false};
   /** @brief Completion threads when `proactor_` is set. */
   std::size_t proactor_threads_{4};
};

/** @brief Parse the command line, or report why it is unusable. */
bool
Parse(int argc, char** argv, Options& options) {
   for (int i = 1; i < argc; ++i) {
      auto const flag = std::string_view{argv[i]};

      auto const next = [&](std::size_t& target) {
         if (i + 1 >= argc) {
            std::cerr << flag << " needs a value\n";
            return false;
         }
         target = static_cast<std::size_t>(std::strtoull(argv[++i], nullptr, 10));
         return target != 0;
      };

      if (flag == "--connections") {
         if (!next(options.connections_)) {
            return false;
         }
      } else if (flag == "--duration") {
         if (!next(options.duration_)) {
            return false;
         }
      } else if (flag == "--ws") {
         options.websocket_ = true;
      } else if (flag == "--h2") {
#if JSPRONET_HAS_HTTP2
         options.http2_ = true;
#else
         std::cerr << "--h2 needs a build with JSPRONET_HTTP2=ON\n";
         return false;
#endif
      } else if (flag == "--body") {
         if (!next(options.body_bytes_)) {
            return false;
         }
      } else if (flag == "--churn") {
         options.churn_ = true;
      } else if (flag == "--iocp") {
#if JSPRONET_HAS_IOCP
         options.proactor_ = true;
#else
         std::cerr << "--iocp needs Windows\n";
         return false;
#endif
      } else if (flag == "--quiet") {
         options.quiet_ = true;
      } else if (flag == "--help" || flag == "-h") {
         std::cout << "usage: transport_load [--connections N] [--duration SECONDS] [--ws] [--h2] "
                      "[--body BYTES] [--churn] [--iocp] [--quiet]\n";
         return false;
      } else {
         std::cerr << "unknown option " << flag << "\n";
         return false;
      }
   }

   if (options.churn_ && (options.websocket_ || options.http2_)) {
      std::cerr << "--churn applies to HTTP/1.1 only\n";
      return false;
   }

   return true;
}

/** @brief One client connection driven without blocking. */
struct Client {
   transport::NativeSocket socket_{transport::SocketPlatform::INVALID};
   std::string             pending_{};
   std::size_t             awaiting_{0};
   bool                    connecting_{false};
   bool                    done_{false};
   /** @brief Whether this client speaks WebSocket rather than plain HTTP. */
   bool websocket_{false};
   /** @brief Whether the WebSocket upgrade has completed. */
   bool upgraded_{false};
   /** @brief Response body length this run expects. */
   std::size_t expected_body_{0};
   /** @brief Whether the connection is closed and re-established after every response. */
   bool churn_{false};
#if JSPRONET_HAS_HTTP2
   /** @brief Client protocol session, owned here, for an `--h2` run. */
   nghttp2_session* h2_{nullptr};
   /** @brief Set by the nghttp2 callback when the current stream ends. */
   bool h2_done_{false};
   /** @brief Body bytes received on the current stream. */
   std::size_t h2_stream_bytes_{0};
#endif
};

/** @brief Handshake a WebSocket client sends. */
std::string_view
UpgradeRequest() {
   return "GET / HTTP/1.1\r\nHost: load\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
}

/**
 * @brief Build one masked text frame, as a client must send it.
 *
 * @param payload Text to frame.
 *
 * @return The framed bytes.
 */
std::string
MaskedFrame(std::string_view payload) {
   // A fixed mask is fine here: it is a load generator, not a security boundary, and a constant
   // keeps the client allocation-free.
   constexpr unsigned char MASK[4] = {0x01, 0x02, 0x03, 0x04};

   std::string frame{};
   frame.push_back(static_cast<char>(0x81));  // FIN + text
   frame.push_back(static_cast<char>(0x80 | payload.size()));

   for (std::size_t i = 0; i < 4; ++i) {
      frame.push_back(static_cast<char>(MASK[i]));
   }

   for (std::size_t i = 0; i < payload.size(); ++i) {
      frame.push_back(static_cast<char>(payload[i] ^ MASK[i % 4]));
   }

   return frame;
}

/**
 * @brief Whether an error means a non-blocking connect is still in progress.
 *
 * @param error Value from `LastError` right after `connect`.
 *
 * @return True when the connection is merely pending rather than failed.
 */
bool
ConnectPending(int error) {
   if (transport::SocketPlatform::WouldBlock(error)) {
      return true;  // WSAEWOULDBLOCK on Windows, EAGAIN/EWOULDBLOCK on POSIX
   }

#ifdef _WIN32
   return error == WSAEINPROGRESS || error == WSAEISCONN;
#else
   return error == EINPROGRESS || error == EISCONN || error == 0;
#endif
}

/**
 * @brief Open a non-blocking connection to the loopback port.
 *
 * @param port Port the server is listening on.
 *
 * @return The socket, or INVALID when the connection could not even be started.
 */
transport::NativeSocket
Connect(std::uint16_t port) {
   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(port);

   auto const socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   if (!transport::SocketPlatform::Valid(socket)) {
      return transport::SocketPlatform::INVALID;
   }

   transport::SocketPlatform::Nonblocking(socket);

   // A non-blocking connect completes asynchronously: the return value is -1 and the interesting
   // part is the error, which is "in progress" on every path that works.
   if (
     ::connect(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0
     && !ConnectPending(transport::SocketPlatform::LastError())
   ) {
      transport::SocketPlatform::Close(socket);
      return transport::SocketPlatform::INVALID;
   }

   return socket;
}

/** @brief Server-side handlers for the run. */
transport::Server::RequestHandler
RequestHandler(std::string const& large_body) {
   if (!large_body.empty()) {
      return [large_body](transport::Server::Request const&) {
         return transport::HttpResponse::Text(transport::Status::OK, large_body);
      };
   }

   return [](transport::Server::Request const&) {
      return transport::HttpResponse::Json(transport::Status::OK, std::string{BODY});
   };
}

/**
 * @brief Send a whole buffer, waiting briefly for writability when the socket is full.
 *
 * @param socket Connected non-blocking socket.
 * @param data Bytes to send.
 *
 * @return False when the socket failed or stayed unwritable for too long.
 */
bool
SendAll(transport::NativeSocket socket, std::string_view data) {
   transport::SocketPlatform platform{};
   int const                 max_waits = 100;
   int                       waits     = 0;

   while (!data.empty()) {
      auto const sent = transport::SocketPlatform::Send(socket, std::span<char const>{data});
      if (sent > 0) {
         data.remove_prefix(static_cast<std::size_t>(sent));
         waits = 0;
         continue;
      }

      auto const error = transport::SocketPlatform::LastError();
      if (sent < 0 && transport::SocketPlatform::Interrupted(error)) {
         continue;
      }

      if (sent < 0 && transport::SocketPlatform::WouldBlock(error)) {
         if (++waits > max_waits) {
            return false;
         }

         std::array<transport::SocketPlatform::PollDescriptor, 1> descriptor{};
         descriptor[0].fd      = socket;
         descriptor[0].events  = POLLOUT;
         descriptor[0].revents = 0;

         auto const ready = platform.Poll(std::span{descriptor}, std::chrono::milliseconds{50});
         if (
           ready < 0
           && !transport::SocketPlatform::Interrupted(transport::SocketPlatform::LastError())
         ) {
            return false;
         }

         continue;
      }

      return false;
   }

   return true;
}

#if JSPRONET_HAS_HTTP2
/** @brief Record the end of a response stream. */
int
H2OnFrameRecv(nghttp2_session*, nghttp2_frame const* frame, void* user_data) {
   auto& client = *static_cast<Client*>(user_data);
   if (
     (frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA)
     && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0
   ) {
      client.h2_done_ = true;
   }

   return 0;
}

/** @brief Count the body bytes of the response. */
int
H2OnData(
  nghttp2_session*,
  std::uint8_t,
  std::int32_t,
  std::uint8_t const*,
  std::size_t length,
  void*       user_data
) {
   static_cast<Client*>(user_data)->h2_stream_bytes_ += length;
   return 0;
}

/** @brief Queue a GET on a fresh stream of the client's session. */
bool
H2Submit(Client& client) {
   auto* const method = const_cast<std::uint8_t*>(reinterpret_cast<std::uint8_t const*>(":method"));
   auto* const scheme = const_cast<std::uint8_t*>(reinterpret_cast<std::uint8_t const*>(":scheme"));
   auto* const path   = const_cast<std::uint8_t*>(reinterpret_cast<std::uint8_t const*>(":path"));
   auto* const authority =
     const_cast<std::uint8_t*>(reinterpret_cast<std::uint8_t const*>(":authority"));
   auto* const get  = const_cast<std::uint8_t*>(reinterpret_cast<std::uint8_t const*>("GET"));
   auto* const http = const_cast<std::uint8_t*>(reinterpret_cast<std::uint8_t const*>("http"));
   auto* const root = const_cast<std::uint8_t*>(reinterpret_cast<std::uint8_t const*>("/"));
   auto* const load = const_cast<std::uint8_t*>(reinterpret_cast<std::uint8_t const*>("load"));

   std::array<nghttp2_nv, 4> headers{{
     {.name = method, .value = get, .namelen = 7, .valuelen = 3, .flags = NGHTTP2_NV_FLAG_NONE},
     {.name = scheme, .value = http, .namelen = 7, .valuelen = 4, .flags = NGHTTP2_NV_FLAG_NONE},
     {.name = path, .value = root, .namelen = 5, .valuelen = 1, .flags = NGHTTP2_NV_FLAG_NONE},
     {.name     = authority,
      .value    = load,
      .namelen  = 10,
      .valuelen = 4,
      .flags    = NGHTTP2_NV_FLAG_NONE},
   }};

   client.h2_done_         = false;
   client.h2_stream_bytes_ = 0;
   return nghttp2_submit_request(
            client.h2_, nullptr, headers.data(), headers.size(), nullptr, nullptr
          )
          > 0;
}

/** @brief Create the client session and queue its first request. */
bool
H2Open(Client& client) {
   nghttp2_session_callbacks* callbacks = nullptr;
   if (nghttp2_session_callbacks_new(&callbacks) != 0) {
      return false;
   }

   nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, &H2OnFrameRecv);
   nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, &H2OnData);

   // Closed streams are otherwise kept for the life of the session to support RFC 7540 priority
   // trees. A soak opens hundreds of thousands of them on one connection: keeping them is a leak in
   // the harness, not in the server.
   nghttp2_option* option = nullptr;
   if (nghttp2_option_new(&option) != 0) {
      nghttp2_session_callbacks_del(callbacks);
      return false;
   }

   nghttp2_option_set_no_closed_streams(option, 1);

   auto const created = nghttp2_session_client_new2(&client.h2_, callbacks, &client, option);
   nghttp2_option_del(option);
   nghttp2_session_callbacks_del(callbacks);
   if (created != 0) {
      client.h2_ = nullptr;
      return false;
   }

   return nghttp2_submit_settings(client.h2_, NGHTTP2_FLAG_NONE, nullptr, 0) == 0
          && H2Submit(client);
}

/** @brief Take everything the HTTP/2 session wants to put on the wire. */
std::string
H2Output(Client& client) {
   std::string output{};
   for (;;) {
      std::uint8_t const* buffer  = nullptr;
      auto const          written = nghttp2_session_mem_send(client.h2_, &buffer);

      if (written <= 0 || buffer == nullptr) {
         break;
      }

      output.append(reinterpret_cast<char const*>(buffer), static_cast<std::size_t>(written));
   }

   return output;
}
#endif

}  // namespace

int
main(int argc, char** argv) {
   Options options{};
   if (!Parse(argc, argv, options)) {
      return 2;
   }

#ifdef _WIN32
   AddVectoredExceptionHandler(1, &FaultHandler);
#endif

   // The server owns its own pool and poller; the client fleet is driven from this thread.
   transport::ServerConfig config{};
   config.port_                 = 0;  // ephemeral, so concurrent runs never collide
   config.limits_.header_bytes_ = 8 * 1024;
   config.limits_.body_bytes_   = 64 * 1024;
   // Churn reconnects while the previous session is still unwinding server-side, so the headroom
   // covers a full second fleet rather than the incidental keep-alive overlap.
   auto const headroom = options.churn_ ? options.connections_ * 2 + 64 : options.connections_ + 64;
   config.policy_.max_connections_ = static_cast<std::size_t>(headroom);
   // Every client in the fleet shares one address - loopback - so the per-peer share has to cover
   // the whole fleet. With the default of 100 the acceptor would shed all but the first hundred
   // connections (as designed), and a fleet that is answered 503 and closed can never be
   // established or soaked.
   config.policy_.max_per_peer_ = static_cast<std::size_t>(headroom);
#if JSPRONET_HAS_HTTP2
   if (options.http2_) {
      config.http2_ = true;
   }
#endif

   if (options.websocket_) {
      // The harness is a non-browser client and sends no `Origin`. The same-origin gate exists to
      // stop a web page from driving a local control socket and rightly answers an origin-less
      // upgrade with 403, which would fail every connection of the soak before a frame is sent.
      config.require_same_origin_ = false;
   }

#if JSPRONET_HAS_IOCP
   if (options.proactor_) {
      config.proactor_threads_ = options.proactor_threads_;
   }
#endif
   auto const large_body =
     options.body_bytes_ != 0 ? std::string(options.body_bytes_, 'x') : std::string{};
   auto server = transport::Server::Create(config);
   server->OnRequest(RequestHandler(large_body));

   if (options.websocket_) {
      server->OnUpgrade([](
                          transport::Server::Request const&       request,
                          std::shared_ptr<transport::AsyncSocket> socket
                        ) {
         auto body = [raw = request.Raw(), socket]() -> Promise<void> {
            auto stream = co_await transport::WebSocketStream::Accept(socket, raw);
            while (auto message = co_await stream->Read()) {
               co_await stream->WriteText(*message);
            }
         };

         return WPromise<void>{std::move(body)};
      });
   }

   auto const port = server->Port();
   if (port == 0) {
      std::cerr << "server did not bind\n";
      return 1;
   }

   auto const baseline_memory = ResidentBytes();
   auto const baseline_fds    = DescriptorCount();

   auto running = server->Run();

   // Open the fleet before starting the clock, so connection set-up is not charged to the traffic
   // numbers and a partially accepted fleet is visible as such.
   auto const expected_body = options.body_bytes_ != 0 ? options.body_bytes_ : BODY.size();

   std::vector<Client> clients(static_cast<std::size_t>(options.connections_));
   std::size_t         opened = 0;
   for (auto& client : clients) {
      client.socket_ = Connect(port);
      if (transport::SocketPlatform::Valid(client.socket_)) {
         ++opened;
         client.connecting_    = true;
         client.websocket_     = options.websocket_;
         client.expected_body_ = expected_body;
         client.churn_         = options.churn_;
      }
   }

   if (opened == 0) {
      std::cerr << "no client connection could be opened\n";
      server->Stop();
      running.WaitDone();
      return 1;
   }

   if (!options.quiet_) {
      std::cout << "connections=" << opened << " duration=" << options.duration_
                << "s ws=" << (options.websocket_ ? "on" : "off")
                << " h2=" << (options.http2_ ? "on" : "off") << " body=" << expected_body
                << " churn=" << (options.churn_ ? "on" : "off")
                << " io=" << (options.proactor_ ? "iocp" : "poll") << " port=" << port << "\n";
   }

   std::string const request = "GET / HTTP/1.1\r\nHost: load\r\nAccept: application/json\r\n\r\n";
   // A closing request makes the server initiate the close, so the reconnecting side never parks
   // ephemeral ports in TIME_WAIT: a churn run would otherwise exhaust them in seconds.
   std::string const closing_request =
     "GET / HTTP/1.1\r\nHost: load\r\nConnection: close\r\nAccept: application/json\r\n\r\n";

   // Resident memory keeps climbing for tens of seconds after the fleet is up: HTTP/2 sessions
   // allocate their per-stream bookkeeping across many stream lifecycles before the allocator
   // settles. The warm sample is therefore taken once memory has stopped moving, not as soon as
   // traffic flows: the warm-up has to cover the bounded ramp, or a quick soak charges it to
   // post-warm growth and fails on slower runners. The cap takes the sample anyway, so a run with
   // a real leak still measures continuous growth for the rest of the duration.
   constexpr std::size_t    WARM_SAMPLES         = 5;
   constexpr std::size_t    WARM_STABILITY_BYTES = 512 * 1024;
   auto const               started              = Clock::now();
   auto const               warm_deadline        = started + 90s;
   std::vector<std::size_t> warm_samples{};

   std::size_t requests     = 0;
   std::size_t errors       = 0;
   std::size_t peak_fds     = baseline_fds;
   std::size_t warm_mem     = 0;
   std::size_t peak_steady  = 0;
   auto        steady_start = Clock::time_point{};
   auto const  deadline     = started + std::chrono::seconds{options.duration_};
   auto        next_sample  = started + 1s;

   // The platform owns the wake pair used to interrupt a blocking poll, so polling goes through an
   // instance rather than a static call.
   transport::SocketPlatform platform{};

   std::vector<transport::SocketPlatform::PollDescriptor> descriptors(
     static_cast<std::size_t>(opened)
   );

   while (Clock::now() < deadline) {
      // Rebuild the watch list every cycle: a client that finished reading is writable again, and
      // keeping closed descriptors in the array would poll handle numbers that no longer exist.
      std::vector<Client*> live{};
      live.reserve(clients.size());
      for (auto& client : clients) {
         if (transport::SocketPlatform::Valid(client.socket_) && !client.done_) {
            live.push_back(&client);
         }
      }

      if (live.empty()) {
         break;
      }

      descriptors.resize(live.size());
      for (std::size_t i = 0; i < live.size(); ++i) {
         descriptors[i].fd      = live[i]->socket_;
         descriptors[i].events  = live[i]->awaiting_ > 0 ? POLLIN : (POLLIN | POLLOUT);
         descriptors[i].revents = 0;
      }

      auto const ready = platform.Poll(std::span{descriptors}, std::chrono::milliseconds{50});
      if (ready < 0) {
         auto const error = transport::SocketPlatform::LastError();
         if (transport::SocketPlatform::Interrupted(error)) {
            continue;
         }
         std::cerr << "poll failed\n";
         ++errors;
         break;
      }

      for (std::size_t i = 0; i < live.size(); ++i) {
         auto&      client = *live[i];
         auto const events = descriptors[i].revents;

         // In churn mode the server closes right after the response, so a hang-up can arrive
         // together with the last response bytes. Read what arrived first and only treat an
         // unreadable hang-up as an error.
         if ((events & (POLLERR | POLLHUP)) && !(options.churn_ && (events & POLLIN))) {
            client.done_ = true;
            ++errors;
            continue;
         }

         if (events & POLLOUT) {
            client.connecting_ = false;

            if (options.http2_) {
#if JSPRONET_HAS_HTTP2
               if (client.h2_ == nullptr && !H2Open(client)) {
                  client.done_ = true;
                  ++errors;
                  continue;
               }

               if (!SendAll(client.socket_, H2Output(client))) {
                  client.done_ = true;
                  ++errors;
                  continue;
               }

               client.awaiting_ = 1;
#else
               client.done_ = true;
               ++errors;
#endif

               continue;
            }

            // A WebSocket client first asks for the upgrade; a plain one sends its request.
            auto const outbound = client.websocket_ && !client.upgraded_
                                    ? std::string{UpgradeRequest()}
                                    : std::string{client.churn_ ? closing_request : request};

            if (!SendAll(client.socket_, outbound)) {
               client.done_ = true;
               ++errors;
               continue;
            }

            client.awaiting_ = 1;
            continue;
         }

         if (!(events & POLLIN)) {
            continue;
         }

         char       buffer[4096];
         auto const count = transport::SocketPlatform::Receive(
           client.socket_, std::span<char>{buffer, sizeof(buffer)}
         );

         if (count <= 0) {
            auto const error = transport::SocketPlatform::LastError();
            if (count == 0) {
               client.done_ = true;

               if (client.churn_ && client.awaiting_ > 0) {
                  ++errors;  // closed before the response was complete
               }

            } else if (!transport::SocketPlatform::WouldBlock(error)) {
               client.done_ = true;
               ++errors;
            }
            continue;
         }

#if JSPRONET_HAS_HTTP2
         if (options.http2_) {
            auto const consumed = nghttp2_session_mem_recv(
              client.h2_,
              reinterpret_cast<std::uint8_t const*>(buffer),
              static_cast<std::size_t>(count)
            );

            if (
              consumed < 0 || static_cast<std::size_t>(consumed) != static_cast<std::size_t>(count)
            ) {
               client.done_ = true;
               ++errors;
               continue;
            }

            if (client.h2_done_) {
               if (client.h2_stream_bytes_ != expected_body) {
                  client.done_ = true;
                  ++errors;
                  continue;
               }

               ++requests;
               if (!H2Submit(client)) {
                  client.done_ = true;
                  ++errors;
                  continue;
               }
            }

            auto const out = H2Output(client);
            if (!out.empty() && !SendAll(client.socket_, out)) {
               client.done_ = true;
               ++errors;
            }

            continue;
         }
#endif

         client.pending_.append(buffer, static_cast<std::size_t>(count));

         if (client.websocket_ && !client.upgraded_) {
            // The upgrade is answered once, with a 101 and no body.
            auto const header_end = client.pending_.find("\r\n\r\n");
            if (header_end == std::string::npos) {
               continue;
            }

            if (client.pending_.find("101 Switching Protocols") == std::string::npos) {
               client.done_ = true;
               ++errors;
               continue;
            }

            client.pending_.clear();
            client.upgraded_ = true;

            auto const frame = MaskedFrame("ping");
            static_cast<void>(
              transport::SocketPlatform::Send(client.socket_, std::span<char const>{frame})
            );
            continue;
         }

         if (client.websocket_) {
            // One masked frame answered by one unmasked echo: 0x81, a length below 126, payload.
            while (client.pending_.size() >= 2) {
               auto const length = static_cast<unsigned char>(client.pending_[1]) & 0x7f;
               if (length >= 126) {
                  client.done_ = true;  // never produced by this harness
                  ++errors;
                  break;
               }

               if (client.pending_.size() < 2 + static_cast<std::size_t>(length)) {
                  break;
               }

               client.pending_.erase(0, 2 + static_cast<std::size_t>(length));
               ++requests;

               auto const frame = MaskedFrame("ping");
               static_cast<void>(
                 transport::SocketPlatform::Send(client.socket_, std::span<char const>{frame})
               );
            }
            continue;
         }

         // One response per request is outstanding at a time, so the boundary is the header
         // terminator plus the known body length.
         auto const header_end = client.pending_.find("\r\n\r\n");
         if (
           header_end == std::string::npos
           || client.pending_.size() < header_end + 4 + client.expected_body_
         ) {
            continue;
         }

         client.pending_.clear();
         client.awaiting_ = 0;
         ++requests;

         if (client.churn_) {
            transport::SocketPlatform::Close(client.socket_);
            client.socket_ = Connect(port);
            if (!transport::SocketPlatform::Valid(client.socket_)) {
               client.done_ = true;
               ++errors;
               continue;
            }

            client.connecting_ = true;
            continue;
         }

         // Send the next request straight away so the connection stays busy.
         if (!SendAll(client.socket_, request)) {
            client.done_ = true;
            ++errors;
            continue;
         }
         client.awaiting_ = 1;
      }

      auto const sample_now = Clock::now();
      if (sample_now >= next_sample) {
         next_sample    = sample_now + 1s;
         auto const rss = ResidentBytes();
         peak_fds       = std::max(peak_fds, DescriptorCount());

         // Sample memory only once the fleet is fully established: half the resident growth is the
         // per-connection buffers themselves, and measuring before they exist would charge the
         // ramp-up to a leak. Both conditions must hold, and traffic must be flowing. The fleet
         // also has to have been up for a second: on a fast loopback a few hundred requests
         // complete before the server has finished allocating its per-connection state, and taking
         // the warm sample that early charges that start-up to growth. A churning fleet is
         // continuously closing and reconnecting, so it is never all live at one instant; at least
         // half of it established is the steady state there.
         auto const fleet_live =
           options.churn_ ? server->Connections() >= opened / 2 : server->Connections() >= opened;
         if (warm_mem != 0) {
            peak_steady = std::max(peak_steady, rss);
         } else if (sample_now - started >= 1s && requests > opened * 2 && fleet_live) {
            warm_samples.push_back(rss);
            if (warm_samples.size() > WARM_SAMPLES) {
               warm_samples.erase(warm_samples.begin());
            }

            auto const [low, high] = std::minmax_element(warm_samples.begin(), warm_samples.end());
            bool const settled =
              warm_samples.size() >= WARM_SAMPLES && (*high - *low) <= WARM_STABILITY_BYTES;
            if (settled || sample_now >= warm_deadline) {
               warm_mem     = rss;
               steady_start = sample_now;
               peak_steady  = rss;
               warm_samples.clear();
            }
         } else {
            warm_samples.clear();
         }

         if (!options.quiet_) {
            std::cout << "  requests=" << requests << " rss=" << (rss / 1024)
                      << "KiB fds=" << DescriptorCount() << " accepted="
                      << config.metrics_->Get(transport::Metric::CONNECTIONS_ACCEPTED)
                      << " live=" << server->Connections() << "\n";
         }
      }
   }

   auto const served   = requests;
   auto const failures = errors;
   auto const steady_seconds =
     warm_mem != 0
       ? std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - steady_start).count()
       : 0;
   auto const during = std::max(ResidentBytes(), peak_steady);

   // Release the fleet, then let the server notice the closes so the descriptor assertion measures
   // ownership rather than timing.
   for (auto& client : clients) {
      if (transport::SocketPlatform::Valid(client.socket_)) {
         transport::SocketPlatform::Close(client.socket_);
         client.socket_ = transport::SocketPlatform::INVALID;
      }

#if JSPRONET_HAS_HTTP2
      if (client.h2_ != nullptr) {
         nghttp2_session_del(client.h2_);
         client.h2_ = nullptr;
      }
#endif
   }

   auto const remaining = server->Drain(std::chrono::seconds{10});
   running.WaitDone();

   // A connection accepted just as Drain() ran may not have been tracked yet when Drain() checked;
   // its session observes the stop on its first step and closes itself, releasing its slot. A
   // churning fleet reconnects right up to the deadline, so that overlap is common there. Give the
   // cleanup a bounded moment before reading the counters, so a lingering connection still fails.
   auto const settled = Clock::now() + 5s;
   while (server->Connections() != 0 && Clock::now() < settled) {
      std::this_thread::sleep_for(1ms);
   }

   // Give the pollers a moment to unwind their registrations before counting descriptors.
   std::this_thread::sleep_for(500ms);
   auto const after_fds    = DescriptorCount();
   auto const after_memory = ResidentBytes();

   auto&      metrics         = *config.metrics_;
   auto const metric_requests = metrics.Get(transport::Metric::REQUESTS_TOTAL);
   auto const accepted        = metrics.Get(transport::Metric::CONNECTIONS_ACCEPTED);
   auto const shed            = metrics.Get(transport::Metric::CONNECTIONS_SHED);
   auto const closed          = metrics.Get(transport::Metric::CONNECTIONS_CLOSED);
   auto const open_after      = server->Connections();

   auto const mib = [](std::size_t bytes) {
      return bytes / (1024.0 * 1024.0);
   };

   std::cout << "\n--- results\n"
             << "connections opened     : " << opened << "/" << options.connections_ << "\n"
             << "requests completed     : " << served << "\n"
             << "client errors          : " << failures << "\n"
             << "server requests metric : " << metric_requests << "\n"
             << "accepted / shed / closed: " << accepted << " / " << shed << " / " << closed << "\n"
             << "rss baseline / during  : " << mib(baseline_memory) << " MiB / " << mib(during)
             << " MiB\n"
             << "rss after shutdown     : " << mib(after_memory) << " MiB\n"
             << "fds baseline / peak    : " << baseline_fds << " / " << peak_fds << "\n"
             << "fds after shutdown     : " << after_fds << "\n"
             << "connections after drain: " << open_after << "\n";
#if JSPRONET_HAS_IOCP
   if (options.proactor_) {
      std::cout << "live iocp operations   : " << transport::LiveIocpOperations() << "\n";
   }
#endif

   bool ok = true;

   // 1. The work actually happened. A run that served nothing proves nothing about stability.
   if (served < opened) {
      std::cerr << "FAIL: fewer responses than connections (" << served << " < " << opened << ")\n";
      ok = false;
   }

   // 2. The server's own counters agree with the client's view. A mismatch means a request was
   //    answered without being dispatched, or counted twice. `REQUESTS_TOTAL` counts HTTP/1.1
   //    exchanges only, so WebSocket and HTTP/2 runs are checked on accepted connections instead.
   if (options.websocket_ || options.http2_) {
      if (accepted < opened) {
         std::cerr << "FAIL: server accepted " << accepted << " connections, client opened "
                   << opened << "\n";
         ok = false;
      }
      if (metric_requests != 0) {
         std::cerr << "FAIL: " << metric_requests
                   << " HTTP/1.1 requests counted during a WebSocket or HTTP/2 run\n";
         ok = false;
      }
   } else if (metric_requests < served) {
      std::cerr << "FAIL: server counted " << metric_requests << " requests, client saw " << served
                << "\n";
      ok = false;
   }

   if (options.churn_ && accepted <= opened) {
      std::cerr << "FAIL: churn run accepted " << accepted << " connections for " << opened
                << " clients; no connection was re-established\n";
      ok = false;
   }

   // 3. Memory stabilised. The allowance after warm-up is a fixed base plus a per-second rate, so
   //    a longer run gets a proportionally larger budget instead of a single ceiling that is strict
   //    for a short run and loose for a long one: 4 MiB covers allocator noise, and 24 KiB/s is
   //    the slowest growth a genuine leak is allowed to cause without failing. Growth before the
   //    warm sample is the connection buffers themselves, which is why it waits for the fleet.
#if defined(JSPRONET_LOAD_ASAN)
   // AddressSanitizer keeps freed allocations in its quarantine, so resident growth after warm-up
   // measures the sanitizer allocator, not a leak. LeakSanitizer at exit and the descriptor and
   // shutdown assertions below still apply to a sanitized run.
   static_cast<void>(steady_seconds);
#else
   auto const memory_budget =
     (4u << 20) + static_cast<std::size_t>(std::max<std::int64_t>(steady_seconds, 0)) * (24u << 10);
#endif
   if (warm_mem == 0) {
      std::cerr << "FAIL: the fleet never reached steady state; nothing was measured\n";
      if (shed != 0) {
         std::cerr
           << "      " << shed
           << " connections were shed (answered 503 and closed), so the fleet never reached "
           << opened << " live: raise policy_.max_per_peer_ or max_connections_\n";
      }
      ok = false;
   }
#if !defined(JSPRONET_LOAD_ASAN)
   else if (during > warm_mem + memory_budget) {
      std::cerr << "FAIL: resident memory grew " << mib(during - warm_mem) << " MiB over "
                << steady_seconds << "s after warm-up (budget " << mib(memory_budget) << " MiB)\n";
      ok = false;
   }
#endif

   // 4. Descriptors were released. Windows counts *handles*, not file descriptors: threads, the
   //    completion port and its wake mechanisms are all handles, so the baseline taken at start-up
   //    misses what later appears. Allow per-platform slack rather than pretending they are the
   //    same quantity.
#ifdef _WIN32
   auto const slack = static_cast<std::size_t>(40);
#else
   auto const slack = static_cast<std::size_t>(8);
#endif
   if (after_fds > baseline_fds + slack) {
      std::cerr << "FAIL: " << (after_fds - baseline_fds) << " descriptors leaked\n";
      ok = false;
   }

   // 5. Shutdown was clean.
   if (open_after != 0 || remaining != 0) {
      std::cerr << "FAIL: " << remaining << " connections survived Drain()\n";
      ok = false;
   }

   std::cout << (ok ? "\nPASS\n" : "\nFAIL\n");
   return ok ? 0 : 1;
}
