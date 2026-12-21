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
 * @file websocket_client.cpp
 * @brief Native WebSocket client that dials an echo endpoint and checks every reply.
 *
 * Pairs with the `/ws` endpoint of `rest_api` (which also runs in `reverse-proxy` mode when a
 * credential is supplied). `ws://` needs no TLS engine; `wss://` uses Schannel on Windows or
 * OpenSSL on Linux when the library was built with TLS support.
 *
 * Usage: websocket_client [--url URL] [--token S] [--header "Name: Value"]... [--messages N]
 *                         [--ca-file FILE]
 *   --url URL        endpoint to dial (default ws://127.0.0.1:8080/ws)
 *   --token S        adds `Authorization: Bearer S` (backend shared secret)
 *   --header H       extra handshake header, repeatable (for example `Origin: ...`)
 *   --messages N     number of messages to send and check (default 3)
 *   --ca-file FILE   trusted CA bundle for wss:// (empty uses the system trust store)
 *
 * Prints `sent:`/`recv:` lines for each echoed message; diagnostics go to stderr.
 * Exit codes: 0 success, 1 connection/protocol/TLS error, 2 bad command line.
 */

#include <jspronet/client/Url.h>
#include <jspronet/client/WebSocketClient.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/websocket/WebSocketStream.h>

#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL
#   include <jspronet/client/SchannelClientTls.h>
#elif defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
#   include <jspronet/client/OpenSslClientTls.h>
#endif

#include <promise/Pool.h>
#include <promise/promise.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

constexpr std::string_view          DEFAULT_URL      = "ws://127.0.0.1:8080/ws";
constexpr std::uint32_t             DEFAULT_MESSAGES = 3;
constexpr int                       DECIMAL_BASE     = 10;
constexpr char                      HEADER_SEPARATOR = ':';
constexpr std::size_t               POOL_THREADS     = 2;
constexpr std::chrono::milliseconds POLL_INTERVAL{1};
constexpr std::chrono::milliseconds AWAIT_TIMEOUT{10'000};
constexpr std::chrono::milliseconds CONNECT_TIMEOUT{3'000};

struct Arguments {
   std::string                                      url_{DEFAULT_URL};
   std::vector<std::pair<std::string, std::string>> headers_{};
   std::string                                      ca_file_{};
   std::uint32_t                                    messages_{DEFAULT_MESSAGES};
};

/** @brief Command-line argument at @p index, which the caller bounds-checks through @p args. */
char*
ArgAt(std::span<char*> args, std::size_t index) {
   return args.subspan(index).front();
}

void
PrintUsage() {
   std::cerr
     << "usage: websocket_client [--url URL] [--token S] [--header \"Name: Value\"]...\n"
        "                        [--messages N] [--ca-file FILE]\n"
        "  --url URL        endpoint to dial (default ws://127.0.0.1:8080/ws)\n"
        "  --token S        send `Authorization: Bearer S` (shared secret of a proxy profile)\n"
        "  --header H       extra handshake header, repeatable (for example `Origin: ...`)\n"
        "  --messages N     number of messages to send and check (default 3)\n"
        "  --ca-file FILE   trusted CA bundle for wss:// (empty uses the system trust store)\n";
}

/** @brief Split `Name: Value` into a handshake header; returns false when malformed. */
bool
AddHeader(std::string_view text, std::vector<std::pair<std::string, std::string>>& headers) {
   auto const separator = text.find(HEADER_SEPARATOR);
   if (separator == std::string_view::npos || separator == 0) {
      return false;
   }

   auto value = text.substr(separator + 1);
   while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
      value.remove_prefix(1);
   }

   headers.emplace_back(std::string{text.substr(0, separator)}, std::string{value});
   return true;
}

bool
Parse(std::span<char*> args, Arguments& arguments) {
   for (std::size_t i = 1; i < args.size(); ++i) {
      auto const flag = std::string_view{ArgAt(args, i)};
      if (flag == "--url" && i + 1 < args.size()) {
         arguments.url_ = ArgAt(args, ++i);
      } else if (flag == "--token" && i + 1 < args.size()) {
         arguments.headers_.emplace_back(
           "Authorization", std::string{"Bearer "} + ArgAt(args, ++i)
         );
      } else if (flag == "--header" && i + 1 < args.size()) {
         if (!AddHeader(ArgAt(args, ++i), arguments.headers_)) {
            std::cerr << "websocket_client: --header expects 'Name: Value'\n";
            return false;
         }
      } else if (flag == "--messages" && i + 1 < args.size()) {
         arguments.messages_ =
           static_cast<std::uint32_t>(std::strtoul(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--ca-file" && i + 1 < args.size()) {
         arguments.ca_file_ = ArgAt(args, ++i);
      } else {
         PrintUsage();
         return false;
      }
   }

   return true;
}

/** @brief Build the client TLS engine available in this build. */
[[nodiscard]] std::shared_ptr<transport::IClientTlsEngine>
MakeClientTlsEngine(std::string const& ca_file) {
#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL
   // Empty ca_file_ makes Schannel verify against the Windows system trust store.
   return transport::MakeSchannelClientTlsEngine(
     transport::SchannelClientConfig{.ca_file_ = ca_file}
   );
#elif defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
   // Empty ca_file_ makes OpenSSL verify against the system trust store.
   return transport::MakeOpenSslClientTlsEngine(
     transport::OpenSslClientConfig{.ca_file_ = ca_file}
   );
#else
   if (!ca_file.empty()) {
      throw std::runtime_error("--ca-file requires a build with a client TLS backend");
   }
   throw std::runtime_error(
     "wss:// requires a client TLS backend (Schannel on Windows, OpenSSL on Linux)"
   );
#endif
}

/**
 * @brief Block until @p promise settles and return its value.
 *
 * Library calls return promises; the client below drives them one at a time from the main
 * thread. A real application would chain `Then`/`Catch` or co_await them from a coroutine; this
 * polling loop keeps the example synchronous and readable.
 */
template <typename T>
[[nodiscard]] T
Await(Promise<T>& promise, std::string_view what) {
   using Clock = std::chrono::steady_clock;

   auto const deadline = Clock::now() + AWAIT_TIMEOUT;
   while (!promise.Done() && Clock::now() < deadline) {
      std::this_thread::sleep_for(POLL_INTERVAL);
   }
   if (!promise.Done()) {
      throw std::runtime_error("timed out waiting for " + std::string{what});
   }
   if (promise.Rejected()) {
      std::rethrow_exception(promise.Exception());
   }
   if constexpr (std::is_void_v<T>) {
      return;
   } else {
      return promise.Value();
   }
}

[[nodiscard]] int
Exchange(Arguments const& arguments) {
   auto const url = transport::Url::Parse(arguments.url_);

   transport::WebSocketClientOptions options{};
   options.headers_         = arguments.headers_;
   options.connect_timeout_ = CONNECT_TIMEOUT;
   if (url.Secure()) {
      options.tls_ = MakeClientTlsEngine(arguments.ca_file_);
   }

   // The readiness poller owns a small thread pool; the stream may only be stopped and released
   // while both are alive, so the declaration order here matters.
   Pool<true, POOL_THREADS>   pool{"jspronet_example_websocket_client"};
   transport::SocketReadiness readiness{pool};

   auto connecting = transport::WebSocketClient::Connect(readiness, url, std::move(options));
   auto stream     = Await(connecting, "WebSocket handshake");

   std::cout << "connected to " << url.String() << '\n';

   for (std::uint32_t index = 0; index < arguments.messages_; ++index) {
      auto const message = "hello from jspronet #" + std::to_string(index + 1);

      auto writing = stream->WriteText(message);
      Await(writing, "write");
      std::cout << "sent: " << message << '\n';

      auto       reading = stream->Read();
      auto const reply   = Await(reading, "reply");
      if (!reply) {
         std::cerr << "websocket_client: server closed the connection before replying\n";
         stream->Stop();
         return 1;
      }
      if (stream->LastMessageWasBinary() || *reply != message) {
         std::cerr << "websocket_client: unexpected reply from /ws\n";
         stream->Stop();
         return 1;
      }
      std::cout << "recv: " << *reply << '\n';
   }

   stream->Stop();
   stream.reset();
   std::cout << "done: " << arguments.messages_ << " message(s) echoed\n";
   return 0;
}

}  // namespace

/** @brief Run the WebSocket client; exceptions are contained by `main`. */
int
Run(std::span<char*> args) {
   Arguments arguments{};
   if (!Parse(args, arguments)) {
      return 2;
   }

   try {
      return Exchange(arguments);
   } catch (transport::TransportError const& error) {
      std::cerr << "websocket_client: " << error.Describe() << '\n';
      return 1;
   } catch (std::exception const& error) {
      std::cerr << "websocket_client: " << error.what() << '\n';
      return 1;
   }
}

int
main(int argc, char** argv) {
   try {
      return Run(std::span{argv, static_cast<std::size_t>(argc)});
   } catch (std::exception const& error) {
      // `fputs` cannot throw where a stream insertion could allocate, keeping the handler itself
      // exception-free.
      static_cast<void>(std::fputs("websocket_client: fatal error: ", stderr));
      static_cast<void>(std::fputs(error.what(), stderr));
      static_cast<void>(std::fputc('\n', stderr));
      return 1;
   } catch (...) {
      static_cast<void>(std::fputs("websocket_client: fatal error\n", stderr));
      return 1;
   }
}
