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
 * @file SecurityServerSecure.cpp
 * @brief Target server for the external security suite built on `transport::Secure`.
 *
 * Unlike `security_server`, which hand-configures individual `ServerConfig` fields, this binary
 * goes through `transport::Secure` with the `REVERSE_PROXY` profile so the external probes exercise
 * the hardened policy layer itself: shared-secret admission, origin checks, security headers,
 * request identifiers, session bootstrap, rate limiting and the configured WebSocket limits.
 *
 * Usage: security_server_secure [--port N] [--secret S] [--rps N] [--burst N]
 *        [--tls-cert FILE --tls-key FILE | --pfx FILE --pfx-password P] [--alpn LIST] [--quiet]
 * Prints `listening <port>` on stdout once bound and serves until terminated.
 */

#include <jspronet/server/OpenSslTls.h>
#include <jspronet/server/SchannelTls.h>
#include <jspronet/server/Security.h>
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::uint16_t DEFAULT_PORT              = 18081;
constexpr std::uint32_t DEFAULT_RPS               = 20;
constexpr std::uint32_t DEFAULT_BURST             = 40;
constexpr std::size_t   DEFAULT_BAN_THRESHOLD     = 50;
constexpr std::int64_t  AUTO_BAN_DURATION_SECONDS = 30;
constexpr int           DECIMAL_BASE              = 10;

/** @brief Default shared secret used when no `--secret` argument is supplied. */
std::string const&
DefaultSecret() {
   static std::string const SECRET = "0123456789abcdef-security-target-secret";
   return SECRET;
}

/** @brief In-memory web assets served by the hardened target. */
std::map<std::string, std::string, std::less<>> const&
Resources() {
   static std::map<std::string, std::string, std::less<>> const ASSETS = {
     {"index.html",
      "<!doctype html><html><head><title>JSProNet hardened target</title></head>"
      "<body><h1>ok</h1></body></html>\n"},
   };
   return ASSETS;
}

struct ServerArguments {
   std::uint16_t port_{DEFAULT_PORT};
   std::string   secret_{DefaultSecret()};
   bool          quiet_{false};
   std::uint32_t requests_per_second_{DEFAULT_RPS};
   std::uint32_t request_burst_{DEFAULT_BURST};
   std::string   tls_cert_{};
   std::string   tls_key_{};
   std::string   pfx_file_{};
   std::string   pfx_password_{};
   std::string   alpn_{"http/1.1"};
   std::size_t   auto_ban_threshold_{DEFAULT_BAN_THRESHOLD};
};

/** @brief Command-line argument at @p index, which the caller bounds-checks through @p args. */
char*
ArgAt(std::span<char*> args, std::size_t index) {
   return args.subspan(index).front();
}

bool
Parse(std::span<char*> args, ServerArguments& arguments) {
   for (std::size_t i = 1; i < args.size(); ++i) {
      auto const flag = std::string_view{ArgAt(args, i)};
      if (flag == "--port" && i + 1 < args.size()) {
         arguments.port_ =
           static_cast<std::uint16_t>(std::strtoul(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--secret" && i + 1 < args.size()) {
         arguments.secret_ = ArgAt(args, ++i);
      } else if (flag == "--rps" && i + 1 < args.size()) {
         arguments.requests_per_second_ =
           static_cast<std::uint32_t>(std::strtoul(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--burst" && i + 1 < args.size()) {
         arguments.request_burst_ =
           static_cast<std::uint32_t>(std::strtoul(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--tls-cert" && i + 1 < args.size()) {
         arguments.tls_cert_ = ArgAt(args, ++i);
      } else if (flag == "--tls-key" && i + 1 < args.size()) {
         arguments.tls_key_ = ArgAt(args, ++i);
      } else if (flag == "--pfx" && i + 1 < args.size()) {
         arguments.pfx_file_ = ArgAt(args, ++i);
      } else if (flag == "--pfx-password" && i + 1 < args.size()) {
         arguments.pfx_password_ = ArgAt(args, ++i);
      } else if (flag == "--alpn" && i + 1 < args.size()) {
         arguments.alpn_ = ArgAt(args, ++i);
      } else if (flag == "--ban-threshold" && i + 1 < args.size()) {
         arguments.auto_ban_threshold_ =
           static_cast<std::size_t>(std::strtoull(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--quiet") {
         arguments.quiet_ = true;
      } else {
         std::cerr
           << "usage: security_server_secure [--port N] [--secret S] [--rps N] [--burst N] "
              "[--tls-cert FILE --tls-key FILE | --pfx FILE --pfx-password P] [--alpn LIST] "
              "[--quiet]\n";
         return false;
      }
   }

   return true;
}

std::vector<std::string>
SplitAlpn(std::string const& list) {
   std::vector<std::string> result{};
   auto                     remaining = std::string_view{list};
   while (!remaining.empty()) {
      auto const comma = remaining.find(',');
      result.emplace_back(remaining.substr(0, comma));

      if (comma == std::string_view::npos) {
         break;
      }

      remaining.remove_prefix(comma + 1);
   }

   return result;
}

}  // namespace

/** @brief Run the hardened security target; exceptions are contained by `main`. */
int
Run(std::span<char*> args) {
   ServerArguments arguments{};
   if (!Parse(args, arguments)) {
      return 2;
   }

   transport::ServerConfig config{};
   // The shared secret is handed over before the listener is created; allowed_hosts_ carries
   // the authorities this target answers to.
   transport::SecurityOptions options{};
   options.port_                = arguments.port_;
   options.allowed_hosts_       = {"localhost", "127.0.0.1"};
   options.shared_secret_       = arguments.secret_;
   options.auto_ban_threshold_  = arguments.auto_ban_threshold_;
   options.auto_ban_duration_   = std::chrono::seconds{AUTO_BAN_DURATION_SECONDS};
   options.requests_per_second_ = arguments.requests_per_second_;
   options.request_burst_       = arguments.request_burst_;

   auto const alpn = SplitAlpn(arguments.alpn_);

   if (!arguments.tls_cert_.empty() && !arguments.tls_key_.empty()) {
      // The TLS edition speaks the hardened DIRECT profile with the OpenSSL engine.
      options.exposure_ = transport::Exposure::DIRECT;
      options.port_     = arguments.port_;
      options.tls_      = transport::MakeOpenSslTlsEngine(
        transport::OpenSslServerConfig{
          .certificate_chain_file_ = arguments.tls_cert_,
          .private_key_file_       = arguments.tls_key_,
          .min_version_            = "1.2",
          .alpn_protocols_         = alpn,
        }
      );
   } else if (!arguments.pfx_file_.empty()) {
      options.exposure_ = transport::Exposure::DIRECT;
      options.port_     = arguments.port_;
      options.tls_      = transport::MakeSchannelTlsEngine(
        transport::SchannelServerConfig{
          .pfx_file_       = arguments.pfx_file_,
          .pfx_password_   = arguments.pfx_password_,
          .min_protocol_   = "1.2",
          .max_protocol_   = "1.3",
          .alpn_protocols_ = alpn,
        }
      );
   } else {
      options.exposure_ = transport::Exposure::REVERSE_PROXY;
      options.port_     = arguments.port_;
   }

   std::shared_ptr<transport::SecurityPolicy> policy{};
   try {
      policy = transport::Secure(config, options);
   } catch (std::exception const& e) {
      std::cerr << "security_server_secure: " << e.what() << std::endl;
      return 1;
   }

   auto server = transport::Server::Create(config);

   server->OnRequest([](transport::Server::Request const& request) -> transport::HttpResponse {
      auto const target = std::string{request.Target()};
      if (target == "/health" || target.starts_with("/health?")) {
         return transport::HttpResponse::Json(transport::Status::OK, R"({"status":"ok"})");
      }

      if (target == "/api/data" || target.starts_with("/api/data?")) {
         return transport::HttpResponse::Json(transport::Status::OK, R"({"items":[1,2,3,4,5]})");
      }

      auto const resource = Resources().find("index.html");
      return transport::HttpResponse::With(
        transport::Status::OK, resource->second, "text/html; charset=utf-8"
      );
   });

   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        auto body =
          [raw = request.Raw(), socket, limits = request.ConfiguredLimits()]() -> Promise<void> {
           auto stream = co_await transport::WebSocketStream::Accept(socket, raw, limits);
           while (auto message = co_await stream->Read()) {
              if (stream->LastMessageWasBinary()) {
                 co_await stream->WriteBinary(*message);
              } else {
                 co_await stream->WriteText(*message);
              }
           }
        };

        return Promise<void>{std::move(body)};
     }
   );

   auto const bound = server->Port();
   if (bound == 0) {
      std::cerr << "server did not bind\n";
      return 1;
   }

   std::cout << "listening " << bound << std::endl;

   if (!arguments.quiet_) {
      std::cerr << "security_server_secure: port=" << bound
                << " exposure=" << transport::ExposureName(policy->GetExposure())
                << " tls=" << (policy->IsTls() ? "on" : "off")
                << " ws_message_bytes=" << config.limits_.ws_message_bytes_
                << " secrets=" << policy->ActiveSecretCount() << '\n';
   }

   auto running = server->Run();
   running.WaitDone();
   return 0;
}

int
main(int argc, char** argv) {
   try {
      return Run(std::span{argv, static_cast<std::size_t>(argc)});
   } catch (std::exception const& error) {
      // `fputs` cannot throw where a stream insertion could allocate, keeping the handler itself
      // exception-free.
      static_cast<void>(std::fputs("security_server_secure: fatal error: ", stderr));
      static_cast<void>(std::fputs(error.what(), stderr));
      static_cast<void>(std::fputc('\n', stderr));
      return 1;
   } catch (...) {
      static_cast<void>(std::fputs("security_server_secure: fatal error\n", stderr));
      return 1;
   }
}
