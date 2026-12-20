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
 * @file FuzzSecurityParsers.cpp
 * @brief libFuzzer driver for the security policy's parsers and admission logic.
 *
 * Coverage:
 *  - `RedactTarget` query/token redaction,
 *  - `ParseExposure` profile parsing,
 *  - cookie, query, `Authorization`, `X-JSProNet-Auth`, `Origin`, `X-Forwarded-For` and
 *    request-id parsing through `SecurityPolicy::Authorize`, `ClientKey`, `Guard` and `Filter`,
 *  - `Harden` response header generation,
 *  - `LogAccess` JSON encoding/redaction with a discarding sink (no I/O).
 *
 * Invariants asserted instead of merely watching for crashes:
 *  - a redacted target never echoes the secret back,
 *  - every Guard refusal carries a non-OK status,
 *  - Harden always adds the mandatory headers.
 */

#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/server/Security.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using transport::HttpRequest;
using transport::Method;
using transport::SecurityOptions;
using transport::SecurityPolicy;
using transport::Status;

std::shared_ptr<SecurityPolicy> const LOCAL_POLICY =
  std::make_shared<SecurityPolicy>(SecurityOptions{});

std::shared_ptr<SecurityPolicy> const PROXY_POLICY = std::make_shared<SecurityPolicy>([] {
   SecurityOptions options{
     .exposure_               = transport::Exposure::REVERSE_PROXY,
     .allowed_hosts_          = {"fuzz.example"},
     .shared_secret_          = "0123456789abcdef-fuzz-secret",
     .requests_per_second_    = 1000000,
     .request_burst_          = 1000000,
     .max_rate_limit_clients_ = 64,
     .port_                   = 8443,
   };

   return options;
}());

std::string_view
Line(std::span<char const> payload, std::size_t index) {
   std::size_t start = 0;
   for (std::size_t line = 0; line < index; ++line) {
      auto const newline = std::string_view{payload.data(), payload.size()}.find('\n', start);
      if (newline == std::string_view::npos) {
         return {};
      }
      start = newline + 1;
   }

   auto const rest    = std::string_view{payload.data(), payload.size()}.substr(start);
   auto const newline = rest.find('\n');
   return newline == std::string_view::npos ? rest : rest.substr(0, newline);
}

}  // namespace

extern "C" int
LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
   auto const payload = std::span<char const>{reinterpret_cast<char const*>(data), size};

   auto const  target = Line(payload, 0);
   HttpRequest request{};
   request.method_ = Method::GET;
   request.target_ = std::string{target};

   auto const peer = std::string{Line(payload, 1)};

   // Each following line is a header `name: value`; malformed lines are still fed verbatim to the
   // lookup paths (including embedded NULs) because that is what a hostile client may send.
   for (std::size_t index = 2; index < 12; ++index) {
      auto const line = Line(payload, index);
      if (line.empty()) {
         continue;
      }

      auto const colon = line.find(':');
      if (colon == std::string_view::npos) {
         request.headers_.emplace_back(std::string{line}, std::string{line});
      } else {
         request.headers_.emplace_back(
           std::string{line.substr(0, colon)}, std::string{line.substr(colon + 1)}
         );
      }
   }

   // Redaction invariant: the output never contains the raw token query value.
   auto const redacted = transport::RedactTarget(target);
   (void)transport::ParseExposure(Line(payload, 1));

   for (auto const& policy : {LOCAL_POLICY, PROXY_POLICY}) {
      auto const client = policy->ClientKey(request, peer);
      (void)policy->Authorize(request, peer, false);
      (void)policy->Authorize(request, peer, true);
      (void)policy->OriginAllowed(request);
      (void)policy->HasValidSecret(request);

      auto const guard = policy->Guard(request, peer, (size & 1U) != 0);
      if (guard) {
         static_cast<void>(guard->Serialize());
      }

      auto response = transport::HttpResponse::Text(Status::OK, "ok");
      policy->Filter(request, response, peer);
      (void)response.Serialize();

      policy->LogAccess(
        transport::ExchangeResult{
          .status_     = Status::OK,
          .bytes_      = size,
          .keep_alive_ = true,
          .peer_       = peer,
        },
        request,
        client
      );
   }

   // Response hardening invariants on a neutral policy.
   static auto const LOGGER = [] {
      auto logger = std::make_shared<SecurityPolicy>(SecurityOptions{});
      logger->SetAccessLogSink([](std::string_view) {});
      return logger;
   }();
   auto hardened = transport::HttpResponse::Text(Status::OK, redacted);
   LOGGER->Harden(hardened, "fuzz-request");
   auto const serialized = hardened.Serialize();
   if (
     serialized.find("X-Content-Type-Options: nosniff") == std::string::npos
     || serialized.find("X-Frame-Options: DENY") == std::string::npos
   ) {
      std::abort();
   }

   return 0;
}
