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

#include "ServerInternal.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#endif

namespace transport::detail {
namespace {

constexpr std::size_t MAX_PORT_DIGITS = 5;
constexpr std::size_t PROXY_V1_FIELDS = 5;

std::vector<std::string_view>
SplitSpaces(std::string_view text) {
   std::vector<std::string_view> fields{};
   auto                          remaining = text;
   while (!remaining.empty()) {
      auto const separator = remaining.find(' ');
      auto const field     = remaining.substr(0, separator);

      if (!field.empty()) {
         fields.push_back(field);
      }

      if (separator == std::string_view::npos) {
         break;
      }

      remaining.remove_prefix(separator + 1);
   }

   return fields;
}

bool
IsDecimalPort(std::string_view text) {
   if (text.empty() || text.size() > MAX_PORT_DIGITS) {
      return false;
   }

   return std::ranges::all_of(text, [](char c) {
      return c >= '0' && c <= '9';
   });
}

bool
ParsesAddressFamily(std::string_view text, bool ipv6) {
   std::string const value{text};
   if (ipv6) {
      in6_addr v6{};
      return inet_pton(AF_INET6, value.c_str(), &v6) == 1;
   }

   in_addr v4{};
   return inet_pton(AF_INET, value.c_str(), &v4) == 1;
}

}  // namespace

bool
PeerGone(ErrorCode code) noexcept {
   switch (code) {
      case ErrorCode::TIMEOUT:
      case ErrorCode::CANCELLED:
      case ErrorCode::STOPPED:
      case ErrorCode::END_OF_STREAM:
         return true;

      default:
         return false;
   }
}

std::string
HostPart(std::string_view authority) {
   // `[::1]:8080` keeps its brackets, so an IPv6 literal is compared as written.
   if (!authority.empty() && authority.front() == '[') {
      auto const close = authority.find(']');

      if (close == std::string_view::npos) {
         authority = {};
      } else {
         authority = authority.substr(0, close + 1);
      }
   } else if (auto const colon = authority.rfind(':'); colon != std::string_view::npos) {
      authority = authority.substr(0, colon);
   }

   std::string lowered{authority};
   std::ranges::transform(lowered, lowered.begin(), [](char character) {
      return static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
   });
   return lowered;
}

std::string_view
HostOf(HttpRequest const& request) noexcept {
   for (auto const& [name, value] : request.headers_) {
      if (EqualsAsciiNoCase(name, HeaderName(Header::HOST))) {
         return value;
      }
   }
   return {};
}

bool
PreHttp11(HttpRequest const& request) noexcept {
   return request.major_ < 1 || (request.major_ == 1 && request.minor_ < 1);
}

std::size_t
CountHostHeaders(HttpRequest const& request) noexcept {
   auto hosts = std::size_t{0};
   for (auto const& [name, value] : request.headers_) {
      if (!EqualsAsciiNoCase(name, HeaderName(Header::HOST))) {
         continue;
      }

      ++hosts;
      if (value.empty()) {
         return 2;  // an empty Host is as unusable as a missing one
      }
   }

   return hosts;
}

bool
HostAllowed(HttpRequest const& request, std::vector<std::string> const& allowed) {
   auto const host = HostPart(HostOf(request));
   return std::ranges::any_of(allowed, [&host](std::string const& candidate) {
      return HostPart(candidate) == host;
   });
}

void
ValidateHost(HttpRequest const& request, std::vector<std::string> const& allowed) noexcept(false) {
   if (PreHttp11(request)) {
      return;
   }

   auto const hosts = CountHostHeaders(request);
   if (hosts != 1) {
      throw TransportError{
        ErrorCode::INVALID_HTTP,
        hosts == 0 ? "Request is missing its Host header" : "Request carries an invalid Host header"
      };
   }

   if (allowed.empty() || HostAllowed(request, allowed)) {
      return;
   }

   // 421 rather than 400: the message is well formed, it is addressed to a name this server does
   // not answer for - which is exactly what Misdirected Request means.
   throw TransportError{
     ErrorCode::INVALID_HTTP, "Request is addressed to an authority this server does not serve"
   };
}

bool
AcceptsAnyOrigin(std::vector<std::string> const& origins) noexcept {
   return std::ranges::any_of(origins, [](std::string const& candidate) {
      return candidate == "*";
   });
}

std::string_view
OriginOf(HttpRequest const& request) noexcept {
   for (auto const& [name, value] : request.headers_) {
      if (EqualsAsciiNoCase(name, HeaderName(Header::ORIGIN))) {
         return value;
      }
   }

   return {};
}

bool
OriginListed(std::string_view origin, std::vector<std::string> const& origins) noexcept {
   return std::ranges::any_of(origins, [origin](std::string const& candidate) {
      return EqualsAsciiNoCase(candidate, origin);
   });
}

bool
OriginHostAllowed(std::string_view origin, std::vector<std::string> const& hosts) {
   auto const scheme_end = origin.find("://");
   auto const host_part =
     scheme_end == std::string_view::npos ? origin : origin.substr(scheme_end + 3);
   auto const host = HostPart(host_part);

   return std::ranges::any_of(hosts, [&host](std::string const& candidate) {
      return HostPart(candidate) == host;
   });
}

void
ValidateOrigin(HttpRequest const& request, ServerConfig const& config) noexcept(false) {
   if (!config.require_same_origin_ || AcceptsAnyOrigin(config.allowed_origins_)) {
      return;
   }

   auto const origin = OriginOf(request);
   if (origin.empty()) {
      // A browser always sends one on a WebSocket handshake, so its absence means a non-browser
      // client: exactly the case a relayed control socket should not accept by default.
      throw TransportError{
        ErrorCode::INVALID_HTTP,
        "WebSocket upgrade has no Origin; set ServerConfig::require_same_origin_ to false to allow "
        "non-browser clients"
      };
   }

   if (OriginListed(origin, config.allowed_origins_)) {
      return;
   }

   // Only when there is no explicit origin list is the authority list consulted as the implicit
   // same-origin set.
   if (config.allowed_origins_.empty() && OriginHostAllowed(origin, config.allowed_hosts_)) {
      return;
   }

   throw TransportError{
     ErrorCode::INVALID_HTTP,
     "WebSocket upgrade refused: Origin '" + std::string{origin} + "' is not allowed"
   };
}

bool
ParseProxyProtocolV1(std::string_view line, std::string& source) {
   constexpr std::string_view PREFIX{"PROXY "};
   if (!line.starts_with(PREFIX)) {
      return false;
   }

   auto const rest     = line.substr(PREFIX.size());
   auto const protocol = rest.substr(0, rest.find(' '));
   if (protocol == "UNKNOWN") {
      return true;
   }

   bool const is_v6 = protocol == "TCP6";
   if (protocol != "TCP4" && !is_v6) {
      return false;
   }

   auto const fields = SplitSpaces(rest);
   if (fields.size() != PROXY_V1_FIELDS) {
      return false;
   }

   if (!IsDecimalPort(fields.at(3)) || !IsDecimalPort(fields.at(4))) {
      return false;
   }

   if (!ParsesAddressFamily(fields.at(1), is_v6)) {
      return false;
   }

   source = std::string{fields.at(1)};
   return true;
}

std::string_view
WrittenSlice(std::string const& serialized, bool head) noexcept {
   if (!head) {
      return serialized;
   }

   auto const header_end = serialized.find("\r\n\r\n");
   auto const head_bytes = header_end == std::string::npos ? serialized.size() : header_end + 4;
   return std::string_view{serialized}.substr(0, head_bytes);
}

void
ReportExchange(
  AccessLog const&   log,
  HttpRequest const& request,
  Status             status,
  std::size_t        bytes,
  bool               keep_alive,
  std::string_view   peer
) noexcept {
   if (!log) {
      return;
   }

   try {
      log(
        ExchangeResult{
          .status_     = status,
          .bytes_      = bytes,
          .keep_alive_ = keep_alive,
          .peer_       = std::string{peer},
        },
        request
      );
   } catch (...) {
      // A logging hook must never break the response it is logging.
      static_cast<void>(0);
   }
}

}  // namespace transport::detail
