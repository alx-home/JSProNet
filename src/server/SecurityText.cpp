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

#include "SecurityDetail.h"

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>

namespace transport::detail {
namespace {

constexpr std::size_t      MAX_IP_LITERAL_LENGTH   = 64;
constexpr std::size_t      MAX_TOKEN_NAME_LENGTH   = 64;
constexpr int              HEX_LETTER_OFFSET       = 10;
constexpr std::size_t      IPV4_BYTES              = 4;
constexpr std::size_t      IPV6_BYTES              = 16;
constexpr std::size_t      IPV6_PREFIX_BYTES       = 8;
constexpr std::size_t      IPV4_MAPPED_OFFSET      = 12;
constexpr unsigned char    JSON_CONTROL_LIMIT      = 0x20;
constexpr unsigned char    ASCII_SPACE             = 0x20;
constexpr unsigned char    ASCII_DELETE            = 0x7f;
constexpr unsigned char    HEX_NIBBLE_MASK         = 0x0f;
constexpr unsigned         HEX_NIBBLE_BITS         = 4;
constexpr std::size_t      JSON_ESCAPE_EXTRA_BYTES = 8;
constexpr unsigned         OCTET_SHIFT_BITS        = 24;
constexpr unsigned         IPV4_LOOPBACK_FIRST     = 127;
constexpr unsigned         PORT_DECIMAL_BASE       = 10;
constexpr unsigned         MAX_PORT_NUMBER         = 65535;
constexpr std::string_view FORBIDDEN_HOST_CHARACTERS{"/\\@?#[]:"};

int
HexDigit(char character) noexcept {
   if (character >= '0' && character <= '9') {
      return character - '0';
   }

   if (character >= 'a' && character <= 'f') {
      return character - 'a' + HEX_LETTER_OFFSET;
   }

   if (character >= 'A' && character <= 'F') {
      return character - 'A' + HEX_LETTER_OFFSET;
   }

   return -1;
}

}  // namespace

bool
AsciiIEquals(std::string_view left, std::string_view right) noexcept {
   if (left.size() != right.size()) {
      return false;
   }

   for (std::size_t i = 0; i < left.size(); ++i) {
      auto const l = static_cast<unsigned char>(left.at(i));
      auto const r = static_cast<unsigned char>(right.at(i));

      if (std::tolower(l) != std::tolower(r)) {
         return false;
      }
   }

   return true;
}

std::string_view
Trim(std::string_view text) noexcept {
   while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())) != 0) {
      text.remove_prefix(1);
   }

   while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())) != 0) {
      text.remove_suffix(1);
   }

   return text;
}

std::optional<std::string>
PercentDecoded(std::string_view text) {
   std::string decoded{};
   decoded.reserve(text.size());

   for (std::size_t i = 0; i < text.size(); ++i) {
      auto const character = text.at(i);
      if (character == '%' && i + 2 < text.size()) {
         auto const high = HexDigit(text.at(i + 1));
         auto const low  = HexDigit(text.at(i + 2));

         if (high >= 0 && low >= 0) {
            decoded.push_back(static_cast<char>((high << 4) | low));
            i += 2;
            continue;
         }
      }

      decoded.push_back(character == '+' ? ' ' : character);
   }

   return decoded;
}

std::optional<std::string>
QueryValue(std::string_view target, std::string_view wanted) {
   auto const question = target.find('?');
   if (question == std::string_view::npos) {
      return std::nullopt;
   }

   auto query = target.substr(question + 1);
   if (auto const fragment = query.find('#'); fragment != std::string_view::npos) {
      query = query.substr(0, fragment);
   }

   while (!query.empty()) {
      auto const separator = query.find('&');
      auto const pair      = query.substr(0, separator);
      auto const equal     = pair.find('=');
      auto const key       = pair.substr(0, equal);

      if (auto const decoded = PercentDecoded(key); decoded && AsciiIEquals(*decoded, wanted)) {
         if (equal == std::string_view::npos) {
            return std::string{};
         }

         return PercentDecoded(pair.substr(equal + 1)).value_or(std::string{});
      }

      if (separator == std::string_view::npos) {
         break;
      }

      query.remove_prefix(separator + 1);
   }

   return std::nullopt;
}

std::optional<std::string>
CookieValue(HttpRequest const& request, std::string_view wanted) {
   for (auto const& [field, value] : request.headers_) {
      if (!AsciiIEquals(field, "Cookie")) {
         continue;
      }

      auto text = std::string_view{value};
      while (!text.empty()) {
         auto const separator = text.find(';');
         auto const part      = text.substr(0, separator);
         auto const equal     = part.find('=');

         if (equal != std::string_view::npos) {
            auto const key        = Trim(part.substr(0, equal));
            auto const value_part = Trim(part.substr(equal + 1));

            if (key == wanted) {
               return std::string{value_part};
            }
         }

         if (separator == std::string_view::npos) {
            break;
         }

         text.remove_prefix(separator + 1);
      }
   }

   return std::nullopt;
}

std::optional<std::string_view>
BearerToken(HttpRequest const& request) noexcept {
   auto const header = request.Get("Authorization");
   if (!header) {
      return std::nullopt;
   }

   constexpr std::string_view PREFIX{"Bearer "};
   if (header->size() <= PREFIX.size() || !AsciiIEquals(header->substr(0, PREFIX.size()), PREFIX)) {
      return std::nullopt;
   }

   return Trim(header->substr(PREFIX.size()));
}

bool
IsLoopbackBind(std::string_view address) noexcept {
   return address == "127.0.0.1" || address == "::1";
}

bool
IsLoopbackOrigin(std::string_view origin) noexcept {
   auto const scheme_end = origin.find("://");
   if (scheme_end == std::string_view::npos) {
      return false;
   }

   auto const scheme = origin.substr(0, scheme_end);
   if (!AsciiIEquals(scheme, "http") && !AsciiIEquals(scheme, "https")) {
      return false;
   }

   auto authority = origin.substr(scheme_end + 3);
   if (auto const slash = authority.find('/'); slash != std::string_view::npos) {
      authority = authority.substr(0, slash);
   }

   if (authority.empty()) {
      return false;
   }

   if (authority.front() == '[') {
      auto const close = authority.find(']');
      if (close == std::string_view::npos) {
         return false;
      }

      return AsciiIEquals(authority.substr(1, close - 1), "::1");
   }

   auto const colon = authority.find(':');
   auto const host  = colon == std::string_view::npos ? authority : authority.substr(0, colon);
   return AsciiIEquals(host, "localhost") || AsciiIEquals(host, "127.0.0.1");
}

bool
IsIpLiteral(std::string_view candidate) noexcept {
   if (candidate.empty() || candidate.size() > MAX_IP_LITERAL_LENGTH) {
      return false;
   }

   std::array<char, MAX_IP_LITERAL_LENGTH + 1> text{};
   std::memcpy(text.data(), candidate.data(), candidate.size());

   in_addr v4{};
   if (inet_pton(AF_INET, text.data(), &v4) == 1) {
      return true;
   }

   in6_addr v6{};
   return inet_pton(AF_INET6, text.data(), &v6) == 1;
}

bool
IsLoopbackPeer(std::string_view peer) noexcept {
   if (peer.empty() || peer.size() > MAX_IP_LITERAL_LENGTH) {
      return false;
   }

   std::array<char, MAX_IP_LITERAL_LENGTH + 1> text{};
   std::memcpy(text.data(), peer.data(), peer.size());

   in_addr v4{};
   if (inet_pton(AF_INET, text.data(), &v4) != 1) {
      return false;
   }

   return (ntohl(v4.s_addr) >> OCTET_SHIFT_BITS) == IPV4_LOOPBACK_FIRST;
}

bool
IsLoopbackPeerText(std::string_view peer) noexcept {
   peer = Trim(peer);
   if (auto const scope = peer.find('%'); scope != std::string_view::npos) {
      peer = peer.substr(0, scope);
   }

   if (peer.empty() || peer.size() > MAX_IP_LITERAL_LENGTH) {
      return false;
   }

   if (IsLoopbackPeer(peer)) {
      return true;
   }

   std::array<char, MAX_IP_LITERAL_LENGTH + 1> text{};
   std::memcpy(text.data(), peer.data(), peer.size());

   in6_addr v6{};
   if (inet_pton(AF_INET6, text.data(), &v6) != 1) {
      return false;
   }

   std::span<std::uint8_t const> const                   address{v6.s6_addr};
   static constexpr std::array<std::uint8_t, IPV6_BYTES> LOOPBACK{
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
   };
   if (std::ranges::equal(address, LOOPBACK)) {
      return true;
   }

   static constexpr std::array<std::uint8_t, IPV4_MAPPED_OFFSET> MAPPED_PREFIX{
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
   };
   if (!std::ranges::equal(address.first(IPV4_MAPPED_OFFSET), MAPPED_PREFIX)) {
      return false;
   }

   std::array<std::uint8_t, IPV6_BYTES> bytes{};
   std::ranges::copy(address, bytes.begin());
   return bytes.at(IPV4_MAPPED_OFFSET) == IPV4_LOOPBACK_FIRST;
}

bool
AllowsOriginlessUpgrade(SecurityOptions const& options, std::string_view peer) noexcept {
   return options.allow_originless_upgrades_
          && !((options.exposure_ == Exposure::LAN) && !IsLoopbackPeerText(peer));
}

namespace {

using AuthorityParts = std::pair<std::string, std::optional<std::string>>;

bool
AllowedOriginHost(std::string_view host, std::vector<std::string> const& allowed_hosts) {
   for (auto const& candidate : allowed_hosts) {
      auto const allowed = ParseAuthority(candidate);
      if (allowed && allowed->first == host) {
         return true;
      }
   }

   return false;
}

std::optional<std::pair<std::string, std::optional<std::string>>>
ParseCleartextOriginAuthority(std::string_view origin) {
   auto const parts = ParseOriginAuthority(origin);
   if (!parts) {
      return std::nullopt;
   }

   bool const cleartext = AsciiIEquals(origin.substr(0, origin.find("://")), "http");
   if (!cleartext) {
      return std::nullopt;
   }

   return parts;
}

std::optional<std::string>
ParseCanonicalPort(std::string_view port) {
   if (port.empty()) {
      return std::nullopt;
   }

   unsigned value = 0;
   for (auto const character : port) {
      if ((character < '0') || (character > '9')) {
         return std::nullopt;
      }

      auto const digit = static_cast<unsigned>(character - '0');
      if (value > (MAX_PORT_NUMBER - digit) / PORT_DECIMAL_BASE) {
         return std::nullopt;
      }

      value = value * PORT_DECIMAL_BASE + digit;
   }

   if (value == 0) {
      return std::nullopt;
   }

   return std::to_string(value);
}

std::optional<AuthorityParts>
ParseBracketedAuthority(std::string_view authority) {
   auto const close = authority.find(']');
   if (close == std::string_view::npos || close <= 1) {
      return std::nullopt;
   }

   auto const inner = authority.substr(1, close - 1);
   if (inner.find_first_of("[]") != std::string_view::npos) {
      return std::nullopt;
   }

   if (authority.find(']', close + 1) != std::string_view::npos) {
      return std::nullopt;
   }

   auto const normalized = NormalizeAddress(inner);
   if (normalized.find(':') == std::string_view::npos) {
      return std::nullopt;
   }

   auto const rest = authority.substr(close + 1);
   if (rest.empty()) {
      return AuthorityParts{"[" + normalized + "]", std::nullopt};
   }

   if (rest.front() != ':') {
      return std::nullopt;
   }

   auto port = ParseCanonicalPort(rest.substr(1));
   if (!port) {
      return std::nullopt;
   }

   return AuthorityParts{"[" + normalized + "]", std::move(port)};
}

std::optional<AuthorityParts>
ParseUnbracketedAuthority(std::string_view authority) {
   if (authority.find_first_of("[]") != std::string_view::npos) {
      return std::nullopt;
   }

   auto const colon = authority.find(':');
   auto const host  = authority.substr(0, colon);
   if (host.empty()) {
      return std::nullopt;
   }

   std::optional<std::string> port{};
   if (colon != std::string_view::npos) {
      port = ParseCanonicalPort(authority.substr(colon + 1));

      if (!port) {
         return std::nullopt;
      }
   }

   auto const address = NormalizeAddress(host);
   if (!address.empty()) {
      // The unbracketed path splits at the first colon, so an IPv6 literal cannot reach here.
      return AuthorityParts{address, std::move(port)};
   }

   auto normalized = NormalizeHostName(host);
   if (normalized.empty()) {
      return std::nullopt;
   }

   return AuthorityParts{std::move(normalized), std::move(port)};
}

}  // namespace

bool
OriginMatchesHost(HttpRequest const& request, std::vector<std::string> const& allowed_hosts) {
   auto const origin = request.Get("Origin");
   auto const host   = request.Get("Host");
   if (!origin || !host || origin->empty() || host->empty()) {
      return false;
   }

   auto const origin_parts = ParseCleartextOriginAuthority(*origin);
   auto const host_parts   = ParseAuthority(*host);
   if (!origin_parts || !host_parts || origin_parts->first != host_parts->first) {
      return false;
   }

   // The Host header needs no port; both sides default to 80. Browsers include the port in
   // Origin when it is non-default, so compare the effective ports.
   auto const origin_port = origin_parts->second.value_or("80");
   auto const host_port   = host_parts->second.value_or("80");
   if (origin_port != host_port) {
      return false;
   }

   return AllowedOriginHost(host_parts->first, allowed_hosts);
}

std::string
NormalizeHostName(std::string_view host) {
   host = Trim(host);
   while (!host.empty() && host.back() == '.') {
      host.remove_suffix(1);
   }

   if (host.empty()) {
      return {};
   }

   for (char const character : host) {
      auto const c = static_cast<unsigned char>(character);
      if (
        (c <= ASCII_SPACE) || (c == ASCII_DELETE)
        || (FORBIDDEN_HOST_CHARACTERS.find(character) != std::string_view::npos)
      ) {
         return {};
      }
   }

   std::string normalized{host};
   std::ranges::transform(normalized, normalized.begin(), [](char character) {
      return static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
   });
   return normalized;
}

std::string
NormalizeAddress(std::string_view address) {
   auto const trimmed = Trim(address);
   if (trimmed.empty() || trimmed.size() > MAX_IP_LITERAL_LENGTH) {
      return {};
   }

   std::array<char, MAX_IP_LITERAL_LENGTH + 1> text{};
   std::memcpy(text.data(), trimmed.data(), trimmed.size());

   in_addr v4{};
   if (inet_pton(AF_INET, text.data(), &v4) == 1) {
      std::array<char, INET_ADDRSTRLEN> output{};
      if (inet_ntop(AF_INET, &v4, output.data(), output.size()) == nullptr) {
         return {};
      }

      return output.data();
   }

   in6_addr v6{};
   if (inet_pton(AF_INET6, text.data(), &v6) == 1) {
      std::array<char, INET6_ADDRSTRLEN> output{};
      if (inet_ntop(AF_INET6, &v6, output.data(), output.size()) == nullptr) {
         return {};
      }

      return output.data();
   }

   return {};
}

void
SortUnique(std::vector<std::string>& values) {
   std::ranges::sort(values);
   values.erase(std::ranges::unique(values).begin(), values.end());
}

std::optional<std::pair<std::string, std::optional<std::string>>>
ParseAuthority(std::string_view authority) {
   authority = Trim(authority);
   if (authority.empty()) {
      return std::nullopt;
   }

   if (authority.front() == '[') {
      return ParseBracketedAuthority(authority);
   }

   return ParseUnbracketedAuthority(authority);
}

std::optional<std::pair<std::string, std::optional<std::string>>>
ParseOriginAuthority(std::string_view origin) {
   origin                = Trim(origin);
   auto const scheme_end = origin.find("://");
   if (scheme_end == std::string_view::npos) {
      return std::nullopt;
   }

   auto const scheme = origin.substr(0, scheme_end);
   if (!AsciiIEquals(scheme, "http") && !AsciiIEquals(scheme, "https")) {
      return std::nullopt;
   }

   auto const authority = origin.substr(scheme_end + 3);
   if (authority.find_first_of("/?#") != std::string_view::npos) {
      return std::nullopt;
   }

   return ParseAuthority(authority);
}

std::string
NormalizeClientAddress(std::string_view candidate) {
   std::string const text{candidate};
   in6_addr          v6{};
   if (text.find(':') == std::string::npos || inet_pton(AF_INET6, text.c_str(), &v6) != 1) {
      return text;
   }

   std::span<std::uint8_t const> const address{v6.s6_addr};

   // IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is reported as the IPv4 address it carries.
   static constexpr std::array<std::uint8_t, IPV4_MAPPED_OFFSET> MAPPED_PREFIX{
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
   };
   if (std::equal(MAPPED_PREFIX.begin(), MAPPED_PREFIX.end(), address.begin())) {
      std::array<char, INET_ADDRSTRLEN> text4{};
      auto const                        mapped = address.subspan(IPV4_MAPPED_OFFSET, IPV4_BYTES);
      if (inet_ntop(AF_INET, mapped.data(), text4.data(), text4.size()) != nullptr) {
         return text4.data();
      }
   }

   std::array<std::uint8_t, IPV6_BYTES> masked{};
   std::ranges::copy(address.first(IPV6_PREFIX_BYTES), masked.begin());
   std::array<char, INET6_ADDRSTRLEN> text6{};
   if (inet_ntop(AF_INET6, masked.data(), text6.data(), text6.size()) == nullptr) {
      return text;
   }

   return std::string{text6.data()} + "/64";
}

std::string
JsonEscape(std::string_view text) {
   std::string escaped{};
   escaped.reserve(text.size() + JSON_ESCAPE_EXTRA_BYTES);

   for (auto const character : text) {
      auto const c = static_cast<unsigned char>(character);
      switch (c) {
         case '"':
            escaped += "\\\"";
            break;
         case '\\':
            escaped += "\\\\";
            break;
         case '\n':
            escaped += "\\n";
            break;
         case '\r':
            escaped += "\\r";
            break;
         case '\t':
            escaped += "\\t";
            break;
         default:
            if (c < JSON_CONTROL_LIMIT) {
               constexpr std::string_view HEX{"0123456789abcdef"};

               escaped += "\\u00";
               escaped.push_back(
                 HEX.at((static_cast<unsigned>(c) >> HEX_NIBBLE_BITS) & HEX_NIBBLE_MASK)
               );
               escaped.push_back(HEX.at(c & HEX_NIBBLE_MASK));
            } else {
               escaped.push_back(character);
            }
            break;
      }
   }

   return escaped;
}

std::vector<std::string>
DeriveOrigins(std::vector<std::string> const& hosts, std::uint16_t port, bool tls) {
   std::vector<std::string> origins{};
   auto const               scheme = tls ? "https://" : "http://";

   for (auto const& host : hosts) {
      if (host.empty()) {
         continue;
      }

      auto authority = host;
      if (authority.find(':') != std::string::npos && authority.front() != '[') {
         authority = "[" + authority + "]";
      }

      auto origin = std::string{scheme} + authority;
      if (port != 0) {
         origin += ":" + std::to_string(port);
      }

      origins.emplace_back(std::move(origin));
   }

   return origins;
}

bool
ValidHeaderName(std::string_view name) noexcept {
   if (name.empty()) {
      return false;
   }

   return std::ranges::all_of(name, [](char character) {
      auto const c = static_cast<unsigned char>(character);
      return std::isalnum(c) != 0 || c == '-' || c == '_';
   });
}

bool
ValidTokenName(std::string_view name) noexcept {
   if (name.empty() || name.size() > MAX_TOKEN_NAME_LENGTH) {
      return false;
   }

   return std::ranges::all_of(name, [](char character) {
      auto const c = static_cast<unsigned char>(character);
      return std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.';
   });
}

}  // namespace transport::detail
