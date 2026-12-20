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

#include <jspronet/client/Url.h>

#include <jspronet/core/Error.h>

#include <algorithm>
#include <charconv>
#include <memory>
#include <span>

namespace transport {
namespace {

constexpr unsigned char SPACE_CHAR  = 0x20;
constexpr unsigned char DELETE_CHAR = 0x7f;

char
Lower(char value) noexcept {
   return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

bool
EqualNoCase(std::string_view left, std::string_view right) noexcept {
   if (left.size() != right.size()) {
      return false;
   }

   for (std::size_t i = 0; i < left.size(); ++i) {
      if (Lower(left.at(i)) != Lower(right.at(i))) {
         return false;
      }
   }

   return true;
}

bool
ValidHostChar(char value) noexcept {
   if (
     (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
     || (value >= '0' && value <= '9')
   ) {
      return true;
   }

   return value == '-' || value == '.' || value == '_';
}

bool
IsHexDigit(char value) noexcept {
   return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f')
          || (value >= 'A' && value <= 'F');
}

bool
ValidIpv6(std::string_view host) noexcept {
   if (host.empty()) {
      return false;
   }

   std::size_t colons = 0;
   for (char const value : host) {
      if (value == ':') {
         ++colons;
         continue;
      }

      if (value != '.' && !IsHexDigit(value)) {
         return false;
      }
   }

   return colons >= 2;
}

[[noreturn]] void
Invalid(std::string_view detail) {
   throw TransportError{ErrorCode::INVALID_URL, detail};
}

UrlScheme
ParseScheme(std::string_view scheme_text) {
   if (EqualNoCase(scheme_text, "http")) {
      return UrlScheme::HTTP;
   }

   if (EqualNoCase(scheme_text, "https")) {
      return UrlScheme::HTTPS;
   }

   if (EqualNoCase(scheme_text, "ws")) {
      return UrlScheme::WS;
   }

   if (EqualNoCase(scheme_text, "wss")) {
      return UrlScheme::WSS;
   }

   Invalid("Unsupported URL scheme");
}

std::string_view
BracketedHost(Url& result, std::string_view authority) {
   auto const close = authority.find(']');
   if (close == std::string_view::npos) {
      Invalid("URL has an unterminated IPv6 literal");
   }

   auto const host = authority.substr(1, close - 1);
   if (!ValidIpv6(host)) {
      Invalid("URL has an invalid IPv6 literal");
   }

   result.host_ = std::string{host};

   auto const rest = authority.substr(close + 1);
   if (rest.empty()) {
      return {};
   }

   if (rest.front() != ':') {
      Invalid("URL has unexpected text after IPv6 literal");
   }

   return rest.substr(1);
}

std::string_view
NamedHost(Url& result, std::string_view authority) {
   auto const colon = authority.rfind(':');
   auto const host  = colon == std::string_view::npos ? authority : authority.substr(0, colon);
   if (host.empty()) {
      Invalid("URL host is empty");
   }

   for (char const value : host) {
      if (!ValidHostChar(value)) {
         Invalid("URL host contains invalid characters");
      }
   }

   result.host_ = std::string{host};
   if (colon == std::string_view::npos) {
      return {};
   }

   return authority.substr(colon + 1);
}

std::string_view
AuthorityPort(Url& result, std::string_view authority) {
   return authority.front() == '[' ? BracketedHost(result, authority)
                                   : NamedHost(result, authority);
}

std::uint16_t
ParsePort(std::string_view port_text) {
   constexpr std::uint32_t MAX_PORT = 65535;
   std::uint32_t           port     = 0;
   auto const              text     = std::span{port_text};
   auto const [end, error] = std::from_chars(text.data(), std::to_address(text.end()), port);
   if (error != std::errc{} || end != std::to_address(text.end()) || port == 0 || port > MAX_PORT) {
      Invalid("URL port is invalid");
   }

   return static_cast<std::uint16_t>(port);
}

std::string
ParseTarget(std::string_view text, std::size_t authority_end) {
   auto const target =
     authority_end == std::string_view::npos ? std::string_view{} : text.substr(authority_end);
   std::string result{};
   if (target.empty()) {
      result = "/";
   } else if (target.front() == '?') {
      result.assign("/").append(target);
   } else {
      result.assign(target);
   }

   for (char const value : result) {
      if (static_cast<unsigned char>(value) <= SPACE_CHAR || value == DELETE_CHAR) {
         Invalid("URL target contains control or space characters");
      }
   }

   return result;
}

}  // namespace

std::string
Url::HostHeader() const {
   auto const host = host_.find(':') != std::string::npos ? '[' + host_ + ']' : host_;
   if (port_ == DefaultPort(scheme_)) {
      return host;
   }

   return host + ':' + std::to_string(port_);
}

std::string
Url::Origin() const {
   std::string result{UrlSchemeName(scheme_)};
   result.append("://").append(host_.find(':') != std::string::npos ? '[' + host_ + ']' : host_);
   if (port_ != DefaultPort(scheme_)) {
      result.push_back(':');
      result.append(std::to_string(port_));
   }

   return result;
}

std::string
Url::String() const {
   return Origin() + target_;
}

Url
Url::Parse(std::string_view text) {
   auto const scheme_end = text.find("://");
   if (scheme_end == std::string_view::npos || scheme_end == 0) {
      Invalid("URL requires a scheme");
   }

   Url result{};
   result.scheme_ = ParseScheme(text.substr(0, scheme_end));
   result.port_   = DefaultPort(result.scheme_);

   text.remove_prefix(scheme_end + 3);
   auto const fragment = text.find('#');
   if (fragment != std::string_view::npos) {
      text = text.substr(0, fragment);
   }

   auto const authority_end = text.find_first_of("/?");
   auto const authority     = text.substr(0, authority_end);
   if (authority.empty()) {
      Invalid("URL host is empty");
   }
   if (authority.find('@') != std::string_view::npos) {
      Invalid("URL userinfo is not supported");
   }

   auto const port_text = AuthorityPort(result, authority);
   if (!port_text.empty()) {
      result.port_ = ParsePort(port_text);
   } else if (authority.ends_with(":")) {
      Invalid("URL port is empty");
   }

   result.target_ = ParseTarget(text, authority_end);
   return result;
}

Url
Url::Resolve(Url const& base, std::string_view location) {
   if (location.find("://") != std::string_view::npos) {
      return Parse(location);
   }

   if (location.starts_with("//")) {
      return Parse(std::string{UrlSchemeName(base.scheme_)} + ":" + std::string{location});
   }

   Url        result   = base;
   auto const fragment = location.find('#');
   if (fragment != std::string_view::npos) {
      location = location.substr(0, fragment);
   }

   if (location.empty()) {
      result.target_ = base.target_;
      return result;
   }

   if (location.front() == '/') {
      result.target_.assign(location);
      return result;
   }

   if (location.front() == '?') {
      result.target_ = base.target_.substr(0, base.target_.find('?'));
      result.target_.append(location);
      return result;
   }

   auto const query = base.target_.find('?');
   auto const path  = query == std::string::npos ? std::string_view{base.target_}
                                                 : std::string_view{base.target_}.substr(0, query);
   auto const slash = path.rfind('/');
   result.target_.assign(path.substr(0, slash == std::string_view::npos ? 0 : slash + 1));
   result.target_.append(location);
   return result;
}

}  // namespace transport
