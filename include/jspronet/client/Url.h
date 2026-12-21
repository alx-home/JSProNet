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

#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace transport {

/** @brief Default TCP port of `http` and `ws` URLs. */
constexpr std::uint16_t HTTP_DEFAULT_PORT = 80;
/** @brief Default TCP port of `https` and `wss` URLs. */
constexpr std::uint16_t HTTPS_DEFAULT_PORT = 443;

/** @brief URL scheme understood by the client library. */
enum class UrlScheme : std::uint8_t {
   /** @brief `http`, cleartext HTTP/1.1 or prior-knowledge h2c. */
   HTTP,
   /** @brief `https`, HTTP over TLS. */
   HTTPS,
   /** @brief `ws`, cleartext WebSocket. */
   WS,
   /** @brief `wss`, WebSocket over TLS. */
   WSS,
};

/** @brief Lowercase wire name of a URL scheme. */
[[nodiscard]] constexpr std::string_view
UrlSchemeName(UrlScheme scheme) noexcept {
   switch (scheme) {
      case UrlScheme::HTTP:
         return "http";
      case UrlScheme::HTTPS:
         return "https";
      case UrlScheme::WS:
         return "ws";
      case UrlScheme::WSS:
         return "wss";
   }

   return "http";
}

/** @brief Default TCP port of a URL scheme. */
[[nodiscard]] constexpr std::uint16_t
DefaultPort(UrlScheme scheme) noexcept {
   switch (scheme) {
      case UrlScheme::HTTP:
      case UrlScheme::WS:
         return HTTP_DEFAULT_PORT;
      case UrlScheme::HTTPS:
      case UrlScheme::WSS:
         return HTTPS_DEFAULT_PORT;
   }

   return HTTP_DEFAULT_PORT;
}

/**
 * @brief Absolute URL split into the parts a client needs.
 *
 * `host_` is stored without IPv6 brackets; `HostHeader()` adds them back. The target always starts
 * with `/` and contains the query string when present. Fragments are not sent on the wire and are
 * discarded, and userinfo is rejected because this client has no credential-negotiation layer.
 */
struct Url {
   /** @brief Scheme used to choose TLS, protocol defaults and the default port. */
   UrlScheme scheme_{UrlScheme::HTTP};
   /** @brief Host name or literal IP address, without brackets for IPv6. */
   std::string host_{};
   /** @brief Explicit or default port. */
   std::uint16_t port_{HTTP_DEFAULT_PORT};
   /** @brief Origin-form request target: path plus optional query, always starting with `/`. */
   std::string target_{"/"};

   /** @brief Whether the scheme uses TLS (`https` or `wss`). */
   [[nodiscard]] bool Secure() const noexcept {
      return scheme_ == UrlScheme::HTTPS || scheme_ == UrlScheme::WSS;
   }

   /** @brief Whether the scheme is a WebSocket scheme (`ws` or `wss`). */
   [[nodiscard]] bool WebSocket() const noexcept {
      return scheme_ == UrlScheme::WS || scheme_ == UrlScheme::WSS;
   }

   /** @brief Value for the HTTP `Host` header, including a non-default port. */
   [[nodiscard]] std::string HostHeader() const;

   /** @brief Canonical `scheme://host[:port]` origin key. */
   [[nodiscard]] std::string Origin() const;

   /** @brief Full URL without fragment, suitable for diagnostics and redirect resolution. */
   [[nodiscard]] std::string String() const;

   /**
    * @brief Parse an absolute URL.
    *
    * @param text URL text.
    *
    * @return Parsed URL.
    *
    * @throws TransportError with `ErrorCode::INVALID_URL` for malformed or unsupported URLs.
    */
   [[nodiscard]] static Url Parse(std::string_view text) noexcept(false);

   /**
    * @brief Resolve a redirect target against a base URL.
    *
    * Absolute URLs are parsed directly; an absolute-path target keeps the base origin; a relative
    * target is resolved against the base target directory.
    *
    * @param base Base URL.
    * @param location `Location` header value.
    *
    * @return Resolved URL.
    */
   [[nodiscard]] static Url Resolve(Url const& base, std::string_view location) noexcept(false);
};

}  // namespace transport
