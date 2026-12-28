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

#include <jspronet/server/Security.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace transport::detail {

/** @brief Default Content-Security-Policy header value. */
inline constexpr std::string_view CONTENT_SECURITY_POLICY =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; "
  "worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; "
  "form-action 'none'";

/** @brief Default Permissions-Policy header value. */
inline constexpr std::string_view PERMISSIONS_POLICY_VALUE =
  "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), "
  "payment=(), usb=()";

/** @brief Minimum length of an operator-supplied shared secret. */
inline constexpr std::size_t MIN_SECRET_LENGTH = 16;
/** @brief Maximum number of sessions retained by the default store. */
inline constexpr std::size_t MAX_SESSIONS = 4096;
/** @brief Entropy of a session identifier in bytes. */
inline constexpr std::size_t SESSION_ID_BYTES = 32;
/** @brief Length of a hex-encoded session identifier. */
inline constexpr std::size_t SESSION_ID_HEX_SIZE = SESSION_ID_BYTES * 2;

/** @brief Absorb an intentionally ignored exception at a noexcept boundary. */
inline void
IgnoreException() noexcept {}

/** @brief Case-insensitive comparison of two ASCII strings. */
[[nodiscard]] bool AsciiIEquals(std::string_view left, std::string_view right) noexcept;
/** @brief Remove leading and trailing ASCII whitespace. */
[[nodiscard]] std::string_view Trim(std::string_view text) noexcept;
/** @brief Decode percent escapes and `+` in a query component; nullopt on malformed input. */
[[nodiscard]] std::optional<std::string> PercentDecoded(std::string_view text);
/** @brief Value of query parameter `wanted`, percent-decoded, or nullopt when absent. */
[[nodiscard]] std::optional<std::string>
QueryValue(std::string_view target, std::string_view wanted);
/** @brief Value of cookie `wanted` in the request headers, or nullopt when absent. */
[[nodiscard]] std::optional<std::string>
CookieValue(HttpRequest const& request, std::string_view wanted);
/** @brief Bearer token from the `Authorization` header, or nullopt when absent or malformed. */
[[nodiscard]] std::optional<std::string_view> BearerToken(HttpRequest const& request) noexcept;
/** @brief Whether `address` is a loopback listen address. */
[[nodiscard]] bool IsLoopbackBind(std::string_view address) noexcept;
/** @brief Whether `origin` names a loopback host. */
[[nodiscard]] bool IsLoopbackOrigin(std::string_view origin) noexcept;
/** @brief Whether `peer` is an IPv4 loopback address (`127.0.0.0/8`). */
[[nodiscard]] bool IsLoopbackPeer(std::string_view peer) noexcept;
/** @brief Whether `peer` is an IPv4 or IPv6 loopback address (including IPv4-mapped IPv6). */
[[nodiscard]] bool IsLoopbackPeerText(std::string_view peer) noexcept;
/** @brief Whether an Origin-less upgrade from `peer` is admitted by `options`. */
[[nodiscard]] bool
AllowsOriginlessUpgrade(SecurityOptions const& options, std::string_view peer) noexcept;
/** @brief Append `text` when it normalizes to a LAN-usable IPv4 address. */
void AppendLanAddress(std::vector<std::string>& addresses, std::string_view text);
/** @brief Append `raw` when it normalizes to a non-empty host name. */
void AppendLanHostName(std::vector<std::string>& names, std::string_view raw);
/** @brief Whether cleartext `origin` matches the request's `Host` and that host is allowed. */
[[nodiscard]] bool
OriginMatchesHost(HttpRequest const& request, std::vector<std::string> const& allowed_hosts);
/** @brief Parse and normalize a host authority entry, or return an empty string. */
[[nodiscard]] std::string NormalizeHostName(std::string_view host);
/** @brief Normalize an IP literal address (IPv4 dotted quad or canonical IPv6) or return empty. */
[[nodiscard]] std::string NormalizeAddress(std::string_view address);
/** @brief Sort and deduplicate a list of strings. */
void SortUnique(std::vector<std::string>& values);
/** @brief Whether `candidate` parses as an IPv4 or IPv6 literal. */
[[nodiscard]] bool IsIpLiteral(std::string_view candidate) noexcept;
/** @brief Render IPv6 clients as their /64 prefix; leave IPv4 addresses unchanged. */
[[nodiscard]] std::string NormalizeClientAddress(std::string_view candidate);
/** @brief Escape a string for inclusion in a JSON string literal. */
[[nodiscard]] std::string JsonEscape(std::string_view text);
/** @brief Build scheme-qualified origins from a list of host names. */
[[nodiscard]] std::vector<std::string>
DeriveOrigins(std::vector<std::string> const& hosts, std::uint16_t port, bool tls);
/** @brief Extract the normalized host name and optional port from an origin or authority. */
[[nodiscard]] std::optional<std::pair<std::string, std::optional<std::string>>> ParseAuthority(
  std::string_view authority
);
/** @brief Extract the normalized host and optional port from an `Origin` header value. */
[[nodiscard]] std::optional<std::pair<std::string, std::optional<std::string>>>
ParseOriginAuthority(std::string_view origin);
/** @brief Whether `name` is a valid HTTP header field name. */
[[nodiscard]] bool ValidHeaderName(std::string_view name) noexcept;
/** @brief Whether `name` is a valid query parameter or cookie name. */
[[nodiscard]] bool ValidTokenName(std::string_view name) noexcept;

}  // namespace transport::detail
