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

#include <jspronet/core/Error.h>
#include <jspronet/core/Types.h>
#include <jspronet/server/Server.h>

#include <string>
#include <string_view>
#include <vector>

namespace transport::detail {

/** @brief Whether an error code means the peer is already gone. */
[[nodiscard]] bool PeerGone(ErrorCode code) noexcept;
/** @brief Host part of an authority, without a port and lowercased. */
[[nodiscard]] std::string HostPart(std::string_view authority);
/** @brief The `Host` value of a request, empty when absent. */
[[nodiscard]] std::string_view HostOf(HttpRequest const& request) noexcept;
/** @brief Whether the request predates HTTP/1.1. */
[[nodiscard]] bool PreHttp11(HttpRequest const& request) noexcept;
/** @brief Count the `Host` headers, mapping an empty value onto the invalid sentinel `2`. */
[[nodiscard]] std::size_t CountHostHeaders(HttpRequest const& request) noexcept;
/** @brief Whether the request's authority is one of the configured ones, port ignored. */
[[nodiscard]] bool HostAllowed(HttpRequest const& request, std::vector<std::string> const& allowed);
/** @brief Enforce exactly one non-empty authority, optionally one of an expected set. */
void ValidateHost(HttpRequest const& request, std::vector<std::string> const& allowed) noexcept(
  false
);
/** @brief Whether the configured origin list is the `*` wildcard accepting any origin. */
[[nodiscard]] bool AcceptsAnyOrigin(std::vector<std::string> const& origins) noexcept;
/** @brief The request's `Origin` header, empty when absent. */
[[nodiscard]] std::string_view OriginOf(HttpRequest const& request) noexcept;
/** @brief Whether `origin` is listed verbatim (case-insensitively) in `origins`. */
[[nodiscard]] bool
OriginListed(std::string_view origin, std::vector<std::string> const& origins) noexcept;
/** @brief Whether an origin's host is one of `hosts`, the implicit same-origin list. */
[[nodiscard]] bool
OriginHostAllowed(std::string_view origin, std::vector<std::string> const& hosts);
/** @brief Enforce the WebSocket `Origin`, or throw. */
void ValidateOrigin(HttpRequest const& request, ServerConfig const& config) noexcept(false);
/** @brief Parse a HAProxy PROXY protocol v1 header line (without the CRLF). */
[[nodiscard]] bool ParseProxyProtocolV1(std::string_view line, std::string& source);
/** @brief Bytes of a serialized response that go on the wire (HEAD keeps only the head). */
[[nodiscard]] std::string_view WrittenSlice(std::string const& serialized, bool head) noexcept;
/** @brief Report one finished exchange to the access log, if one is installed. */
void ReportExchange(
  AccessLog const&   log,
  HttpRequest const& request,
  Status             status,
  std::size_t        bytes,
  bool               keep_alive,
  std::string_view   peer
) noexcept;

/**
 * @brief RAII permit for one admitted handler execution.
 *
 * Constructed only after the server admitted the request, it returns the slot through
 * `LeaveRequest()` on destruction, however the handler ends. Non-copyable and non-movable so a
 * slot can never be released twice.
 */
template <typename T>
class InFlightPermit {
public:
   /** @brief Take ownership of one admitted slot of `state`. */
   explicit InFlightPermit(T& state) noexcept
      : state_{&state} {}

   InFlightPermit(InFlightPermit const&)            = delete;
   InFlightPermit& operator=(InFlightPermit const&) = delete;
   InFlightPermit(InFlightPermit&&)                 = delete;
   InFlightPermit& operator=(InFlightPermit&&)      = delete;

   /** @brief Release the admitted slot. */
   ~InFlightPermit() { state_->LeaveRequest(); }

private:
   T* state_;
};

}  // namespace transport::detail
