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

#include <jspronet/core/Types.h>
#include <jspronet/http/Cookie.h>

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace transport {

/**
 * @brief Current time as an RFC 9110 IMF-fixdate.
 *
 * RFC 9110 6.6.1 requires a `Date` on every response a server generates (except 1xx), and a
 * response without one is a conformance failure that caches and clients act on: they fall back to
 * the `Last-Modified` of something else, or to their own clock, which is how a stale object gets
 * served.
 *
 * Exposed because the HTTP/1.1 serializer is not the only place a response is written: the HTTP/2
 * path builds its header block by hand and needs the same value, and an application building its
 * own header list should not have to format the date again.
 *
 * @return The current time, for example `Sun, 06 Nov 1994 08:49:37 GMT`.
 *
 * @note Formatted at most once per second and shared between threads.
 */
[[nodiscard]] std::string_view HttpDate() noexcept;

/**
 * @brief HTTP response to serialize back to the peer.
 *
 * Collected by the caller and sent as a single buffer by `Serialize()`. Prefer the named
 * constructors (`Json`, `Text`, `Empty`, `Redirect`) for the common cases; they fill the status,
 * the content type and the length consistently.
 */
struct HttpResponse {
   /** @brief Status code. */
   Status status_{Status::OK};
   /**
    * @brief Optional reason phrase override.
    *
    * Empty means "use `ReasonPhrase(status_)`". Setting it lets a server send a custom or localized
    * phrase without falling back to a free-form status line.
    */
   std::string status_text_{};
   /**
    * @brief Numeric status code for codes this library does not name.
    *
    * Zero means "use `ToCode(status_)`". Set it with an explicit cast,
    * `response.status_code_ = static_cast<std::uint16_t>(599);`, because a narrowing assignment to
    * `std::uint16_t` is what keeps the value honest on the wire.
    */
   std::uint16_t status_code_{};
   /** @brief Response headers, in output order. */
   std::vector<std::pair<std::string, std::string>> headers_{};
   /** @brief Response body. */
   std::string body_{};
   /** @brief Whether to emit a `Content-Length` header computed from `body_`. */
   bool include_content_length_{true};

   /**
    * @brief Build a response with a body and an explicit content type.
    *
    * @param status Status code.
    * @param body Body bytes.
    * @param content_type `Content-Type` value.
    *
    * @return The response, with `Content-Length` enabled.
    */
   [[nodiscard]] static HttpResponse
   With(Status status, std::string body, std::string_view content_type) {
      HttpResponse response{};
      response.status_ = status;
      response.body_   = std::move(body);

      if (!content_type.empty()) {
         response.headers_.emplace_back("Content-Type", std::string{content_type});
      }

      return response;
   }

   /**
    * @brief Build a `text/plain` response.
    *
    * @param status Status code.
    * @param body Body text.
    *
    * @return The response.
    */
   [[nodiscard]] static HttpResponse Text(Status status, std::string body) {
      return With(status, std::move(body), "text/plain; charset=utf-8");
   }

   /**
    * @brief Build an `application/json` response.
    *
    * @param status Status code.
    * @param body JSON document.
    *
    * @return The response.
    */
   [[nodiscard]] static HttpResponse Json(Status status, std::string body) {
      return With(status, std::move(body), "application/json");
   }

   /**
    * @brief Build a bodyless response, such as `204 No Content`.
    *
    * @param status Status code.
    *
    * @return The response, without `Content-Length` for a status that forbids a body.
    */
   [[nodiscard]] static HttpResponse Empty(Status status) {
      HttpResponse response{};
      response.status_                 = status;
      response.include_content_length_ = !IsBodyless(status);

      return response;
   }

   /**
    * @brief Build a redirect response.
    *
    * @param status Redirect status; anything that is not 3xx is replaced by `Found`.
    * @param location `Location` value.
    *
    * @return The response.
    */
   [[nodiscard]] static HttpResponse Redirect(Status status, std::string location) {
      HttpResponse response{};
      response.status_ = StatusClass(status) == 3 ? status : Status::FOUND;
      response.headers_.emplace_back("Location", std::move(location));

      return response;
   }

   /**
    * @brief Append a header, replacing any previous value with the same case-insensitive name.
    *
    * @param name Header name.
    * @param value Header value.
    *
    * @return This response, for chaining.
    */
   HttpResponse& SetHeader(std::string name, std::string value) {
      for (auto& [existing_name, existing_value] : headers_) {
         if (EqualsAsciiNoCase(existing_name, name)) {
            existing_value = std::move(value);
            return *this;
         }
      }

      headers_.emplace_back(std::move(name), std::move(value));
      return *this;
   }

   /**
    * @brief Append a header without looking for an existing value.
    *
    * @param name Header name.
    * @param value Header value.
    *
    * @return This response, for chaining.
    */
   HttpResponse& AddHeader(std::string name, std::string value) {
      headers_.emplace_back(std::move(name), std::move(value));
      return *this;
   }

   /**
    * @brief Append a `Set-Cookie` header for one cookie.
    *
    * Unlike `SetHeader`, this never replaces a previous cookie: a response may set several.
    *
    * @param cookie Cookie to serialize.
    *
    * @return This response, for chaining.
    *
    * @throws std::invalid_argument when the cookie name or value is not valid in a header.
    */
   HttpResponse& AddCookie(Cookie const& cookie) noexcept(false) {
      return AddHeader("Set-Cookie", cookie.Serialize());
   }

   /**
    * @brief Set the body and its content type.
    *
    * @param body Body bytes.
    * @param content_type `Content-Type` value.
    *
    * @return This response, for chaining.
    */
   HttpResponse& SetBody(std::string body, std::string_view content_type = {}) {
      body_ = std::move(body);
      if (!content_type.empty()) {
         SetHeader("Content-Type", std::string{content_type});
      }

      return *this;
   }

   /**
    * @brief The numeric status code that will be written to the wire.
    *
    * @return `status_code_` when set, otherwise `ToCode(status_)`.
    */
   [[nodiscard]] std::uint16_t Code() const noexcept {
      return status_code_ != 0 ? status_code_ : ToCode(status_);
   }

   /**
    * @brief The reason phrase that will be written to the wire.
    *
    * @return `status_text_` when set; otherwise the canonical phrase of the effective code, and
    *         `Unknown` for a vendor code this library does not name.
    */
   [[nodiscard]] std::string_view Phrase() const noexcept {
      if (!status_text_.empty()) {
         return status_text_;
      }

      if (status_code_ != 0) {
         if (auto const named = FromCode(status_code_)) {
            return ReasonPhrase(*named);
         }

         return "Unknown";
      }

      return ReasonPhrase(status_);
   }

   /**
    * @brief Serialize an HTTP/1.1 response, counting body bytes rather than characters.
    *
    * @return The complete response, header block included, in one allocation.
    *
    * @throws std::invalid_argument if the status line, a header name, or a header value contains a
    *         CR or LF, or a header name contains a colon.
    * @throws std::bad_alloc if the response buffer cannot be allocated.
    */
   [[nodiscard]] std::string Serialize() const noexcept(false);
};

}  // namespace transport
