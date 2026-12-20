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

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

namespace transport {

/** @brief Numeric layout of HTTP status codes: classes are groups of one hundred. */
constexpr std::uint16_t STATUS_CODE_MIN      = 100;
constexpr std::uint16_t STATUS_CODE_MAX      = 599;
constexpr unsigned      STATUS_CLASS_DIVISOR = 100;
/** @brief Digit count of an HTTP status code on the wire. */
constexpr std::size_t STATUS_CODE_DIGITS = 3;

/**
 * @brief HTTP status code.
 *
 * Using an enum instead of a free-form status line keeps responses typo-proof: the reason phrase is
 * derived from the code, and a caller that needs an exotic one uses `HttpResponse::status_text_`.
 */
enum class Status : std::uint16_t {
   CONTINUE                        = 100,
   SWITCHING_PROTOCOLS             = 101,
   PROCESSING                      = 102,
   EARLY_HINTS                     = 103,
   OK                              = 200,
   CREATED                         = 201,
   ACCEPTED                        = 202,
   NON_AUTHORITATIVE_INFORMATION   = 203,
   NO_CONTENT                      = 204,
   RESET_CONTENT                   = 205,
   PARTIAL_CONTENT                 = 206,
   MULTI_STATUS                    = 207,
   ALREADY_REPORTED                = 208,
   IM_USED                         = 226,
   MULTIPLE_CHOICES                = 300,
   MOVED_PERMANENTLY               = 301,
   FOUND                           = 302,
   SEE_OTHER                       = 303,
   NOT_MODIFIED                    = 304,
   USE_PROXY                       = 305,
   TEMPORARY_REDIRECT              = 307,
   PERMANENT_REDIRECT              = 308,
   BAD_REQUEST                     = 400,
   UNAUTHORIZED                    = 401,
   PAYMENT_REQUIRED                = 402,
   FORBIDDEN                       = 403,
   NOT_FOUND                       = 404,
   METHOD_NOT_ALLOWED              = 405,
   NOT_ACCEPTABLE                  = 406,
   PROXY_AUTHENTICATION_REQUIRED   = 407,
   REQUEST_TIMEOUT                 = 408,
   CONFLICT                        = 409,
   GONE                            = 410,
   LENGTH_REQUIRED                 = 411,
   PRECONDITION_FAILED             = 412,
   CONTENT_TOO_LARGE               = 413,
   URI_TOO_LONG                    = 414,
   UNSUPPORTED_MEDIA_TYPE          = 415,
   RANGE_NOT_SATISFIABLE           = 416,
   EXPECTATION_FAILED              = 417,
   IM_A_TEAPOT                     = 418,
   MISDIRECTED_REQUEST             = 421,
   UNPROCESSABLE_CONTENT           = 422,
   LOCKED                          = 423,
   FAILED_DEPENDENCY               = 424,
   TOO_EARLY                       = 425,
   UPGRADE_REQUIRED                = 426,
   PRECONDITION_REQUIRED           = 428,
   TOO_MANY_REQUESTS               = 429,
   REQUEST_HEADER_FIELDS_TOO_LARGE = 431,
   UNAVAILABLE_FOR_LEGAL_REASONS   = 451,
   INTERNAL_SERVER_ERROR           = 500,
   NOT_IMPLEMENTED                 = 501,
   BAD_GATEWAY                     = 502,
   SERVICE_UNAVAILABLE             = 503,
   GATEWAY_TIMEOUT                 = 504,
   HTTP_VERSION_NOT_SUPPORTED      = 505,
   VARIANT_ALSO_NEGOTIATES         = 506,
   INSUFFICIENT_STORAGE            = 507,
   LOOP_DETECTED                   = 508,
   NOT_EXTENDED                    = 510,
   NETWORK_AUTHENTICATION_REQUIRED = 511,
};

/**
 * @brief Numeric value of a status code.
 *
 * @param status Status to convert.
 *
 * @return The code as sent on the wire.
 */
[[nodiscard]] constexpr std::uint16_t
ToCode(Status status) noexcept {
   return static_cast<std::uint16_t>(status);
}

/**
 * @brief Reason phrase sent after the status code.
 *
 * @param status Status to describe.
 *
 * @return The canonical reason phrase, or a generic one for codes outside the named set.
 */
[[nodiscard]] constexpr std::string_view
ReasonPhrase(Status status) noexcept {
   switch (status) {
      case Status::CONTINUE:
         return "Continue";
      case Status::SWITCHING_PROTOCOLS:
         return "Switching Protocols";
      case Status::PROCESSING:
         return "Processing";
      case Status::EARLY_HINTS:
         return "Early Hints";
      case Status::OK:
         return "OK";
      case Status::CREATED:
         return "Created";
      case Status::ACCEPTED:
         return "Accepted";
      case Status::NON_AUTHORITATIVE_INFORMATION:
         return "Non-Authoritative Information";
      case Status::NO_CONTENT:
         return "No Content";
      case Status::RESET_CONTENT:
         return "Reset Content";
      case Status::PARTIAL_CONTENT:
         return "Partial Content";
      case Status::MULTI_STATUS:
         return "Multi-Status";
      case Status::ALREADY_REPORTED:
         return "Already Reported";
      case Status::IM_USED:
         return "IM Used";
      case Status::MULTIPLE_CHOICES:
         return "Multiple Choices";
      case Status::MOVED_PERMANENTLY:
         return "Moved Permanently";
      case Status::FOUND:
         return "Found";
      case Status::SEE_OTHER:
         return "See Other";
      case Status::NOT_MODIFIED:
         return "Not Modified";
      case Status::USE_PROXY:
         return "Use Proxy";
      case Status::TEMPORARY_REDIRECT:
         return "Temporary Redirect";
      case Status::PERMANENT_REDIRECT:
         return "Permanent Redirect";
      case Status::BAD_REQUEST:
         return "Bad Request";
      case Status::UNAUTHORIZED:
         return "Unauthorized";
      case Status::PAYMENT_REQUIRED:
         return "Payment Required";
      case Status::FORBIDDEN:
         return "Forbidden";
      case Status::NOT_FOUND:
         return "Not Found";
      case Status::METHOD_NOT_ALLOWED:
         return "Method Not Allowed";
      case Status::NOT_ACCEPTABLE:
         return "Not Acceptable";
      case Status::PROXY_AUTHENTICATION_REQUIRED:
         return "Proxy Authentication Required";
      case Status::REQUEST_TIMEOUT:
         return "Request Timeout";
      case Status::CONFLICT:
         return "Conflict";
      case Status::GONE:
         return "Gone";
      case Status::LENGTH_REQUIRED:
         return "Length Required";
      case Status::PRECONDITION_FAILED:
         return "Precondition Failed";
      case Status::CONTENT_TOO_LARGE:
         return "Content Too Large";
      case Status::URI_TOO_LONG:
         return "URI Too Long";
      case Status::UNSUPPORTED_MEDIA_TYPE:
         return "Unsupported Media Type";
      case Status::RANGE_NOT_SATISFIABLE:
         return "Range Not Satisfiable";
      case Status::EXPECTATION_FAILED:
         return "Expectation Failed";
      case Status::IM_A_TEAPOT:
         return "I'm a teapot";
      case Status::MISDIRECTED_REQUEST:
         return "Misdirected Request";
      case Status::UNPROCESSABLE_CONTENT:
         return "Unprocessable Content";
      case Status::LOCKED:
         return "Locked";
      case Status::FAILED_DEPENDENCY:
         return "Failed Dependency";
      case Status::TOO_EARLY:
         return "Too Early";
      case Status::UPGRADE_REQUIRED:
         return "Upgrade Required";
      case Status::PRECONDITION_REQUIRED:
         return "Precondition Required";
      case Status::TOO_MANY_REQUESTS:
         return "Too Many Requests";
      case Status::REQUEST_HEADER_FIELDS_TOO_LARGE:
         return "Request Header Fields Too Large";
      case Status::UNAVAILABLE_FOR_LEGAL_REASONS:
         return "Unavailable For Legal Reasons";
      case Status::INTERNAL_SERVER_ERROR:
         return "Internal Server Error";
      case Status::NOT_IMPLEMENTED:
         return "Not Implemented";
      case Status::BAD_GATEWAY:
         return "Bad Gateway";
      case Status::SERVICE_UNAVAILABLE:
         return "Service Unavailable";
      case Status::GATEWAY_TIMEOUT:
         return "Gateway Timeout";
      case Status::HTTP_VERSION_NOT_SUPPORTED:
         return "HTTP Version Not Supported";
      case Status::VARIANT_ALSO_NEGOTIATES:
         return "Variant Also Negotiates";
      case Status::INSUFFICIENT_STORAGE:
         return "Insufficient Storage";
      case Status::LOOP_DETECTED:
         return "Loop Detected";
      case Status::NOT_EXTENDED:
         return "Not Extended";
      case Status::NETWORK_AUTHENTICATION_REQUIRED:
         return "Network Authentication Required";
   }

   return "Unknown";
}

/**
 * @brief Numeric class of a status code.
 *
 * @param status Status to classify.
 *
 * @return 1 to 5.
 */
[[nodiscard]] constexpr unsigned
StatusClass(Status status) noexcept {
   return ToCode(status) / STATUS_CLASS_DIVISOR;
}

/**
 * @brief Whether a status code forbids a response body.
 *
 * @param status Status to test.
 *
 * @return True for 1xx, 204 and 304.
 */
[[nodiscard]] constexpr bool
IsBodyless(Status status) noexcept {
   return (StatusClass(status) == 1) || status == Status::NO_CONTENT
          || status == Status::NOT_MODIFIED;
}

/**
 * @brief Convert a wire code to a status.
 *
 * @param code Numeric status code.
 *
 * @return The matching enumerator, or `std::nullopt` for a code this library does not name.
 *
 * @note An unnamed code is not an error: `HttpResponse::status_code_` keeps it verbatim. The
 *       distinction matters because servers legitimately return vendor codes.
 */
[[nodiscard]] constexpr std::optional<Status>
FromCode(std::uint16_t code) noexcept {
   if (code < STATUS_CODE_MIN || code > STATUS_CODE_MAX) {
      return std::nullopt;
   }

   switch (code) {
      case ToCode(Status::CONTINUE):
         return Status::CONTINUE;
      case ToCode(Status::SWITCHING_PROTOCOLS):
         return Status::SWITCHING_PROTOCOLS;
      case ToCode(Status::PROCESSING):
         return Status::PROCESSING;
      case ToCode(Status::EARLY_HINTS):
         return Status::EARLY_HINTS;
      case ToCode(Status::OK):
         return Status::OK;
      case ToCode(Status::CREATED):
         return Status::CREATED;
      case ToCode(Status::ACCEPTED):
         return Status::ACCEPTED;
      case ToCode(Status::NON_AUTHORITATIVE_INFORMATION):
         return Status::NON_AUTHORITATIVE_INFORMATION;
      case ToCode(Status::NO_CONTENT):
         return Status::NO_CONTENT;
      case ToCode(Status::RESET_CONTENT):
         return Status::RESET_CONTENT;
      case ToCode(Status::PARTIAL_CONTENT):
         return Status::PARTIAL_CONTENT;
      case ToCode(Status::MULTI_STATUS):
         return Status::MULTI_STATUS;
      case ToCode(Status::ALREADY_REPORTED):
         return Status::ALREADY_REPORTED;
      case ToCode(Status::IM_USED):
         return Status::IM_USED;
      case ToCode(Status::MULTIPLE_CHOICES):
         return Status::MULTIPLE_CHOICES;
      case ToCode(Status::MOVED_PERMANENTLY):
         return Status::MOVED_PERMANENTLY;
      case ToCode(Status::FOUND):
         return Status::FOUND;
      case ToCode(Status::SEE_OTHER):
         return Status::SEE_OTHER;
      case ToCode(Status::NOT_MODIFIED):
         return Status::NOT_MODIFIED;
      case ToCode(Status::USE_PROXY):
         return Status::USE_PROXY;
      case ToCode(Status::TEMPORARY_REDIRECT):
         return Status::TEMPORARY_REDIRECT;
      case ToCode(Status::PERMANENT_REDIRECT):
         return Status::PERMANENT_REDIRECT;
      case ToCode(Status::BAD_REQUEST):
         return Status::BAD_REQUEST;
      case ToCode(Status::UNAUTHORIZED):
         return Status::UNAUTHORIZED;
      case ToCode(Status::PAYMENT_REQUIRED):
         return Status::PAYMENT_REQUIRED;
      case ToCode(Status::FORBIDDEN):
         return Status::FORBIDDEN;
      case ToCode(Status::NOT_FOUND):
         return Status::NOT_FOUND;
      case ToCode(Status::METHOD_NOT_ALLOWED):
         return Status::METHOD_NOT_ALLOWED;
      case ToCode(Status::NOT_ACCEPTABLE):
         return Status::NOT_ACCEPTABLE;
      case ToCode(Status::PROXY_AUTHENTICATION_REQUIRED):
         return Status::PROXY_AUTHENTICATION_REQUIRED;
      case ToCode(Status::REQUEST_TIMEOUT):
         return Status::REQUEST_TIMEOUT;
      case ToCode(Status::CONFLICT):
         return Status::CONFLICT;
      case ToCode(Status::GONE):
         return Status::GONE;
      case ToCode(Status::LENGTH_REQUIRED):
         return Status::LENGTH_REQUIRED;
      case ToCode(Status::PRECONDITION_FAILED):
         return Status::PRECONDITION_FAILED;
      case ToCode(Status::CONTENT_TOO_LARGE):
         return Status::CONTENT_TOO_LARGE;
      case ToCode(Status::URI_TOO_LONG):
         return Status::URI_TOO_LONG;
      case ToCode(Status::UNSUPPORTED_MEDIA_TYPE):
         return Status::UNSUPPORTED_MEDIA_TYPE;
      case ToCode(Status::RANGE_NOT_SATISFIABLE):
         return Status::RANGE_NOT_SATISFIABLE;
      case ToCode(Status::EXPECTATION_FAILED):
         return Status::EXPECTATION_FAILED;
      case ToCode(Status::IM_A_TEAPOT):
         return Status::IM_A_TEAPOT;
      case ToCode(Status::MISDIRECTED_REQUEST):
         return Status::MISDIRECTED_REQUEST;
      case ToCode(Status::UNPROCESSABLE_CONTENT):
         return Status::UNPROCESSABLE_CONTENT;
      case ToCode(Status::LOCKED):
         return Status::LOCKED;
      case ToCode(Status::FAILED_DEPENDENCY):
         return Status::FAILED_DEPENDENCY;
      case ToCode(Status::TOO_EARLY):
         return Status::TOO_EARLY;
      case ToCode(Status::UPGRADE_REQUIRED):
         return Status::UPGRADE_REQUIRED;
      case ToCode(Status::PRECONDITION_REQUIRED):
         return Status::PRECONDITION_REQUIRED;
      case ToCode(Status::TOO_MANY_REQUESTS):
         return Status::TOO_MANY_REQUESTS;
      case ToCode(Status::REQUEST_HEADER_FIELDS_TOO_LARGE):
         return Status::REQUEST_HEADER_FIELDS_TOO_LARGE;
      case ToCode(Status::UNAVAILABLE_FOR_LEGAL_REASONS):
         return Status::UNAVAILABLE_FOR_LEGAL_REASONS;
      case ToCode(Status::INTERNAL_SERVER_ERROR):
         return Status::INTERNAL_SERVER_ERROR;
      case ToCode(Status::NOT_IMPLEMENTED):
         return Status::NOT_IMPLEMENTED;
      case ToCode(Status::BAD_GATEWAY):
         return Status::BAD_GATEWAY;
      case ToCode(Status::SERVICE_UNAVAILABLE):
         return Status::SERVICE_UNAVAILABLE;
      case ToCode(Status::GATEWAY_TIMEOUT):
         return Status::GATEWAY_TIMEOUT;
      case ToCode(Status::HTTP_VERSION_NOT_SUPPORTED):
         return Status::HTTP_VERSION_NOT_SUPPORTED;
      case ToCode(Status::VARIANT_ALSO_NEGOTIATES):
         return Status::VARIANT_ALSO_NEGOTIATES;
      case ToCode(Status::INSUFFICIENT_STORAGE):
         return Status::INSUFFICIENT_STORAGE;
      case ToCode(Status::LOOP_DETECTED):
         return Status::LOOP_DETECTED;
      case ToCode(Status::NOT_EXTENDED):
         return Status::NOT_EXTENDED;
      case ToCode(Status::NETWORK_AUTHENTICATION_REQUIRED):
         return Status::NETWORK_AUTHENTICATION_REQUIRED;
      default:
         return std::nullopt;
   }
}

/**
 * @brief Parse a three digit status code from a response line.
 *
 * @param text Text starting with the code.
 *
 * @return The code, or `std::nullopt` when the text does not start with three digits.
 */
[[nodiscard]] constexpr std::optional<std::uint16_t>
ParseStatusCode(std::string_view text) noexcept {
   if (text.size() < STATUS_CODE_DIGITS) {
      return std::nullopt;
   }

   std::uint16_t code   = 0;
   auto const    digits = std::span{text}.first(STATUS_CODE_DIGITS);
   auto const [pointer, error] =
     std::from_chars(digits.data(), std::to_address(digits.end()), code);
   if (error != std::errc{} || pointer != std::to_address(digits.end())) {
      return std::nullopt;
   }

   return code;
}

/**
 * @brief HTTP request method.
 *
 * Mirrors llhttp's method table; `Method::UNKNOWN` keeps the raw text in
 * `HttpRequest::method_raw_` so a server can still inspect extension methods.
 */
enum class Method : std::uint8_t {
   // Spelled `DEL` because `DELETE` is a Winsock access-right macro; the wire token is still
   // DELETE.
   DEL,
   GET,
   HEAD,
   POST,
   PUT,
   CONNECT,
   OPTIONS,
   TRACE,
   COPY,
   LOCK,
   MKCOL,
   MOVE,
   PROPFIND,
   PROPPATCH,
   SEARCH,
   UNLOCK,
   BIND,
   REBIND,
   UNBIND,
   ACL,
   REPORT,
   MKACTIVITY,
   CHECKOUT,
   MERGE,
   M_SEARCH,
   NOTIFY,
   SUBSCRIBE,
   UNSUBSCRIBE,
   PATCH,
   PURGE,
   MKCALENDAR,
   LINK,
   UNLINK,
   SOURCE,
   PRI,
   UNKNOWN,
};

/**
 * @brief Wire text of a request method.
 *
 * @param method Method to name.
 *
 * @return The uppercase method token.
 */
[[nodiscard]] constexpr std::string_view
MethodName(Method method) noexcept {
   switch (method) {
      case Method::DEL:
         return "DELETE";
      case Method::GET:
         return "GET";
      case Method::HEAD:
         return "HEAD";
      case Method::POST:
         return "POST";
      case Method::PUT:
         return "PUT";
      case Method::CONNECT:
         return "CONNECT";
      case Method::OPTIONS:
         return "OPTIONS";
      case Method::TRACE:
         return "TRACE";
      case Method::COPY:
         return "COPY";
      case Method::LOCK:
         return "LOCK";
      case Method::MKCOL:
         return "MKCOL";
      case Method::MOVE:
         return "MOVE";
      case Method::PROPFIND:
         return "PROPFIND";
      case Method::PROPPATCH:
         return "PROPPATCH";
      case Method::SEARCH:
         return "SEARCH";
      case Method::UNLOCK:
         return "UNLOCK";
      case Method::BIND:
         return "BIND";
      case Method::REBIND:
         return "REBIND";
      case Method::UNBIND:
         return "UNBIND";
      case Method::ACL:
         return "ACL";
      case Method::REPORT:
         return "REPORT";
      case Method::MKACTIVITY:
         return "MKACTIVITY";
      case Method::CHECKOUT:
         return "CHECKOUT";
      case Method::MERGE:
         return "MERGE";
      case Method::M_SEARCH:
         return "M-SEARCH";
      case Method::NOTIFY:
         return "NOTIFY";
      case Method::SUBSCRIBE:
         return "SUBSCRIBE";
      case Method::UNSUBSCRIBE:
         return "UNSUBSCRIBE";
      case Method::PATCH:
         return "PATCH";
      case Method::PURGE:
         return "PURGE";
      case Method::MKCALENDAR:
         return "MKCALENDAR";
      case Method::LINK:
         return "LINK";
      case Method::UNLINK:
         return "UNLINK";
      case Method::SOURCE:
         return "SOURCE";
      case Method::PRI:
         return "PRI";
      case Method::UNKNOWN:
         return {};
   }

   return {};
}

/**
 * @brief Map a wire method token to an enumerator.
 *
 * @param name Uppercase method token.
 *
 * @return The matching method, or `Method::UNKNOWN`.
 */
[[nodiscard]] constexpr Method
MethodFromName(std::string_view name) noexcept {
   for (auto const method : {
          Method::DEL,      Method::GET,        Method::HEAD,       Method::POST,
          Method::PUT,      Method::CONNECT,    Method::OPTIONS,    Method::TRACE,
          Method::COPY,     Method::LOCK,       Method::MKCOL,      Method::MOVE,
          Method::PROPFIND, Method::PROPPATCH,  Method::SEARCH,     Method::UNLOCK,
          Method::BIND,     Method::REBIND,     Method::UNBIND,     Method::ACL,
          Method::REPORT,   Method::MKACTIVITY, Method::CHECKOUT,   Method::MERGE,
          Method::M_SEARCH, Method::NOTIFY,     Method::SUBSCRIBE,  Method::UNSUBSCRIBE,
          Method::PATCH,    Method::PURGE,      Method::MKCALENDAR, Method::LINK,
          Method::UNLINK,   Method::SOURCE,     Method::PRI,
        }) {
      if (MethodName(method) == name) {
         return method;
      }
   }

   return Method::UNKNOWN;
}

/**
 * @brief A size limit in bytes.
 *
 * Constructed implicitly from a byte count so configuration stays readable: `ByteLimit{8192}` or
 * `ByteLimit limit = 8 * 1024;`.
 */
struct ByteLimit {
   /** @brief The limit in bytes. */
   std::size_t bytes_{};

   /** @brief Implicit construction from a byte count keeps configuration readable. */
   constexpr ByteLimit(std::size_t bytes = 0) noexcept
      : bytes_{bytes} {}

   /** @brief Compare against a byte count. */
   [[nodiscard]] constexpr bool operator<=(std::size_t other) const noexcept {
      return bytes_ <= other;
   }
   /** @brief Compare against a byte count. */
   [[nodiscard]] constexpr bool operator<(std::size_t other) const noexcept {
      return bytes_ < other;
   }
   /** @brief Compare against a byte count. */
   [[nodiscard]] constexpr bool operator==(std::size_t other) const noexcept {
      return bytes_ == other;
   }
   /** @brief Remaining room under the limit. */
   [[nodiscard]] constexpr std::size_t Remaining(std::size_t used) const noexcept {
      return used >= bytes_ ? 0 : bytes_ - used;
   }
};

/**
 * @brief An HTTP header name understood by this library.
 *
 * `Header::COUNT` is a sentinel, not a header. Unknown headers stay in the raw list.
 */
enum class Header : std::uint8_t {
   HOST = 0,
   CONNECTION,
   UPGRADE,
   CONTENT_LENGTH,
   CONTENT_TYPE,
   CONTENT_ENCODING,
   TRANSFER_ENCODING,
   EXPECT,
   ACCEPT,
   ACCEPT_ENCODING,
   ACCEPT_LANGUAGE,
   AUTHORIZATION,
   COOKIE,
   SET_COOKIE,
   ORIGIN,
   REFERER,
   USER_AGENT,
   CACHE_CONTROL,
   PRAGMA,
   DATE,
   SERVER,
   LOCATION,
   SEC_WEB_SOCKET_KEY,
   SEC_WEB_SOCKET_VERSION,
   SEC_WEB_SOCKET_PROTOCOL,
   SEC_WEB_SOCKET_EXTENSIONS,
   SEC_WEB_SOCKET_ACCEPT,
   COUNT,
};

/**
 * @brief Wire name of a header, lowercase for comparison.
 *
 * @param header Header to name.
 *
 * @return The lowercase header name.
 */
[[nodiscard]] constexpr std::string_view
HeaderName(Header header) noexcept {
   switch (header) {
      case Header::HOST:
         return "host";
      case Header::CONNECTION:
         return "connection";
      case Header::UPGRADE:
         return "upgrade";
      case Header::CONTENT_LENGTH:
         return "content-length";
      case Header::CONTENT_TYPE:
         return "content-type";
      case Header::CONTENT_ENCODING:
         return "content-encoding";
      case Header::TRANSFER_ENCODING:
         return "transfer-encoding";
      case Header::EXPECT:
         return "expect";
      case Header::ACCEPT:
         return "accept";
      case Header::ACCEPT_ENCODING:
         return "accept-encoding";
      case Header::ACCEPT_LANGUAGE:
         return "accept-language";
      case Header::AUTHORIZATION:
         return "authorization";
      case Header::COOKIE:
         return "cookie";
      case Header::SET_COOKIE:
         return "set-cookie";
      case Header::ORIGIN:
         return "origin";
      case Header::REFERER:
         return "referer";
      case Header::USER_AGENT:
         return "user-agent";
      case Header::CACHE_CONTROL:
         return "cache-control";
      case Header::PRAGMA:
         return "pragma";
      case Header::DATE:
         return "date";
      case Header::SERVER:
         return "server";
      case Header::LOCATION:
         return "location";
      case Header::SEC_WEB_SOCKET_KEY:
         return "sec-websocket-key";
      case Header::SEC_WEB_SOCKET_VERSION:
         return "sec-websocket-version";
      case Header::SEC_WEB_SOCKET_PROTOCOL:
         return "sec-websocket-protocol";
      case Header::SEC_WEB_SOCKET_EXTENSIONS:
         return "sec-websocket-extensions";
      case Header::SEC_WEB_SOCKET_ACCEPT:
         return "sec-websocket-accept";
      case Header::COUNT:
         return {};
   }

   return {};
}

/**
 * @brief Case-insensitive ASCII comparison for header names and tokens.
 *
 * @param left First text.
 * @param right Second text.
 *
 * @return True when both are equal ignoring ASCII case.
 */
[[nodiscard]] constexpr bool
EqualsAsciiNoCase(std::string_view left, std::string_view right) noexcept {
   if (left.size() != right.size()) {
      return false;
   }

   for (std::size_t i = 0; i < left.size(); ++i) {
      auto const lower = [](char value) constexpr {
         return (value >= 'A' && value <= 'Z') ? static_cast<char>(value - 'A' + 'a') : value;
      };

      if (lower(left.at(i)) != lower(right.at(i))) {
         return false;
      }
   }

   return true;
}

}  // namespace transport
