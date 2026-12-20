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

#include <jspronet/http/HttpResponse.h>

#include <array>
#include <memory>
#include <span>
#include <algorithm>
#include <charconv>
#include <ctime>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string_view>

namespace transport {
namespace {

/** @brief `123 ` status code and reason phrase separator prefix. */
constexpr std::string_view STATUS_PREFIX{"HTTP/1.1 "};
/** @brief Separator between the reason phrase and the first header line. */
constexpr std::string_view LINE_END{"\r\n"};
/** @brief Prefix of the generated `Date` header line. */
constexpr std::string_view DATE_PREFIX{"Date: "};
/** @brief Prefix of the generated `Content-Length` header line. */
constexpr std::string_view LENGTH_PREFIX{"Content-Length: "};

/** @brief Decimal digits needed for the largest `std::size_t` value. */
constexpr std::size_t MAX_SIZE_T_DIGITS = 20;
/** @brief Size of the buffer holding the formatted `Date` header value. */
constexpr std::size_t DATE_BUFFER_BYTES = 32;

/** @brief Format the status code into a caller-provided buffer, avoiding an allocation. */
std::string_view
FormatCode(std::uint16_t code, std::array<char, 3>& buffer) noexcept {
   auto const view   = std::span{buffer};
   auto const result = std::to_chars(view.data(), std::to_address(view.end()), code);
   return std::string_view{view.data(), static_cast<std::size_t>(result.ptr - view.data())};
}

/**
 * @brief Validate the caller's headers and total the bytes their lines occupy.
 *
 * @param headers Headers as set by the caller.
 *
 * @return Bytes of every `name: value\r\n` line.
 *
 * @throws std::invalid_argument when a name is empty or a name or value contains a line break or
 *         a colon in a name - the shapes that split one response into two.
 */
std::size_t
HeaderLinesSize(std::vector<std::pair<std::string, std::string>> const& headers) {
   auto size = std::size_t{0};
   for (auto const& [name, value] : headers) {
      if (
        name.empty() || name.find_first_of(":\r\n") != std::string::npos
        || value.find_first_of("\r\n") != std::string::npos
      ) {
         throw std::invalid_argument("Invalid HTTP response header");
      }

      size += name.size() + 2 + value.size() + LINE_END.size();
   }

   return size;
}

/** @brief Whether the caller already supplied a `Date` header. */
bool
HasDateHeader(std::vector<std::pair<std::string, std::string>> const& headers) noexcept {
   return std::ranges::any_of(headers, [](auto const& header) {
      return EqualsAsciiNoCase(header.first, "date");
   });
}

/**
 * @brief `Content-Length: N` for @p length, formatted into @p buffer without allocating.
 *
 * @param length Body size in bytes.
 * @param buffer Stack storage sized for the prefix plus the largest `size_t` decimal.
 *
 * @return View over the formatted line, without its line terminator.
 */
std::string_view
FormatContentLength(std::size_t length, std::span<char> buffer) noexcept {
   std::ranges::copy(LENGTH_PREFIX, buffer.begin());
   auto const tail   = buffer.subspan(LENGTH_PREFIX.size());
   auto const digits = std::to_chars(tail.data(), std::to_address(tail.end()), length);

   return std::string_view{buffer.data(), static_cast<std::size_t>(digits.ptr - buffer.data())};
}

/**
 * @brief Bytes an optional header line adds: zero when its value is empty, the whole line
 * otherwise.
 *
 * @param prefix Fixed line prefix such as `Date: `.
 * @param value Header value; empty when the line is omitted.
 *
 * @return Line length in bytes, including `\r\n`.
 */
std::size_t
OptionalLineSize(std::string_view prefix, std::string_view value) noexcept {
   return value.empty() ? 0 : prefix.size() + value.size() + LINE_END.size();
}

/** @brief Append one `name: value` header line. */
void
AppendLine(std::string& out, std::string_view name, std::string_view value) {
   out.append(name).append(": ").append(value).append(LINE_END);
}

}  // namespace

/**
 * @brief Current time as an RFC 9110 IMF-fixdate.
 *
 * RFC 9110 6.6.1 requires a `Date` on every response a server generates (except 1xx), and a
 * response without one is a conformance failure that caches and clients act on: they fall back to
 * the `Last-Modified` of something else, or to their own clock, which is how a stale object gets
 * served.
 *
 * Formatted at most once per second and shared: the value only changes on a second boundary, so
 * doing the `gmtime`/`strftime` work per response would be pure waste on the hot path. The cache is
 * guarded because responses are serialized from handler threads.
 *
 * @return The current time, for example `Sun, 06 Nov 1994 08:49:37 GMT`.
 */
std::string_view
HttpDate() noexcept {
   // Formatted at most once per second and shared: the value only changes on a second boundary, so
   // doing the `gmtime`/`strftime` work per response would be waste on the hot path. The cache is
   // guarded because responses are serialized from handler threads.
   struct Cache {
      std::mutex  mutex_{};
      std::string value_{};
      std::time_t second_{0};
   };

   try {
      static std::shared_ptr<Cache> const CACHE = std::make_shared<Cache>();

      auto const now = std::time(nullptr);

      std::scoped_lock lock{CACHE->mutex_};
      if (now != CACHE->second_ || CACHE->value_.empty()) {
         std::tm utc{};
#ifdef _WIN32
         if (gmtime_s(&utc, &now) != 0) {
            return CACHE->value_;
         }
#else
         if (gmtime_r(&now, &utc) == nullptr) {
            return CACHE->value_;
         }
#endif
         // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT". `strftime` with a fixed locale-independent
         // format is safe here because every field is numeric except the day and month names, which
         // are mandated to be English abbreviations.
         std::array<char, DATE_BUFFER_BYTES> buffer{};
         auto const                          written =
           std::strftime(buffer.data(), buffer.size(), "%a, %d %b %Y %H:%M:%S GMT", &utc);
         CACHE->value_.assign(buffer.data(), written);
         CACHE->second_ = now;
      }

      return CACHE->value_;
   } catch (...) {
      // A missing Date header is better than terminating a handler: formatting is best-effort.
      return {};
   }
}

std::string
HttpResponse::Serialize() const noexcept(false) {
   auto const phrase = Phrase();
   if (phrase.find_first_of("\r\n") != std::string::npos) {
      throw std::invalid_argument("Invalid HTTP reason phrase");
   }

   // RFC 9110 6.6.1: a server generates a `Date` on every response except 1xx. Skipped when the
   // caller already set one, so an application that wants to be explicit is not overridden.
   // `HttpDate()` returns a cached view, so this costs no allocation.
   auto const date =
     StatusClass(status_) == 1 || HasDateHeader(headers_) ? std::string_view{} : HttpDate();

   // `Content-Length` is formatted into a stack buffer rather than through `std::to_string`: that
   // returns a `std::string`, which allocates once per response for at most twenty characters. The
   // buffer is sized for the prefix plus the largest `size_t` decimal, so the write cannot
   // overflow.
   std::array<char, LENGTH_PREFIX.size() + MAX_SIZE_T_DIGITS> length_buffer{};
   auto const length_view = include_content_length_
                              ? FormatContentLength(body_.size(), length_buffer)
                              : std::string_view{};

   // Validate and size in one pass, then build the whole response in a single allocation: without
   // the reservation, appending a large body makes the string grow by doubling, which copies
   // everything written so far several times.
   //
   // The `Date` line is counted here rather than assembled into a temporary string first. Building
   // one cost two allocations plus a copy per response - about a third of the time a 4 KiB response
   // took to serialize - which is a lot to pay for ten bytes of header on the hot path.
   auto const size = STATUS_PREFIX.size() + 3 + 1 + phrase.size() + LINE_END.size()
                     + HeaderLinesSize(headers_) + OptionalLineSize(DATE_PREFIX, date)
                     + OptionalLineSize({}, length_view) + LINE_END.size() + body_.size();

   std::string result{};
   result.reserve(size);

   std::array<char, 3> code_buffer{};
   result.append(STATUS_PREFIX)
     .append(FormatCode(Code(), code_buffer))
     .append(" ")
     .append(phrase)
     .append(LINE_END);
   if (!date.empty()) {
      result.append(DATE_PREFIX).append(date).append(LINE_END);
   }

   for (auto const& [name, value] : headers_) {
      AppendLine(result, name, value);
   }

   if (!length_view.empty()) {
      result.append(length_view).append(LINE_END);
   }

   result.append(LINE_END).append(body_);
   return result;
}

}  // namespace transport
