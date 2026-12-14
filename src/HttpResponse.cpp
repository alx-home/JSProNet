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

#include <jspronet/HttpResponse.h>

#include <array>
#include <algorithm>
#include <charconv>
#include <ctime>
#include <mutex>
#include <stdexcept>
#include <string_view>

namespace transport {
namespace {

/** @brief Format the status code into a caller-provided buffer, avoiding an allocation. */
std::string_view
FormatCode(std::uint16_t code, std::array<char, 3>& buffer) noexcept {
   auto const result = std::to_chars(buffer.data(), buffer.data() + buffer.size(), code);
   return std::string_view{buffer.data(), static_cast<std::size_t>(result.ptr - buffer.data())};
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
   static std::mutex  s__mutex{};
   static std::string s__cached{};
   static std::time_t s__second{0};

   auto const now = std::time(nullptr);

   std::scoped_lock lock{s__mutex};
   if (now != s__second || s__cached.empty()) {
      std::tm utc{};
#ifdef _WIN32
      gmtime_s(&utc, &now);
#else
      gmtime_r(&now, &utc);
#endif
      // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT". `strftime` with a fixed locale-independent
      // format is safe here because every field is numeric except the day and month names, which
      // are mandated to be English abbreviations.
      std::array<char, 32> buffer{};
      auto const           written =
        std::strftime(buffer.data(), buffer.size(), "%a, %d %b %Y %H:%M:%S GMT", &utc);
      s__cached.assign(buffer.data(), written);
      s__second = now;
   }

   return s__cached;
}

std::string
HttpResponse::Serialize() const noexcept(false) {
   auto const phrase = Phrase();
   if (phrase.find_first_of("\r\n") != std::string::npos) {
      throw std::invalid_argument("Invalid HTTP reason phrase");
   }

   // Validate and size in one pass, then build the whole response in a single allocation: without
   // the reservation, appending a large body makes the string grow by doubling, which copies
   // everything written so far several times.
   std::size_t size = std::string_view{"HTTP/1.1 "}.size() + 3 + 1 + phrase.size() + 2;
   for (auto const& [name, value] : headers_) {
      if (
        name.empty() || (name.find_first_of(":\r\n") != std::string::npos)
        || (value.find_first_of("\r\n") != std::string::npos)
      ) {
         throw std::invalid_argument("Invalid HTTP response header");
      }

      size += name.size() + 2 + value.size() + 2;
   }

   std::string content_length{};
   content_length.reserve(std::string_view{"Content-Length: "}.size() + 20 + 2);
   if (include_content_length_) {
      content_length.append("Content-Length: ").append(std::to_string(body_.size())).append("\r\n");
   }

   // RFC 9110 6.6.1: a server generates a `Date` on every response except 1xx. Skipped when the
   // caller already set one, so an application that wants to be explicit is not overridden.
   auto const has_date = std::ranges::any_of(headers_, [](auto const& header) {
      return EqualsAsciiNoCase(header.first, "date");
   });
   auto const date     = StatusClass(status_) == 1 || has_date ? std::string_view{} : HttpDate();
   auto const date_line =
     date.empty() ? std::string{} : std::string{"Date: "} + std::string{date} + "\r\n";

   size += content_length.size() + date_line.size() + 2 + body_.size();

   std::string result{};
   result.reserve(size);

   std::array<char, 3> code_buffer{};
   result.append("HTTP/1.1 ")
     .append(FormatCode(Code(), code_buffer))
     .append(" ")
     .append(phrase)
     .append("\r\n")
     .append(date_line);

   for (auto const& [name, value] : headers_) {
      result.append(name).append(": ").append(value).append("\r\n");
   }

   result += content_length;
   result.append("\r\n").append(body_);
   return result;
}

}  // namespace transport
