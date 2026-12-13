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
#include <charconv>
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

   size += content_length.size() + 2 + body_.size();

   std::string result{};
   result.reserve(size);

   std::array<char, 3> code_buffer{};
   result.append("HTTP/1.1 ")
     .append(FormatCode(Code(), code_buffer))
     .append(" ")
     .append(phrase)
     .append("\r\n");

   for (auto const& [name, value] : headers_) {
      result.append(name).append(": ").append(value).append("\r\n");
   }

   result += content_length;
   result.append("\r\n").append(body_);
   return result;
}

}  // namespace transport
