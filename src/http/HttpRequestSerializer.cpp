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

#include <jspronet/http/HttpRequestSerializer.h>

#include <algorithm>
#include <stdexcept>
#include <string_view>

namespace transport {
namespace {

bool
BodyMethod(Method method) noexcept {
   return method == Method::POST || method == Method::PUT || method == Method::PATCH
          || method == Method::DEL;
}

bool
HasHeader(HttpRequest const& request, std::string_view name) {
   return std::ranges::any_of(request.headers_, [name](auto const& header) {
      return EqualsAsciiNoCase(header.first, name);
   });
}

}  // namespace

std::string
SerializeHttpRequest(HttpRequest const& request, bool include_content_length) noexcept(false) {
   auto method = MethodName(request.method_);
   if (method.empty() && request.method_ == Method::UNKNOWN) {
      method = request.method_raw_;
   }
   if (method.empty()) {
      throw std::invalid_argument("HTTP request method is empty");
   }
   for (char const value : method) {
      if (!((value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z')
            || (value >= '0' && value <= '9') || value == '-' || value == '_')) {
         throw std::invalid_argument("Invalid HTTP request method");
      }
   }

   if (request.target_.empty()) {
      throw std::invalid_argument("HTTP request target is empty");
   }
   if (request.target_.front() != '/' && request.target_ != "*") {
      throw std::invalid_argument("HTTP request target must be origin-form");
   }
   for (char const value : request.target_) {
      if (static_cast<unsigned char>(value) <= 0x20 || value == 0x7f) {
         throw std::invalid_argument("Invalid HTTP request target");
      }
   }

   std::size_t size = method.size() + 1 + request.target_.size() + 1 + 8 + 2;
   for (auto const& [name, value] : request.headers_) {
      if (
        name.empty() || name.find_first_of(":\r\n") != std::string::npos
        || value.find_first_of("\r\n") != std::string::npos
      ) {
         throw std::invalid_argument("Invalid HTTP request header");
      }
      size += name.size() + 2 + value.size() + 2;
   }

   auto const add_length =
     include_content_length && !HasHeader(request, "content-length")
     && !HasHeader(request, "transfer-encoding")
     && (BodyMethod(request.method_) || !request.body_.empty());
   auto const length_text = std::to_string(request.body_.size());
   if (add_length) {
      size += std::string_view{"Content-Length: "}.size() + length_text.size() + 2;
   }
   size += 2 + request.body_.size();

   std::string result{};
   result.reserve(size);
   result.append(method).append(" ").append(request.target_).append(" HTTP/1.1\r\n");
   for (auto const& [name, value] : request.headers_) {
      result.append(name).append(": ").append(value).append("\r\n");
   }
   if (add_length) {
      result.append("Content-Length: ").append(length_text).append("\r\n");
   }
   result.append("\r\n").append(request.body_);

   return result;
}

}  // namespace transport
