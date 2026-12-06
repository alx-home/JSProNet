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

#include <stdexcept>

namespace transport {

std::string
HttpResponse::Serialize() const {
   if (status_.find_first_of("\r\n") != std::string::npos) {
      throw std::invalid_argument("Invalid HTTP status line");
   }

   std::string result{"HTTP/1.1 " + status_ + "\r\n"};
   for (auto const& [name, value] : headers_) {
      if (
        name.empty() || (name.find_first_of(":\r\n") != std::string::npos)
        || (value.find_first_of("\r\n") != std::string::npos)
      ) {
         throw std::invalid_argument("Invalid HTTP response header");
      }

      result += name + ": " + value + "\r\n";
   }

   if (include_content_length_) {
      result += "Content-Length: " + std::to_string(body_.size()) + "\r\n";
   }

   result += "\r\n";
   result += body_;
   return result;
}

}  // namespace transport
