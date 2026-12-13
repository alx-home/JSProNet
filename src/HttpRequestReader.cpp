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

#include <jspronet/HttpRequestReader.h>

#include <stdexcept>
#include <span>
#include <utility>

namespace transport {

WPromise<HttpRequest>
HttpRequestReader::Read(std::shared_ptr<AsyncSocket> socket) {
   auto task = [socket = std::move(socket)] { return ReadImpl(socket); };
   return WPromise<HttpRequest>{std::move(task)};
}

Promise<HttpRequest>
HttpRequestReader::ReadImpl(std::shared_ptr<AsyncSocket> socket) {
   HttpRequestParser parser;
   for (;;) {
      auto input = co_await socket->Read();
      if (input.empty()) {
         throw std::runtime_error("EOF before HTTP request was complete");
      }

      auto const consumed = parser.Feed(std::span<char const>{input});
      if (!consumed) {
         throw std::runtime_error("HTTP parser made no progress");
      }

      if (parser.Complete()) {
         auto request       = parser.Request();
         request.remaining_ = input.substr(consumed);
         co_return request;
      }
   }
}

}  // namespace transport
