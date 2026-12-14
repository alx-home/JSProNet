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

#include <jspronet/Error.h>
#include <jspronet/HttpResponse.h>

#include <span>
#include <utility>

namespace transport {

WPromise<HttpRequest>
HttpRequestReader::Read(std::shared_ptr<AsyncSocket> socket, ContinueHandler on_continue) {
   auto task = [socket = std::move(socket), on_continue = std::move(on_continue)]() {
      return ReadImpl(socket, on_continue);
   };

   return WPromise<HttpRequest>{std::move(task)};
}

Promise<HttpRequest>
HttpRequestReader::ReadImpl(std::shared_ptr<AsyncSocket> socket, ContinueHandler on_continue) {
   HttpRequestParser parser;
   bool              continued = false;

   for (;;) {
      auto input = co_await socket->Read();
      if (input.empty()) {
         throw TransportError{ErrorCode::END_OF_STREAM, "EOF before HTTP request was complete"};
      }

      auto const consumed = parser.Feed(std::span<char const>{input});
      if (!consumed) {
         throw TransportError{ErrorCode::INVALID_HTTP, "HTTP parser made no progress"};
      }

      // RFC 9110 10.1.1: a peer that sent `Expect: 100-continue` is waiting for the interim
      // response before transmitting its body. The header block is complete here and the body is
      // not, which is the only moment the answer is both meaningful and early enough to save the
      // upload.
      if (!continued && parser.HeaderBlockComplete()) {
         continued = true;

         auto const& headers = parser.Headers();
         auto const  expect  = headers.Get(Header::EXPECT);
         if (expect && EqualsAsciiNoCase(*expect, "100-continue")) {
            bool accept = true;
            if (on_continue) {
               accept = on_continue(headers);
            }

            if (!accept) {
               co_await socket->Write(
                 HttpResponse::Text(Status::EXPECTATION_FAILED, "Expectation Failed").Serialize()
               );
               throw TransportError{ErrorCode::INVALID_HTTP, "Expect: 100-continue was refused"};
            }

            co_await socket->Write(std::string{"HTTP/1.1 100 Continue\r\n\r\n"});
         }
      }

      if (parser.Complete()) {
         auto request       = parser.Request();
         request.remaining_ = input.substr(consumed);
         co_return request;
      }
   }
}

}  // namespace transport
