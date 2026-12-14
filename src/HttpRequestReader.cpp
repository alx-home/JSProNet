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

HttpRequestReader::ExpectDecision
HttpRequestReader::DecideExpect(
  HttpRequestParser const& parser,
  ContinueHandler const&   on_continue,
  HttpResponse&            refusal
) {
   auto const& headers = parser.Headers();
   auto const  expect  = headers.Get(Header::EXPECT);
   if (!expect || !EqualsAsciiNoCase(*expect, "100-continue")) {
      return ExpectDecision::SKIP;
   }

   if (on_continue && !on_continue(headers)) {
      refusal = HttpResponse::Text(Status::EXPECTATION_FAILED, "Expectation Failed");
      return ExpectDecision::REFUSE;
   }

   return ExpectDecision::CONTINUE;
}

WPromise<HttpRequest>
HttpRequestReader::Read(
  std::shared_ptr<AsyncSocket> socket,
  ContinueHandler              on_continue,
  std::string                  prefix
) {
   auto task = [socket      = std::move(socket),
                on_continue = std::move(on_continue),
                prefix      = std::move(prefix)]() mutable {
      return ReadImpl(socket, on_continue, std::move(prefix));
   };

   return WPromise<HttpRequest>{std::move(task)};
}

Promise<HttpRequest>
HttpRequestReader::ReadImpl(
  std::shared_ptr<AsyncSocket> socket,
  ContinueHandler              on_continue,
  std::string                  prefix
) {
   HttpRequestParser parser;
   bool              continued = false;

   // Bytes the previous request left in the socket belong to this one: a pipelined peer sends
   // several requests in one segment. Feeding them before touching the socket is what makes that
   // work instead of stalling the peer for ever.
   auto pending = std::move(prefix);

   for (;;) {
      std::string input{};
      if (!pending.empty()) {
         input   = std::move(pending);
         pending = {};
      } else {
         input = co_await socket->Read();
         if (input.empty()) {
            throw TransportError{ErrorCode::END_OF_STREAM, "EOF before HTTP request was complete"};
         }
      }

      std::size_t offset = 0;
      while (offset < input.size()) {
         auto const consumed = parser.Feed(std::span<char const>{input}.subspan(offset));
         if (!consumed) {
            throw TransportError{ErrorCode::INVALID_HTTP, "HTTP parser made no progress"};
         }

         offset += consumed;

         if (!continued && parser.HeaderBlockComplete()) {
            continued = true;

            HttpResponse refusal{};
            switch (DecideExpect(parser, on_continue, refusal)) {
               case ExpectDecision::SKIP:
                  break;

               case ExpectDecision::REFUSE:
                  co_await socket->Write(refusal.Serialize());
                  throw TransportError{ErrorCode::INVALID_HTTP, "Expect: 100-continue was refused"};

               case ExpectDecision::CONTINUE:
                  co_await socket->Write(std::string{"HTTP/1.1 100 Continue\r\n\r\n"});
                  break;
            }
         }

         if (parser.Complete()) {
            auto request       = parser.Request();
            request.remaining_ = input.substr(offset);
            co_return request;
         }
      }
   }
}

}  // namespace transport
