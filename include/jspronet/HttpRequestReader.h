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

#include "AsyncSocket.h"
#include "HttpRequestParser.h"
#include "HttpResponse.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace transport {

/**
 * @brief Reads one HTTP request from an asynchronous socket.
 */
class HttpRequestReader {
public:
   /**
    * @brief Called once the header block of a request with `Expect: 100-continue` has arrived.
    *
    * Returning `true` sends the interim `100 Continue` so the peer transmits its body; returning
    * `false` sends `417 Expectation Failed` and closes. The callback runs before the body is read,
    * which is the whole point: a server can reject an upload it does not want without receiving it.
    */
   using ContinueHandler = std::function<bool(HttpRequest const& headers)>;

   /**
    * @brief Read one request, preserving bytes after its headers.
    *
    * @param socket Connection to read from.
    * @param on_continue Optional `Expect: 100-continue` decision, see `ContinueHandler`. When
    * empty, the interim response is sent automatically, which matches what every HTTP/1.1 server
    *        does by default.
    * @param prefix Bytes already received for this request, consumed before anything is read from
    *        the socket.
    * @param limits Size limits applied while parsing: header block, body and trailers. Pass the
    *        server's `Limits`, or the parser falls back to `Limits::Default()` and a configured
    *        smaller body limit is never enforced on this path.
    * @param timeouts When set, the request is bounded as a whole: `idle_` bounds the wait for its
    *        first byte, `header_` the time from that byte to a complete header block, `body_` the
    *        time to a complete body, and `request_` caps both from the first byte. Without it the
    *        transport's per-stall timeout is the only bound, which a peer trickling one byte per
    *        stall can evade indefinitely - a caller serving untrusted peers should pass its
    *        `Timeouts`.
    *
    * @return The complete request, body included.
    *
    * @note A pipelined peer sends several requests in one segment, so the bytes after the first
    *       request's body are not garbage: they belong to the next request and must be handed back
    *       as `prefix` on the following call. Dropping them stalls the peer for ever.
    * @note Rejects with `std::system_error`/`TransportError` on EOF, a parse error or a deadline.
    */
   static WPromise<HttpRequest> Read(
     std::shared_ptr<AsyncSocket> socket,
     ContinueHandler              on_continue = {},
     std::string                  prefix      = {},
     Limits                       limits      = Limits::Default(),
     std::optional<Timeouts>      timeouts    = std::nullopt
   );

private:
   /** @brief What the reader must do once it has the request headers of an `Expect` request. */
   enum class ExpectDecision {
      /** @brief No `Expect: 100-continue`, so nothing is written and the body is read normally. */
      SKIP,
      /** @brief Answer `100 Continue` and read the body. */
      CONTINUE,
      /** @brief Answer `417 Expectation Failed`, refuse the upload and close. */
      REFUSE,
   };

   /**
    * @brief Decide how to answer an `Expect` request, without performing any I/O.
    *
    * Kept separate from the coroutine so the decision reads as a decision: RFC 9110 10.1.1 makes
    * the moment the header block completes the only one where the answer is both meaningful and
    * early enough to save the upload.
    *
    * @param parser Parser holding the completed header block.
    * @param on_continue Application decision; empty means "always continue".
    * @param refusal Receives the response to write when the answer is `REFUSE`.
    *
    * @return What the reader must write before reading the body.
    */
   static ExpectDecision DecideExpect(
     HttpRequestParser const& parser,
     ContinueHandler const&   on_continue,
     HttpResponse&            refusal
   );

   /**
    * @brief Write the interim `100 Continue` or the `417` refusal an `Expect` request calls for.
    *
    * @param socket Connection to answer on.
    * @param parser Parser holding the completed header block.
    * @param on_continue Application decision; empty means "always continue".
    *
    * @return A handle resolved once the interim response is written.
    *
    * @throws TransportError when the upload was refused, after the `417` was written.
    */
   static WPromise<void> AnswerExpectation(
     std::shared_ptr<AsyncSocket> socket,
     HttpRequestParser const&     parser,
     ContinueHandler const&       on_continue
   ) noexcept(false);

   /** @brief Coroutine body of `AnswerExpectation`, split for the usual `WPromise` reason. */
   static Promise<void> AnswerExpectationBody(
     std::shared_ptr<AsyncSocket> socket,
     HttpRequestParser const&     parser,
     ContinueHandler const&       on_continue
   ) noexcept(false);

   /** @brief Keep the socket and incremental parser alive across read suspensions. */
   static Promise<HttpRequest> ReadImpl(
     std::shared_ptr<AsyncSocket> socket,
     ContinueHandler              on_continue,
     std::string                  prefix,
     Limits                       limits,
     std::optional<Timeouts>      timeouts
   );
};

}  // namespace transport
