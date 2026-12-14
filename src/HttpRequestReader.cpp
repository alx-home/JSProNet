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
  std::string                  prefix,
  Limits                       limits,
  std::optional<Timeouts>      timeouts
) {
   auto task = [socket      = std::move(socket),
                on_continue = std::move(on_continue),
                prefix      = std::move(prefix),
                limits,
                timeouts]() mutable {
      return ReadImpl(socket, on_continue, std::move(prefix), limits, timeouts);
   };

   return WPromise<HttpRequest>{std::move(task)};
}

namespace {

using ReadClock = std::chrono::steady_clock;

/** @brief Which deadline a request read is currently running against. */
enum class ReadPhase : std::uint8_t {
   /** @brief Waiting for the first byte of a request on a kept-alive connection. */
   IDLE,
   /** @brief The first byte arrived; the header block is being received. */
   HEADER,
   /** @brief The header block is complete; the body is being received. */
   BODY,
};

/**
 * @brief Arm the transport for the next read of @p phase, with the time already spent deducted.
 *
 * A deadline has to be absolute to stop a trickle: re-arming with the full budget on every read
 * would let a peer that sends one byte per interval never reach it. The transport is therefore
 * given what is left of the phase and of the overall request budget.
 *
 * @param socket     Connection about to read.
 * @param phase      Current phase.
 * @param phase_at   When the current phase started.
 * @param request_at When the first byte of the request arrived; empty while idle.
 * @param timeouts   Configured deadlines.
 *
 * @throws TransportError with `ErrorCode::TIMEOUT` when the overall request deadline has passed.
 */
void
ArmReadDeadline(
  std::shared_ptr<AsyncSocket> const&  socket,
  ReadPhase                            phase,
  std::optional<ReadClock::time_point> phase_at,
  std::optional<ReadClock::time_point> request_at,
  Timeouts const&                      timeouts
) {
   auto const phase_budget = phase == ReadPhase::IDLE     ? timeouts.idle_
                             : phase == ReadPhase::HEADER ? timeouts.header_
                                                          : timeouts.body_;
   auto const now          = ReadClock::now();

   // Start from the phase budget (zero or negative means that phase is unbounded) and keep the
   // smallest remaining bound found: each bound is already "what is left", not a total.
   auto budget = phase_budget;
   if (phase != ReadPhase::IDLE && budget > Duration::zero() && phase_at) {
      auto const left = std::chrono::duration_cast<Duration>(*phase_at + budget - now);
      if (left <= Duration::zero()) {
         throw TransportError{ErrorCode::TIMEOUT, "Request phase exceeded its deadline"};
      }

      budget = left;
   }

   if (phase != ReadPhase::IDLE && timeouts.request_ > Duration::zero() && request_at) {
      auto const left = std::chrono::duration_cast<Duration>(*request_at + timeouts.request_ - now);
      if (left <= Duration::zero()) {
         throw TransportError{ErrorCode::TIMEOUT, "Request exceeded its overall deadline"};
      }

      if (budget <= Duration::zero() || left < budget) {
         budget = left;
      }
   }

   socket->SetReadDeadline(budget > Duration::zero() ? budget : Duration::zero());
}

}  // namespace

Promise<HttpRequest>
HttpRequestReader::ReadImpl(
  std::shared_ptr<AsyncSocket> socket,
  ContinueHandler              on_continue,
  std::string                  prefix,
  Limits                       limits,
  std::optional<Timeouts>      timeouts
) {
   HttpRequestParser parser{limits};
   bool              continued = false;

   // Bytes the previous request left in the socket belong to this one: a pipelined peer sends
   // several requests in one segment. Feeding them before touching the socket is what makes that
   // work instead of stalling the peer for ever.
   auto pending = std::move(prefix);

   // Without configured timeouts the transport's per-stall bound is the only limit, which is what
   // callers that did not ask for deadlines have always had.
   auto const bounded = timeouts.has_value();
   ReadPhase  phase   = pending.empty() ? ReadPhase::IDLE : ReadPhase::HEADER;
   std::optional<ReadClock::time_point> phase_at{};
   std::optional<ReadClock::time_point> request_at{};
   if (bounded && phase == ReadPhase::HEADER) {
      phase_at   = ReadClock::now();
      request_at = phase_at;
   }

   for (;;) {
      std::string input{};
      if (!pending.empty()) {
         input   = std::move(pending);
         pending = {};
      } else {
         if (bounded) {
            // A configured idle timeout of zero means "no idle bound"; the header budget then
            // starts at once, so a silent peer is still bounded by it.
            if (phase == ReadPhase::IDLE && !phase_at && timeouts->idle_ <= Duration::zero()) {
               phase      = ReadPhase::HEADER;
               phase_at   = ReadClock::now();
               request_at = phase_at;
            }

            ArmReadDeadline(socket, phase, phase_at, request_at, *timeouts);
         }

         input = co_await socket->Read();
         if (input.empty()) {
            throw TransportError{ErrorCode::END_OF_STREAM, "EOF before HTTP request was complete"};
         }

         if (phase == ReadPhase::IDLE) {
            phase      = ReadPhase::HEADER;
            phase_at   = ReadClock::now();
            request_at = phase_at;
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

            if (!parser.Complete() && phase != ReadPhase::BODY) {
               phase    = ReadPhase::BODY;
               phase_at = ReadClock::now();
            }
         }

         if (parser.Complete()) {
            // The exchange's read phases are over: nothing after this belongs to the request, and
            // a WebSocket handler or the response write must not inherit its deadline.
            if (bounded) {
               socket->SetReadDeadline(Duration::zero());
            }

            auto request       = parser.Request();
            request.remaining_ = input.substr(offset);
            co_return request;
         }
      }
   }
}

}  // namespace transport
