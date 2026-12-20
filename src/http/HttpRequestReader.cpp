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

#include <jspronet/http/HttpRequestReader.h>

#include <jspronet/core/Error.h>
#include <jspronet/http/HttpResponse.h>

#include <span>
#include <utility>

namespace transport {

Promise<HttpRequest>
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

   return Promise<HttpRequest>{std::move(task)};
}

namespace {

using ReadClock = std::chrono::steady_clock;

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
ExpectDecision
DecideExpect(
  HttpRequestParser const&                  parser,
  HttpRequestReader::ContinueHandler const& on_continue,
  HttpResponse&                             refusal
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

/** @brief Which deadline a request read is currently running against. */
enum class ReadPhase : std::uint8_t {
   /** @brief Waiting for the first byte of a request on a kept-alive connection. */
   IDLE,
   /** @brief The first byte arrived; the header block is being received. */
   HEADER,
   /** @brief The header block is complete; the body is being received. */
   BODY,
};

/** @brief Configured budget for one phase; zero or negative means that phase is unbounded. */
Duration
PhaseBudget(ReadPhase phase, Timeouts const& timeouts) noexcept {
   switch (phase) {
      case ReadPhase::IDLE:
         return timeouts.idle_;
      case ReadPhase::HEADER:
         return timeouts.header_;
      case ReadPhase::BODY:
         break;
   }

   return timeouts.body_;
}

/**
 * @brief Time left until `start + budget`.
 *
 * @param start  When the measured interval began; empty when it does not apply.
 * @param budget Total length of the interval; zero or negative means unbounded.
 * @param now    Current time.
 * @param reason Message for the timeout error.
 *
 * @return The remaining time, or zero when the bound does not apply.
 *
 * @throws TransportError with `ErrorCode::TIMEOUT` when the interval has already elapsed.
 */
Duration
TimeLeft(
  std::optional<ReadClock::time_point> start,
  Duration                             budget,
  ReadClock::time_point                now,
  char const*                          reason
) {
   if (!start || budget <= Duration::zero()) {
      return Duration::zero();
   }

   auto const left = std::chrono::duration_cast<Duration>(*start + budget - now);
   if (left <= Duration::zero()) {
      throw TransportError{ErrorCode::TIMEOUT, reason};
   }

   return left;
}

/**
 * @brief Tracks which phase a request read is in and bounds each read by what is left of it.
 *
 * A deadline has to be absolute to stop a trickle: re-arming with the full budget on every read
 * would let a peer that sends one byte per interval never reach it. The transport is therefore
 * given the smallest of what remains of the current phase and of the whole request.
 */
class RequestDeadlines {
public:
   /**
    * @param timeouts Configured deadlines; empty leaves the transport's per-stall bound only.
    * @param buffered Whether bytes of this request were already received before the first read.
    */
   RequestDeadlines(std::optional<Timeouts> timeouts, bool buffered) noexcept
      : timeouts_{timeouts} {
      if (timeouts_ && buffered) {
         StartPhase(ReadPhase::HEADER);
      }
   }

   /**
    * @brief Arm the transport for the next read; does nothing without configured timeouts.
    *
    * @param socket Connection about to read.
    *
    * @throws TransportError with `ErrorCode::TIMEOUT` when the bound has already elapsed.
    */
   void BeforeRead(AsyncSocket& socket) {
      if (!timeouts_.has_value()) {
         return;
      }
      auto const& configured = timeouts_.value();

      // While idle, every read is bounded afresh by the idle budget. A zero idle timeout means
      // "no idle bound": the header budget then starts with the wait, so a silent peer is still
      // bounded by it.
      if (phase_ == ReadPhase::IDLE) {
         if (configured.idle_ > Duration::zero()) {
            socket.SetReadDeadline(configured.idle_);
            return;
         }

         StartPhase(ReadPhase::HEADER);
      }

      socket.SetReadDeadline(RemainingBudget(configured));
   }

   /** @brief Record that the first byte of the request arrived. */
   void OnBytes() noexcept {
      if (phase_ == ReadPhase::IDLE) {
         StartPhase(ReadPhase::HEADER);
      }
   }

   /**
    * @brief Record that the header block is complete, starting the body budget when one is due.
    *
    * @param request_complete Whether the whole request (empty body included) already arrived.
    */
   void OnHeaders(bool request_complete) noexcept {
      if (!request_complete && phase_ != ReadPhase::BODY) {
         StartPhase(ReadPhase::BODY);
      }
   }

   /**
    * @brief Remove the transport's bound once the request is complete.
    *
    * @param socket Connection whose read deadline is cleared.
    */
   void Finish(AsyncSocket& socket) const {
      if (timeouts_) {
         socket.SetReadDeadline(Duration::zero());
      }
   }

private:
   /** @brief Begin the headers phase, or the body phase when bytes were already buffered. */
   void StartPhase(ReadPhase phase) noexcept {
      phase_         = phase;
      phase_started_ = ReadClock::now();
      if (phase == ReadPhase::HEADER) {
         request_started_ = phase_started_;
      }
   }

   /**
    * @brief Smallest remaining bound that applies to the current phase.
    *
    * @param timeouts Configured deadlines.
    *
    * @return Time the next read may take, zero when no bound applies.
    *
    * @throws TransportError with `ErrorCode::TIMEOUT` when a bound has already elapsed.
    */
   [[nodiscard]] Duration RemainingBudget(Timeouts const& timeouts) const noexcept(false) {
      auto const now    = ReadClock::now();
      auto const budget = PhaseBudget(phase_, timeouts);
      // A zero idle timeout means "no idle bound"; the header budget then starts at once, so a
      // silent peer is still bounded by it.
      if (phase_ == ReadPhase::IDLE && budget <= Duration::zero()) {
         return TimeLeft(
           phase_started_, timeouts.header_, now, "Request phase exceeded its deadline"
         );
      }

      auto remaining = TimeLeft(phase_started_, budget, now, "Request phase exceeded its deadline");
      if (phase_ == ReadPhase::IDLE) {
         return remaining;
      }

      auto const overall =
        TimeLeft(request_started_, timeouts.request_, now, "Request exceeded its overall deadline");
      if (overall > Duration::zero() && (remaining <= Duration::zero() || overall < remaining)) {
         remaining = overall;
      }

      return remaining;
   }

   std::optional<Timeouts>              timeouts_{};
   ReadPhase                            phase_{ReadPhase::IDLE};
   std::optional<ReadClock::time_point> phase_started_{};
   std::optional<ReadClock::time_point> request_started_{};
};

Promise<void>
AnswerExpectationBody(
  std::shared_ptr<AsyncSocket>              socket,
  HttpRequestParser const&                  parser,
  HttpRequestReader::ContinueHandler const& on_continue
) noexcept(false) {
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
Promise<void>
AnswerExpectation(
  std::shared_ptr<AsyncSocket>              socket,
  HttpRequestParser const&                  parser,
  HttpRequestReader::ContinueHandler const& on_continue
) noexcept(false) {
   // The parser is referenced, not copied: the caller awaits this before the parser can go out of
   // scope, and a coroutine cannot return `Promise` itself - the body is a `Promise` coroutine.
   auto task = [&socket, &parser, &on_continue]() {
      return AnswerExpectationBody(socket, parser, on_continue);
   };

   return Promise<void>{std::move(task)};
}

/** @brief Coroutine body of `ConsumeChunk`, split for the usual `Promise` reason. */
Promise<std::optional<HttpRequest>>
ConsumeChunkBody(
  std::shared_ptr<AsyncSocket>              socket,
  HttpRequestParser&                        parser,
  HttpRequestReader::ContinueHandler const& on_continue,
  RequestDeadlines&                         deadlines,
  std::string const&                        input,
  bool&                                     continued
) noexcept(false) {
   std::size_t offset = 0;
   while (offset < input.size()) {
      auto const consumed = parser.Feed(std::span<char const>{input}.subspan(offset));
      if (!consumed) {
         throw TransportError{ErrorCode::INVALID_HTTP, "HTTP parser made no progress"};
      }

      offset += consumed;

      if (!continued && parser.HeaderBlockComplete()) {
         continued = true;

         co_await AnswerExpectation(socket, parser, on_continue);

         deadlines.OnHeaders(parser.Complete());
      }

      if (parser.Complete()) {
         // The exchange's read phases are over: nothing after this belongs to the request, and
         // a WebSocket handler or the response write must not inherit its deadline.
         deadlines.Finish(*socket);

         auto request       = parser.Request();
         request.remaining_ = input.substr(offset);
         co_return request;
      }
   }

   co_return std::nullopt;
}

/**
 * @brief Feed one chunk of received bytes to the parser.
 *
 * @param socket      Connection, for the interim `Expect` response.
 * @param parser      Incremental parser; retains the headers and body seen so far.
 * @param on_continue Application decision for `Expect: 100-continue`; empty means "always
 *                    continue".
 * @param deadlines   Phase tracker, told when the header block completes.
 * @param input       Bytes just received, or handed over by the previous request.
 * @param continued   Whether the interim `Expect` response was already dealt with; updated here.
 *
 * @return A handle resolved with the request once `input` completes it, or `std::nullopt` when
 *         more bytes are needed.
 */
Promise<std::optional<HttpRequest>>
ConsumeChunk(
  std::shared_ptr<AsyncSocket>              socket,
  HttpRequestParser&                        parser,
  HttpRequestReader::ContinueHandler const& on_continue,
  RequestDeadlines&                         deadlines,
  std::string const&                        input,
  bool&                                     continued
) noexcept(false) {
   // Everything but `socket` is referenced, not copied: the caller awaits this before any of it
   // can go out of scope, and a coroutine cannot return `Promise` itself - the body is a
   // `Promise` coroutine.
   auto task = [&socket, &parser, &on_continue, &deadlines, &input, &continued]() {
      return ConsumeChunkBody(socket, parser, on_continue, deadlines, input, continued);
   };

   return Promise<std::optional<HttpRequest>>{std::move(task)};
}

}  // namespace

Promise<std::shared_ptr<RequestStream>>
HttpRequestReader::ReadStream(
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
      return ReadStreamImpl(
        std::move(socket), std::move(on_continue), std::move(prefix), limits, timeouts
      );
   };

   return Promise<std::shared_ptr<RequestStream>>{std::move(task)};
}

Promise<std::shared_ptr<RequestStream>>
HttpRequestReader::ReadStreamImpl(
  std::shared_ptr<AsyncSocket> socket,
  ContinueHandler              on_continue,
  std::string                  prefix,
  Limits                       limits,
  std::optional<Timeouts>      timeouts
) {
   class RequestStreamEnabler : public RequestStream {
   public:
      RequestStreamEnabler(
        std::shared_ptr<AsyncSocket> socket,
        Limits                       limits,
        std::optional<Timeouts>      timeouts
      )
         : RequestStream(std::move(socket), limits, timeouts) {}
   };
   auto stream = std::make_shared<RequestStreamEnabler>(std::move(socket), limits, timeouts);

   co_await stream->ReadHead(std::move(on_continue), std::move(prefix));
   co_return stream;
}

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

   RequestDeadlines deadlines{timeouts, !pending.empty()};

   for (;;) {
      std::string input{};
      if (pending.empty()) {
         deadlines.BeforeRead(*socket);

         input = co_await socket->Read();
         if (input.empty()) {
            throw TransportError{ErrorCode::END_OF_STREAM, "EOF before HTTP request was complete"};
         }

         deadlines.OnBytes();
      } else {
         input   = std::move(pending);
         pending = {};
      }

      auto request =
        co_await ConsumeChunk(socket, parser, on_continue, deadlines, input, continued);

      if (request) {
         co_return std::move(*request);
      }
   }
}

}  // namespace transport
