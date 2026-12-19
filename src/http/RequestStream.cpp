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

#include <jspronet/http/RequestStream.h>

#include <jspronet/core/Error.h>
#include <jspronet/http/HttpResponse.h>

#include <chrono>
#include <utility>

namespace transport {
namespace {

bool
HasChunkedCoding(std::string_view value) noexcept {
   while (!value.empty()) {
      auto const comma = value.find(',');
      auto       part  = value.substr(0, comma);
      while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) {
         part.remove_prefix(1);
      }

      while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) {
         part.remove_suffix(1);
      }

      if (EqualsAsciiNoCase(part, "chunked")) {
         return true;
      }

      if (comma == std::string_view::npos) {
         break;
      }

      value.remove_prefix(comma + 1);
   }

   return false;
}

bool
HasNonZeroLength(std::string_view value) noexcept {
   for (char const character : value) {
      if (character != ' ' && character != '\t' && character != '0') {
         return true;
      }
   }

   return false;
}

bool
HasRequestBody(HttpRequest const& head, bool parser_complete) noexcept {
   if (parser_complete || head.method_ == Method::HEAD || head.upgrade_) {
      return false;
   }

   if (auto const transfer = head.Get(Header::TRANSFER_ENCODING); transfer) {
      return HasChunkedCoding(*transfer);
   }

   if (auto const length = head.Get(Header::CONTENT_LENGTH); length) {
      return HasNonZeroLength(*length);
   }

   return false;
}

Duration
PositiveBudget(Duration budget) noexcept {
   return budget > Duration::zero() ? budget : Duration::zero();
}

/** @brief Arm the header-phase deadline on a socket, when one is configured. */
void
ArmHeaderDeadline(AsyncSocket& socket, std::optional<Timeouts> const& timeouts) {
   if (!timeouts) {
      return;
   }

   auto const budget = PositiveBudget(timeouts->header_);
   if (budget > Duration::zero()) {
      socket.SetReadDeadline(budget);
   }
}

/** @brief Whether the parser has finished reading the request head. */
bool
HeadersDone(HttpRequestParser const& parser) noexcept {
   return parser.HeaderBlockComplete() || parser.Complete();
}

/** @brief Whether the peer waits for `100 Continue` before sending its body. */
bool
ExpectsContinue(HttpRequest const& head) noexcept {
   auto const expect = head.Get(Header::EXPECT);
   return expect && EqualsAsciiNoCase(*expect, "100-continue");
}

/** @brief Whether the application accepts the upload. */
bool
AcceptsUpload(std::function<bool(HttpRequest const&)> const& on_continue, HttpRequest const& head) {
   return !on_continue || on_continue(head);
}

/** @brief Answer an `Expect: 100-continue` request. */
WPromise<void>
AnswerExpect(std::shared_ptr<AsyncSocket> socket, bool proceed) {
   return WPromise<void>{[socket = std::move(socket), proceed]() -> Promise<void> {
      if (!proceed) {
         co_await socket->Write(
           HttpResponse::Text(Status::EXPECTATION_FAILED, "Expectation Failed").Serialize()
         );
         throw TransportError{ErrorCode::INVALID_HTTP, "Expect: 100-continue was refused"};
      }

      co_await socket->Write(std::string{"HTTP/1.1 100 Continue\r\n\r\n"});
   }};
}

}  // namespace

RequestStream::RequestStream(
  std::shared_ptr<AsyncSocket> socket,
  Limits                       limits,
  std::optional<Timeouts>      timeouts
)
   : socket_{std::move(socket)}
   , parser_{limits, true}
   , timeouts_{timeouts} {}

RequestStream::~RequestStream() = default;

void
RequestStream::ArmReadDeadline() {
   if (!timeouts_) {
      return;
   }
   if (!deadline_) {
      auto       budget  = PositiveBudget(timeouts_->body_);
      auto const request = PositiveBudget(timeouts_->request_);
      if (request > Duration::zero() && (budget <= Duration::zero() || request < budget)) {
         budget = request;
      }

      if (budget <= Duration::zero()) {
         return;
      }

      deadline_ = std::chrono::steady_clock::now() + budget;
   }

   auto const left =
     std::chrono::duration_cast<Duration>(*deadline_ - std::chrono::steady_clock::now());
   if (left <= Duration::zero()) {
      throw TransportError{ErrorCode::TIMEOUT, "Request body exceeded its deadline"};
   }
   socket_->SetReadDeadline(left);
}

void
RequestStream::ClearReadDeadline() noexcept {
   if (timeouts_) {
      socket_->SetReadDeadline(Duration::zero());
   }
}

std::string
RequestStream::TakeRemaining() {
   return std::exchange(pending_, std::string{});
}

HttpRequest
RequestStream::TakeUpgradeRequest() {
   HttpRequest result = head_;
   result.remaining_  = std::exchange(pending_, std::string{});
   return result;
}

WPromise<void>
RequestStream::ReadHead(std::function<bool(HttpRequest const&)> on_continue, std::string prefix) {
   return WPromise<void>{[self        = shared_from_this(),
                          on_continue = std::move(on_continue),
                          prefix      = std::move(prefix)]() mutable {
      return ReadHeadImpl(std::move(self), std::move(on_continue), std::move(prefix));
   }};
}

Promise<void>
RequestStream::ReadHeadImpl(
  std::shared_ptr<RequestStream>          self,
  std::function<bool(HttpRequest const&)> on_continue,
  std::string                             prefix
) {
   ArmHeaderDeadline(*self->socket_, self->timeouts_);

   auto pending = std::move(prefix);
   for (;;) {
      if (pending.empty()) {
         auto input = co_await self->socket_->Read();
         if (input.empty()) {
            self->ClearReadDeadline();
            throw TransportError{ErrorCode::END_OF_STREAM, "EOF before HTTP request was complete"};
         }

         pending = std::move(input);
      }

      auto const consumed = self->parser_.Feed(pending);
      pending.erase(0, consumed);

      if (HeadersDone(self->parser_)) {
         break;
      }

      if (consumed == 0) {
         self->ClearReadDeadline();
         throw TransportError{ErrorCode::INVALID_HTTP, "HTTP parser made no progress"};
      }
   }

   self->head_ = self->parser_.Headers();

   if (ExpectsContinue(self->head_)) {
      try {
         co_await AnswerExpect(self->socket_, AcceptsUpload(on_continue, self->head_));
      } catch (...) {
         self->ClearReadDeadline();
         throw;
      }
   }

   self->complete_ = !HasRequestBody(self->head_, self->parser_.Complete());
   self->pending_  = std::move(pending);
   self->ClearReadDeadline();
   co_return;
}

WPromise<std::optional<std::string>>
RequestStream::Read() {
   return WPromise<std::optional<std::string>>{[self = shared_from_this()]() {
      return ReadImpl(std::move(self));
   }};
}

std::optional<std::string>
RequestStream::TakeChunk() {
   auto const consumed = parser_.Feed(pending_);
   pending_.erase(0, consumed);
   auto chunk = parser_.TakeBodyChunk();

   if (parser_.Complete()) {
      complete_ = true;
      ClearReadDeadline();
      if (chunk.empty()) {
         return std::nullopt;
      }

      bytes_read_ += chunk.size();
      return chunk;
   }

   if (!chunk.empty()) {
      bytes_read_ += chunk.size();
      return chunk;
   }

   if (consumed == 0 && !pending_.empty()) {
      ClearReadDeadline();
      throw TransportError{ErrorCode::INVALID_HTTP, "HTTP parser made no progress"};
   }

   return std::nullopt;
}

Promise<std::optional<std::string>>
RequestStream::ReadImpl(std::shared_ptr<RequestStream> self) {
   for (;;) {
      if (self->complete_) {
         self->ClearReadDeadline();
         co_return std::nullopt;
      }

      if (self->pending_.empty()) {
         self->ArmReadDeadline();
         auto input = co_await self->socket_->Read();
         if (input.empty()) {
            self->ClearReadDeadline();
            throw TransportError{ErrorCode::INVALID_HTTP, "Incomplete HTTP request body"};
         }

         self->pending_ = std::move(input);
      }

      if (auto chunk = self->TakeChunk()) {
         co_return std::move(*chunk);
      }

      if (self->complete_) {
         co_return std::nullopt;
      }
   }
}

WPromise<std::string>
RequestStream::ReadAll(std::size_t max_bytes) {
   return WPromise<std::string>{[self = shared_from_this(), max_bytes]() mutable {
      return ReadAllImpl(std::move(self), max_bytes);
   }};
}

Promise<std::string>
RequestStream::ReadAllImpl(std::shared_ptr<RequestStream> self, std::size_t max_bytes) {
   std::string result{};
   for (;;) {
      auto chunk = co_await self->Read();
      if (!chunk) {
         co_return result;
      }

      if (chunk->size() > max_bytes - result.size()) {
         throw TransportError{ErrorCode::TOO_LARGE, "Request body exceeds the streaming limit"};
      }

      result.append(*chunk);
   }
}

}  // namespace transport
