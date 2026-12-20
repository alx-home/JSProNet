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

#include <jspronet/http/HttpResponseParser.h>

#include <jspronet/core/Error.h>

#include <algorithm>
#include <exception>
#include <llhttp.h>
#include <stdexcept>
#include <utility>
#include <utility>

namespace transport {

namespace {

constexpr std::uint16_t HTTP_STATUS_CONTINUE_MIN = 100;
constexpr std::uint16_t HTTP_STATUS_SWITCHING    = 101;
constexpr std::uint16_t HTTP_STATUS_SUCCESS_MIN  = 200;
constexpr std::uint16_t HTTP_STATUS_NO_CONTENT   = 204;
constexpr std::uint16_t HTTP_STATUS_NOT_MODIFIED = 304;
constexpr std::uint16_t HTTP_STATUS_MAX          = 999;

/** @brief Mutable state shared by the llhttp callbacks of one response parser. */
struct ParserState {
   llhttp_settings_t   settings_{};
   llhttp_t            parser_{};
   HttpResponseMessage response_{};
   std::string         field_{};
   std::string         value_{};
   std::exception_ptr  callback_error_{};
   Limits              limits_{};
   std::size_t         header_bytes_{};
   std::size_t         body_bytes_{};
   std::size_t         trailer_bytes_{};
   bool                headers_complete_{};
   bool                complete_{};
   bool                head_request_{};
};

/**
 * @brief Run a callback body, turning any exception into a callback error for `Feed`/`Finish`.
 *
 * llhttp callbacks cannot throw, so the exception is stored and rethrown once llhttp returns.
 */
template <typename ACTION>
int
Guarded(llhttp_t* parser, ACTION&& action) noexcept {
   auto& state = *static_cast<ParserState*>(parser->data);
   try {
      return std::forward<ACTION>(action)(state);
   } catch (...) {
      state.callback_error_ = std::current_exception();
      return -1;
   }
}

void
AccountResult(ParserState& state, llhttp_errno result) noexcept {
   if (result == HPE_PAUSED || result == HPE_PAUSED_UPGRADE) {
      state.complete_ = true;
   }
}

void
ThrowOnError(llhttp_errno result) {
   if (result == HPE_OK || result == HPE_PAUSED || result == HPE_PAUSED_UPGRADE) {
      return;
   }

   throw TransportError{ErrorCode::INVALID_HTTP, llhttp_errno_name(result)};
}

void
AppendHeader(ParserState& state, std::string& destination, std::span<char const> fragment) {
   auto const limit =
     state.headers_complete_ ? state.limits_.trailer_bytes_ : state.limits_.header_bytes_;
   auto& count = state.headers_complete_ ? state.trailer_bytes_ : state.header_bytes_;
   if (fragment.size() > limit - count) {
      throw TransportError{
        ErrorCode::TOO_LARGE,
        state.headers_complete_ ? "HTTP response trailers exceed the size limit"
                                : "HTTP response headers exceed the size limit"
      };
   }

   count += fragment.size();
   destination.append(fragment.begin(), fragment.end());
}

int
StatusText(llhttp_t* parser, char const* data, std::size_t length) noexcept {
   return Guarded(parser, [&](ParserState& state) {
      state.response_.status_text_.append(data, length);
      return 0;
   });
}

int
HeaderField(llhttp_t* parser, char const* data, std::size_t length) noexcept {
   return Guarded(parser, [&](ParserState& state) {
      AppendHeader(state, state.field_, std::span{data, length});
      return 0;
   });
}

int
HeaderValue(llhttp_t* parser, char const* data, std::size_t length) noexcept {
   return Guarded(parser, [&](ParserState& state) {
      AppendHeader(state, state.value_, std::span{data, length});
      return 0;
   });
}

int
HeaderComplete(llhttp_t* parser) noexcept {
   return Guarded(parser, [](ParserState& state) {
      state.response_.headers_.emplace_back(std::move(state.field_), std::move(state.value_));
      state.field_.clear();
      state.value_.clear();

      return 0;
   });
}

bool
BodylessResponse(ParserState const& state, std::uint16_t code) noexcept {
   return state.head_request_ || code == HTTP_STATUS_NO_CONTENT || code == HTTP_STATUS_NOT_MODIFIED
          || code < HTTP_STATUS_SUCCESS_MIN;
}

void
RequireBodyWithinLimit(ParserState const& state, llhttp_t const& parser, std::uint16_t code) {
   if (
     !BodylessResponse(state, code) && (parser.flags & F_CONTENT_LENGTH) != 0
     && parser.content_length > state.limits_.body_bytes_
   ) {
      throw TransportError{ErrorCode::TOO_LARGE, "HTTP response body exceeds the size limit"};
   }
}

void
StoreStatus(ParserState& state, llhttp_t const& parser, std::uint16_t code) {
   state.response_.status_code_ = code;
   state.response_.status_      = FromCode(code);
   state.response_.major_       = parser.http_major;
   state.response_.minor_       = parser.http_minor;
   state.response_.upgrade_     = parser.upgrade != 0 || code == HTTP_STATUS_SWITCHING;
}

int
HeadersComplete(llhttp_t* parser) noexcept {
   return Guarded(parser, [parser](ParserState& state) {
      auto const code = static_cast<std::uint16_t>(parser->status_code);
      if (code < HTTP_STATUS_CONTINUE_MIN || code > HTTP_STATUS_MAX) {
         throw TransportError{ErrorCode::INVALID_HTTP, "Invalid HTTP status code"};
      }

      StoreStatus(state, *parser, code);
      RequireBodyWithinLimit(state, *parser, code);

      state.headers_complete_ = true;
      if (code == HTTP_STATUS_SWITCHING) {
         return 2;
      }

      return BodylessResponse(state, code) ? 1 : 0;
   });
}

int
Body(llhttp_t* parser, char const* data, std::size_t length) noexcept {
   return Guarded(parser, [&](ParserState& state) {
      if (length > state.limits_.body_bytes_ - state.body_bytes_) {
         throw TransportError{ErrorCode::TOO_LARGE, "HTTP response body exceeds the size limit"};
      }

      state.body_bytes_ += length;
      state.response_.body_.append(data, length);
      return 0;
   });
}

int
MessageComplete(llhttp_t* parser) noexcept {
   return Guarded(parser, [](ParserState& state) {
      auto const code = state.response_.status_code_;
      if (
        code >= HTTP_STATUS_CONTINUE_MIN && code < HTTP_STATUS_SUCCESS_MIN
        && code != HTTP_STATUS_SWITCHING
      ) {
         state.response_ = HttpResponseMessage{};
         state.field_.clear();
         state.value_.clear();
         state.headers_complete_ = false;
         state.body_bytes_       = 0;
         return 0;
      }

      state.complete_ = true;
      return static_cast<int>(HPE_PAUSED);
   });
}

std::size_t
FeedResponse(ParserState& state, std::span<char const> input) {
   if (state.complete_) {
      throw std::logic_error("HTTP response is already complete");
   }

   auto const result = llhttp_execute(&state.parser_, input.data(), input.size());
   auto const used =
     result == HPE_OK
       ? input.size()
       : static_cast<std::size_t>(llhttp_get_error_pos(&state.parser_) - input.data());

   AccountResult(state, result);
   if (state.callback_error_) {
      std::rethrow_exception(state.callback_error_);
   }
   ThrowOnError(result);

   return std::min(used, input.size());
}

void
FinishResponse(ParserState& state) {
   if (state.complete_) {
      return;
   }

   auto const result = llhttp_finish(&state.parser_);
   AccountResult(state, result);
   if (state.callback_error_) {
      std::rethrow_exception(state.callback_error_);
   }

   ThrowOnError(result);

   if (!state.complete_) {
      throw TransportError{ErrorCode::INVALID_HTTP, "Incomplete HTTP response"};
   }
}

}  // namespace

class HttpResponseParser::Impl {
public:
   Impl(Limits limits, bool head_request) {
      state_.limits_       = std::move(limits);
      state_.head_request_ = head_request;
      llhttp_settings_init(&state_.settings_);
      state_.settings_.on_status                = StatusText;
      state_.settings_.on_header_field          = HeaderField;
      state_.settings_.on_header_value          = HeaderValue;
      state_.settings_.on_header_value_complete = HeaderComplete;
      state_.settings_.on_headers_complete      = HeadersComplete;
      state_.settings_.on_body                  = Body;
      state_.settings_.on_message_complete      = MessageComplete;

      llhttp_init(&state_.parser_, HTTP_RESPONSE, &state_.settings_);
      state_.parser_.data = &state_;
   }

   std::size_t Feed(std::span<char const> input) { return FeedResponse(state_, input); }

   void Finish() { FinishResponse(state_); }

   [[nodiscard]] bool Complete() const noexcept { return state_.complete_; }

   [[nodiscard]] bool HeaderBlockComplete() const noexcept {
      return state_.headers_complete_ && !state_.complete_;
   }

   /**
    * @brief Parsed response metadata once the headers are complete.
    *
    * @return Headers and status line collected so far.
    *
    * @throws std::logic_error when the headers are not complete yet.
    */
   [[nodiscard]] HttpResponseMessage const& Headers() const noexcept(false) {
      if (!state_.headers_complete_) {
         throw std::logic_error("HTTP response headers are incomplete");
      }

      return state_.response_;
   }

   /**
    * @brief Complete response.
    *
    * @return The parsed response.
    *
    * @throws std::logic_error when the response is not complete yet.
    */
   [[nodiscard]] HttpResponseMessage const& Response() const noexcept(false) {
      if (!state_.complete_) {
         throw std::logic_error("HTTP response is incomplete");
      }

      return state_.response_;
   }

private:
   ParserState state_{};
};

bool
HttpResponseMessage::WantsKeepAlive() const noexcept {
   auto const connection = Get(Header::CONNECTION);
   if (connection) {
      if (EqualsAsciiNoCase(*connection, "close")) {
         return false;
      }
      if (EqualsAsciiNoCase(*connection, "keep-alive")) {
         return true;
      }
   }

   return major_ > 1 || (major_ == 1 && minor_ >= 1);
}

HttpResponseParser::HttpResponseParser(Limits limits, bool head_request)
   : impl_(std::make_unique<Impl>(std::move(limits), head_request)) {}

HttpResponseParser::~HttpResponseParser() = default;

std::size_t
HttpResponseParser::Feed(std::span<char const> input) {
   return impl_->Feed(input);
}

void
HttpResponseParser::Finish() {
   impl_->Finish();
}

bool
HttpResponseParser::Complete() const {
   return impl_->Complete();
}

bool
HttpResponseParser::HeaderBlockComplete() const {
   return impl_->HeaderBlockComplete();
}

HttpResponseMessage const&
HttpResponseParser::Headers() const {
   return impl_->Headers();
}

HttpResponseMessage const&
HttpResponseParser::Response() const {
   return impl_->Response();
}

}  // namespace transport
