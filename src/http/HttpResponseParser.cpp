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

namespace transport {

class HttpResponseParser::Impl {
public:
   Impl(Limits limits, bool head_request)
      : limits_{std::move(limits)}
      , head_request_{head_request} {
      llhttp_settings_init(&settings_);
      settings_.on_status                = StatusText;
      settings_.on_header_field          = HeaderField;
      settings_.on_header_value          = HeaderValue;
      settings_.on_header_value_complete = HeaderComplete;
      settings_.on_headers_complete      = HeadersComplete;
      settings_.on_body                  = Body;
      settings_.on_message_complete      = MessageComplete;

      llhttp_init(&parser_, HTTP_RESPONSE, &settings_);
      parser_.data = this;
   }

   std::size_t Feed(std::span<char const> input) {
      if (complete_) {
         throw std::logic_error("HTTP response is already complete");
      }

      auto const result = llhttp_execute(&parser_, input.data(), input.size());
      auto const used = result == HPE_OK
                          ? input.size()
                          : static_cast<std::size_t>(llhttp_get_error_pos(&parser_) - input.data());

      AccountResult(result);
      if (callback_error_) {
         std::rethrow_exception(callback_error_);
      }
      ThrowOnError(result);

      return std::min(used, input.size());
   }

   void Finish() {
      if (complete_) {
         return;
      }

      auto const result = llhttp_finish(&parser_);
      AccountResult(result);
      if (callback_error_) {
         std::rethrow_exception(callback_error_);
      }
      ThrowOnError(result);
      if (!complete_) {
         throw TransportError{ErrorCode::INVALID_HTTP, "Incomplete HTTP response"};
      }
   }

   bool Complete() const { return complete_; }

   bool HeaderBlockComplete() const { return headers_complete_ && !complete_; }

   HttpResponseMessage const& Headers() const {
      if (!headers_complete_) {
         throw std::logic_error("HTTP response headers are incomplete");
      }
      return response_;
   }

   HttpResponseMessage const& Response() const {
      if (!complete_) {
         throw std::logic_error("HTTP response is incomplete");
      }
      return response_;
   }

private:
   void AccountResult(llhttp_errno result) {
      if (result == HPE_PAUSED || result == HPE_PAUSED_UPGRADE) {
         complete_ = true;
      }
   }

   static void ThrowOnError(llhttp_errno result) {
      if (result == HPE_OK || result == HPE_PAUSED || result == HPE_PAUSED_UPGRADE) {
         return;
      }

      throw TransportError{ErrorCode::INVALID_HTTP, llhttp_errno_name(result)};
   }

   void AppendHeader(std::string& destination, std::span<char const> fragment) {
      auto const limit = headers_complete_ ? limits_.trailer_bytes_ : limits_.header_bytes_;
      auto&      count = headers_complete_ ? trailer_bytes_ : header_bytes_;
      if (fragment.size() > limit - count) {
         throw TransportError{
           ErrorCode::TOO_LARGE,
           headers_complete_ ? "HTTP response trailers exceed the size limit"
                             : "HTTP response headers exceed the size limit"
         };
      }

      count += fragment.size();
      destination.append(fragment.begin(), fragment.end());
   }

   static int StatusText(llhttp_t* parser, char const* data, std::size_t length) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);
      try {
         self.response_.status_text_.append(data, length);
         return 0;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

   static int HeaderField(llhttp_t* parser, char const* data, std::size_t length) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);
      try {
         self.AppendHeader(self.field_, std::span{data, length});
         return 0;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

   static int HeaderValue(llhttp_t* parser, char const* data, std::size_t length) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);
      try {
         self.AppendHeader(self.value_, std::span{data, length});
         return 0;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

   static int HeaderComplete(llhttp_t* parser) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);
      try {
         self.response_.headers_.emplace_back(std::move(self.field_), std::move(self.value_));
         self.field_.clear();
         self.value_.clear();
         return 0;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

   static int HeadersComplete(llhttp_t* parser) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);
      try {
         auto const code = static_cast<std::uint16_t>(parser->status_code);
         if (code < 100 || code > 999) {
            throw TransportError{ErrorCode::INVALID_HTTP, "Invalid HTTP status code"};
         }

         self.response_.status_code_ = code;
         self.response_.status_      = FromCode(code);
         self.response_.major_       = parser->http_major;
         self.response_.minor_       = parser->http_minor;
         self.response_.upgrade_     = parser->upgrade != 0 || code == 101;

         bool const bodyless = self.head_request_ || code == 204 || code == 304 || code < 200;
         if (
           !bodyless && (parser->flags & F_CONTENT_LENGTH) != 0
           && parser->content_length > self.limits_.body_bytes_
         ) {
            throw TransportError{ErrorCode::TOO_LARGE, "HTTP response body exceeds the size limit"};
         }

         self.headers_complete_ = true;
         if (code == 101) {
            return 2;
         }
         if (bodyless) {
            return 1;
         }
         return 0;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

   static int Body(llhttp_t* parser, char const* data, std::size_t length) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);
      if (length > self.limits_.body_bytes_ - self.body_bytes_) {
         try {
            throw TransportError{ErrorCode::TOO_LARGE, "HTTP response body exceeds the size limit"};
         } catch (...) {
            self.callback_error_ = std::current_exception();
         }
         return -1;
      }

      self.body_bytes_ += length;
      self.response_.body_.append(data, length);
      return 0;
   }

   static int MessageComplete(llhttp_t* parser) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);
      try {
         auto const code = self.response_.status_code_;
         if (code >= 100 && code < 200 && code != 101) {
            self.response_ = HttpResponseMessage{};
            self.field_.clear();
            self.value_.clear();
            self.headers_complete_ = false;
            self.body_bytes_       = 0;
            return 0;
         }

         self.complete_ = true;
         return HPE_PAUSED;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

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
