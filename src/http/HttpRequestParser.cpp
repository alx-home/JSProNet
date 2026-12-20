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

#include <jspronet/core/Error.h>
#include <jspronet/http/HttpRequestParser.h>

#include <algorithm>
#include <exception>
#include <llhttp.h>
#include <stdexcept>
#include <utility>

namespace transport {

class HttpRequestParser::Impl {
public:
   /**
    * @brief Initialize llhttp callbacks and request state.
    *
    * @param limits Size limits applied to this request.
    */
   explicit Impl(Limits limits, bool stream_body)
      : limits_{std::move(limits)}
      , stream_body_{stream_body} {
      llhttp_settings_init(&settings_);
      settings_.on_url                   = Url;
      settings_.on_header_field          = HeaderField;
      settings_.on_header_value          = HeaderValue;
      settings_.on_header_value_complete = HeaderComplete;
      settings_.on_headers_complete      = HeadersComplete;
      settings_.on_body                  = Body;
      settings_.on_message_complete      = MessageComplete;

      llhttp_init(&parser_, HTTP_REQUEST, &settings_);
      parser_.data = this;
   }

   /**
    * @brief Parse a section of the input.
    *
    * @param input Peer data.
    *
    * @return Number of consumed bytes.
    */
   std::size_t Feed(std::span<char const> input) {
      if (complete_) {
         throw std::logic_error("HTTP request is already complete");
      }

      std::size_t consumed = 0;
      while (consumed < input.size() && !complete_) {
         consumed += FeedChunk(input.subspan(consumed));

         if (paused_for_headers_ || paused_for_body_) {
            break;
         }
      }

      return consumed;
   }

   /** @brief Return whether the request is complete. */
   [[nodiscard]] bool Complete() const noexcept { return complete_; }

   /** @brief Return whether the headers are parsed while the body is still pending. */
   [[nodiscard]] bool HeaderBlockComplete() const noexcept {
      return headers_complete_ && !complete_;
   }

   /**
    * @brief Return parsed request metadata, valid as soon as the headers are complete.
    *
    * Unlike `Request()`, this does not require the body: an `Expect: 100-continue` decision needs
    * the method, target and headers before the body exists.
    */
   [[nodiscard]] HttpRequest const& Headers() const noexcept(false) {
      if (!headers_complete_) {
         throw std::logic_error("HTTP request headers are incomplete");
      }

      return request_;
   }

   /** @brief Return parsed request metadata after completion. */
   [[nodiscard]] HttpRequest const& Request() const noexcept(false) {
      if (!complete_) {
         throw std::logic_error("HTTP request is incomplete");
      }

      return request_;
   }

   /** @brief Take the body bytes collected since the last call. */
   std::string TakeBodyChunk() { return std::exchange(request_.body_, std::string{}); }

private:
   /**
    * @brief Clamp a chunk so the header block cannot grow past its limit.
    *
    * @param chunk Remaining input.
    *
    * @return The input, truncated to the header budget while headers are still being read.
    */
   [[nodiscard]] std::span<char const> ClampChunk(std::span<char const> chunk) const noexcept {
      if (headers_complete_) {
         return chunk;
      }

      return chunk.first(std::min(chunk.size(), limits_.header_bytes_ - header_bytes_));
   }

   /**
    * @brief Number of bytes llhttp consumed from the chunk it was given.
    *
    * @param result llhttp status.
    * @param chunk Chunk handed to llhttp.
    *
    * @return Consumed byte count.
    */
   [[nodiscard]] std::size_t
   ConsumedBytes(llhttp_errno result, std::span<char const> chunk) const noexcept {
      if (result == HPE_OK) {
         return chunk.size();
      }

      return static_cast<std::size_t>(llhttp_get_error_pos(&parser_) - chunk.data());
   }

   /**
    * @brief Account for one parsing step.
    *
    * @param result llhttp status.
    * @param used Bytes consumed by this step.
    */
   void AccountResult(llhttp_errno result, std::size_t used);

   /**
    * @brief Translate a fatal llhttp error into an exception.
    *
    * @param result llhttp status.
    *
    * @throws std::runtime_error if the request is malformed.
    */
   static void ThrowOnError(llhttp_errno result) {
      if (result == HPE_OK || result == HPE_PAUSED || result == HPE_PAUSED_UPGRADE) {
         return;
      }

      throw TransportError{ErrorCode::INVALID_HTTP, llhttp_errno_name(result)};
   }

   /**
    * @brief Feed one chunk to llhttp and account for the result.
    *
    * @param remainder Unconsumed input.
    *
    * @return Bytes consumed by this step.
    *
    * @throws std::runtime_error if the request is malformed, oversized, or a callback failed.
    */
   std::size_t FeedChunk(std::span<char const> remainder);

   /**
    * @brief Append a header fragment, limiting trailer metadata.
    *
    * @param destination Header name or value being assembled.
    * @param fragment Bytes provided by llhttp.
    */
   void AppendHeader(std::string& destination, std::span<char const> fragment) {
      if (headers_complete_) {
         if (fragment.size() > limits_.trailer_bytes_ - trailer_bytes_) {
            throw TransportError{
              ErrorCode::TOO_LARGE, "HTTP request trailers exceed the size limit"
            };
         }

         trailer_bytes_ += fragment.size();
      }

      destination.append(fragment.begin(), fragment.end());
   }

   /**
    * @brief Append a URL fragment supplied by llhttp.
    *
    * @param parser llhttp callback context.
    * @param data Fragment start.
    * @param length Fragment length.
    *
    * @return llhttp callback status.
    */
   static int Url(llhttp_t* parser, char const* data, std::size_t length) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);

      try {
         auto fragment = std::span{data, length};
         self.request_.target_.append(fragment.begin(), fragment.end());

         return 0;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

   /**
    * @brief Append a header name fragment.
    *
    * @param parser llhttp callback context.
    * @param data Fragment start.
    * @param length Fragment length.
    *
    * @return llhttp callback status.
    */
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

   /**
    * @brief Append a header value fragment.
    *
    * @param parser llhttp callback context.
    * @param data Fragment start.
    * @param length Fragment length.
    *
    * @return llhttp callback status.
    */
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

   /**
    * @brief Store a completed header.
    *
    * @param parser llhttp callback context.
    *
    * @return llhttp callback status.
    */
   static int HeaderComplete(llhttp_t* parser) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);

      try {
         self.request_.headers_.emplace_back(std::move(self.field_), std::move(self.value_));
         self.field_.clear();
         self.value_.clear();

         return 0;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

   /**
    * @brief Capture the request line and upgrade status.
    *
    * @param parser llhttp callback context.
    *
    * @return llhttp callback status.
    */
   static int HeadersComplete(llhttp_t* parser) noexcept;

   /**
    * @brief Enforce the body size limit and retain the bytes.
    *
    * Retaining is what makes `HttpRequest::body_` usable: the previous behaviour counted the body
    * and threw it away, which made POST and REST workloads impossible.
    *
    * @param parser llhttp callback context.
    * @param data Body fragment start.
    * @param length Body fragment length.
    *
    * @return llhttp callback status.
    */
   static int Body(llhttp_t* parser, char const* data, std::size_t length) noexcept;

   /**
    * @brief Stop parsing at the end of the first request.
    *
    * @param parser llhttp callback context.
    *
    * @return llhttp pause status.
    */
   static int MessageComplete([[maybe_unused]] llhttp_t* parser) noexcept {
      static_cast<Impl*>(parser->data)->complete_ = true;
      return static_cast<int>(HPE_PAUSED);
   }

   llhttp_settings_t  settings_{};
   llhttp_t           parser_{};
   HttpRequest        request_{};
   std::string        field_{};
   std::string        value_{};
   std::exception_ptr callback_error_{};
   Limits             limits_{};
   std::size_t        header_bytes_{};
   std::size_t        body_bytes_{};
   std::size_t        trailer_bytes_{};
   bool               headers_complete_{};
   bool               complete_{};
   bool               stream_body_{};
   bool               paused_for_headers_{};
   bool               paused_for_body_{};
};

void
HttpRequestParser::Impl::AccountResult(llhttp_errno result, std::size_t used) {
   if (!headers_complete_) {
      header_bytes_ += used;
   }

   bool const paused_upgrade  = result == HPE_PAUSED_UPGRADE || result == HPE_PAUSED_H2_UPGRADE;
   bool const paused_terminal = result == HPE_PAUSED && !paused_for_headers_ && !paused_for_body_;
   if (paused_upgrade || paused_terminal) {
      complete_ = true;
   }
}

std::size_t
HttpRequestParser::Impl::FeedChunk(std::span<char const> remainder) {
   if (paused_for_headers_ || paused_for_body_) {
      paused_for_headers_ = false;
      paused_for_body_    = false;
      llhttp_resume(&parser_);
   }

   auto const chunk  = ClampChunk(remainder);
   auto const result = llhttp_execute(&parser_, chunk.data(), chunk.size());
   auto const used   = ConsumedBytes(result, chunk);

   AccountResult(result, used);

   if (callback_error_) {
      std::rethrow_exception(callback_error_);
   }

   ThrowOnError(result);

   if (!complete_ && !headers_complete_ && header_bytes_ == limits_.header_bytes_) {
      throw TransportError{ErrorCode::TOO_LARGE, "HTTP request headers exceed the size limit"};
   }

   return used;
}

int
HttpRequestParser::Impl::HeadersComplete(llhttp_t* parser) noexcept {
   auto& self = *static_cast<Impl*>(parser->data);

   try {
      self.request_.method_raw_ = llhttp_method_name(static_cast<llhttp_method_t>(parser->method));
      self.request_.method_     = MethodFromName(self.request_.method_raw_);
      self.request_.major_      = parser->http_major;
      self.request_.minor_      = parser->http_minor;
      self.request_.upgrade_    = parser->upgrade != 0;

      // A declared Content-Length beyond the limit is refused before the body arrives: waiting
      // for the bytes would make the server read (and buffer) up to its limit on behalf of a
      // peer that announced a request it can never be allowed to send, and a peer that never
      // sends them would hold the connection until the body deadline.
      if (
        (parser->flags & F_CONTENT_LENGTH) != 0 && parser->content_length > self.limits_.body_bytes_
      ) {
         throw TransportError{ErrorCode::TOO_LARGE, "HTTP request body exceeds the size limit"};
      }

      self.headers_complete_ = true;

      if (self.stream_body_ && parser->upgrade == 0) {
         self.paused_for_headers_ = true;
         return static_cast<int>(HPE_PAUSED);
      }

      return 0;
   } catch (...) {
      self.callback_error_ = std::current_exception();
      return -1;
   }
}

int
HttpRequestParser::Impl::Body(llhttp_t* parser, char const* data, std::size_t length) noexcept {
   auto& self = *static_cast<Impl*>(parser->data);
   try {
      if (length > self.limits_.body_bytes_ - self.body_bytes_) {
         throw TransportError{ErrorCode::TOO_LARGE, "HTTP request body exceeds the size limit"};
      }

      self.body_bytes_ += length;
      self.request_.body_.append(data, length);
      return 0;
   } catch (...) {
      self.callback_error_ = std::current_exception();
      return -1;
   }
}

HttpRequestParser::HttpRequestParser(Limits limits, bool stream_body)
   : impl_(std::make_unique<Impl>(std::move(limits), stream_body)) {}

HttpRequestParser::~HttpRequestParser() = default;

std::size_t
HttpRequestParser::Feed(std::span<char const> input) {
   return impl_->Feed(input);
}

bool
HttpRequestParser::Complete() const {
   return impl_->Complete();
}

bool
HttpRequestParser::HeaderBlockComplete() const {
   return impl_->HeaderBlockComplete();
}

HttpRequest const&
HttpRequestParser::Headers() const {
   return impl_->Headers();
}

HttpRequest const&
HttpRequestParser::Request() const {
   return impl_->Request();
}

std::string
HttpRequestParser::TakeBodyChunk() {
   return impl_->TakeBodyChunk();
}

bool
HttpRequest::WantsKeepAlive() const noexcept {
   auto const connection = Get(Header::CONNECTION);

   if (major_ > 1 || (major_ == 1 && minor_ >= 1)) {
      // HTTP/1.1 defaults to keep-alive; only an explicit `close` token opts out.
      return !connection || !EqualsAsciiNoCase(*connection, "close");
   }

   // HTTP/1.0 closes by default; only an explicit `keep-alive` token opts in.
   return connection && EqualsAsciiNoCase(*connection, "keep-alive");
}

}  // namespace transport
