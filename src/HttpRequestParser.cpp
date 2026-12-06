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

#include <jspronet/HttpRequestParser.h>

#include <llhttp.h>
#include <algorithm>
#include <exception>
#include <stdexcept>

namespace transport {

class HttpRequestParser::Impl {
public:
   /** @brief Initialize llhttp callbacks and request state. */
   Impl() {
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
         auto chunk = input.subspan(consumed);
         if (!headers_complete_) {
            chunk = chunk.first(std::min(chunk.size(), HEADER_LIMIT - header_bytes_));
         }

         auto const result = llhttp_execute(&parser_, chunk.data(), chunk.size());
         auto const used =
           result == HPE_OK
             ? chunk.size()
             : static_cast<std::size_t>(llhttp_get_error_pos(&parser_) - chunk.data());

         if (!headers_complete_) {
            header_bytes_ += used;
         }

         consumed += used;

         if (callback_error_) {
            std::rethrow_exception(callback_error_);
         }

         if (result != HPE_OK && result != HPE_PAUSED && result != HPE_PAUSED_UPGRADE) {
            throw std::runtime_error(
              std::string{"Invalid HTTP request: "} + llhttp_errno_name(result)
            );
         }

         if (result == HPE_PAUSED || result == HPE_PAUSED_UPGRADE) {
            complete_ = true;
         } else if (!headers_complete_ && header_bytes_ == HEADER_LIMIT) {
            throw std::runtime_error("HTTP request headers exceed the size limit");
         }
      }
      return consumed;
   }

   /** @brief Return whether the request is complete. */
   bool Complete() const { return complete_; }

   /** @brief Return parsed request metadata after completion. */
   HttpRequest const& Request() const {
      if (!complete_) {
         throw std::logic_error("HTTP request is incomplete");
      }

      return request_;
   }

private:
   static constexpr std::size_t HEADER_LIMIT = 8192;
   static constexpr std::size_t BODY_LIMIT   = 1024 * 1024;

   /**
    * @brief Append a header fragment, limiting trailer metadata.
    *
    * @param destination Header name or value being assembled.
    * @param fragment Bytes provided by llhttp.
    */
   void AppendHeader(std::string& destination, std::span<char const> fragment) {
      if (headers_complete_) {
         if (fragment.size() > HEADER_LIMIT - trailer_bytes_) {
            throw std::runtime_error("HTTP request trailers exceed the size limit");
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
   static int HeadersComplete(llhttp_t* parser) noexcept {
      auto& self = *static_cast<Impl*>(parser->data);

      try {
         self.request_.method_  = llhttp_method_name(static_cast<llhttp_method_t>(parser->method));
         self.request_.major_   = parser->http_major;
         self.request_.minor_   = parser->http_minor;
         self.request_.upgrade_ = parser->upgrade != 0;
         self.headers_complete_ = true;

         return 0;
      } catch (...) {
         self.callback_error_ = std::current_exception();
         return -1;
      }
   }

   /**
    * @brief Enforce the body size limit without retaining unused body data.
    *
    * @param parser llhttp callback context.
    * @param data Body fragment start.
    * @param length Body fragment length.
    *
    * @return llhttp callback status.
    */
   static int Body(llhttp_t* parser, char const* data, std::size_t length) noexcept {
      (void)data;
      auto& self = *static_cast<Impl*>(parser->data);
      if (length > BODY_LIMIT - self.body_bytes_) {
         try {
            throw std::runtime_error("HTTP request body exceeds the size limit");
         } catch (...) {
            self.callback_error_ = std::current_exception();
         }

         return -1;
      }

      self.body_bytes_ += length;
      return 0;
   }

   /**
    * @brief Stop parsing at the end of the first request.
    *
    * @param parser llhttp callback context.
    *
    * @return llhttp pause status.
    */
   static int MessageComplete([[maybe_unused]] llhttp_t* parser) noexcept { return HPE_PAUSED; }

   llhttp_settings_t  settings_{};
   llhttp_t           parser_{};
   HttpRequest        request_{};
   std::string        field_{};
   std::string        value_{};
   std::exception_ptr callback_error_{};
   std::size_t        header_bytes_{};
   std::size_t        body_bytes_{};
   std::size_t        trailer_bytes_{};
   bool               headers_complete_{};
   bool               complete_{};
};

HttpRequestParser::HttpRequestParser()
   : impl_(std::make_unique<Impl>()) {}

HttpRequestParser::~HttpRequestParser() = default;

std::size_t
HttpRequestParser::Feed(std::span<char const> input) {
   return impl_->Feed(input);
}

bool
HttpRequestParser::Complete() const {
   return impl_->Complete();
}

HttpRequest const&
HttpRequestParser::Request() const {
   return impl_->Request();
}

}  // namespace transport
