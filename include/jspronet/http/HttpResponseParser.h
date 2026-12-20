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

#include <jspronet/core/Config.h>
#include <jspronet/core/Types.h>

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace transport {

/** @brief HTTP response parsed from the wire by `HttpResponseParser`. */
struct HttpResponseMessage {
   /** @brief Numeric status code. */
   std::uint16_t status_code_{};
   /** @brief Named status when this library knows the code. */
   std::optional<Status> status_{};
   /** @brief Reason phrase as received. */
   std::string status_text_{};
   /** @brief Major HTTP version. */
   unsigned major_{1};
   /** @brief Minor HTTP version. */
   unsigned minor_{1};
   /** @brief Whether the response switched protocols, for example WebSocket `101`. */
   bool upgrade_{};
   /** @brief Response headers in receive order, including trailers. */
   std::vector<std::pair<std::string, std::string>> headers_{};
   /** @brief Decoded response body. */
   std::string body_{};

   /** @brief Case-insensitive lookup of the first header with a known name. */
   [[nodiscard]] std::optional<std::string_view> Get(Header header) const noexcept {
      return Get(HeaderName(header));
   }

   /** @brief Case-insensitive lookup of any header name. */
   [[nodiscard]] std::optional<std::string_view> Get(std::string_view name) const noexcept {
      for (auto const& [field, value] : headers_) {
         if (EqualsAsciiNoCase(field, name)) {
            return std::string_view{value};
         }
      }

      return std::nullopt;
   }

   /** @brief Whether the connection may be reused after this response. */
   [[nodiscard]] bool WantsKeepAlive() const noexcept;
};

/** @brief Incremental HTTP/1.1 response parser built on llhttp. */
class HttpResponseParser {
public:
   /**
    * @brief Construct a parser for one final response.
    *
    * @param limits Size limits applied to headers and body.
    * @param head_request Whether the response answers a HEAD request, so a large Content-Length
    *        describes metadata only and is not rejected before any body exists.
    */
   explicit HttpResponseParser(Limits limits = Limits::Default(), bool head_request = false);
   /** @brief Destroy parser state. */
   ~HttpResponseParser();
   HttpResponseParser(HttpResponseParser const&)            = delete;
   HttpResponseParser& operator=(HttpResponseParser const&) = delete;
   HttpResponseParser(HttpResponseParser&&)                 = delete;
   HttpResponseParser& operator=(HttpResponseParser&&)      = delete;

   /**
    * @brief Parse response bytes until a final response is complete or input is exhausted.
    *
    * Interim `1xx` responses (except `101`) are skipped internally.
    *
    * @param input Bytes read from the connection.
    *
    * @return Number of bytes consumed; bytes after the final response belong to the next protocol.
    */
   [[nodiscard]] std::size_t Feed(std::span<char const> input);

   /** @brief Signal end of stream, completing a connection-close-delimited body. */
   void Finish();

   /** @brief Whether a final response has been parsed. */
   [[nodiscard]] bool Complete() const;
   /** @brief Whether final response headers are complete while the body is still arriving. */
   [[nodiscard]] bool HeaderBlockComplete() const;
   /** @brief Parsed headers and metadata; valid once headers are complete. */
   [[nodiscard]] HttpResponseMessage const& Headers() const;
   /** @brief Parsed final response; valid once `Complete()` is true. */
   [[nodiscard]] HttpResponseMessage const& Response() const;

private:
   class Impl;
   std::unique_ptr<Impl> impl_{};
};

}  // namespace transport
