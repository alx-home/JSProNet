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
#include <string_view>
#include <string>
#include <utility>
#include <vector>

namespace transport {

/**
 * @brief HTTP request as parsed from the wire.
 *
 * Owned by the reader and handed to the caller once `HttpRequestParser` reports completion.
 */
struct HttpRequest {
   /** @brief Request method. `Method::UNKNOWN` means the token is only in `method_raw_`. */
   Method method_{Method::UNKNOWN};
   /** @brief Raw method token, kept for extension methods such as `PURGE`-like verbs. */
   std::string method_raw_{};
   /** @brief Request target, for example `/index.html`. */
   std::string target_{};
   /** @brief Major HTTP version. */
   unsigned major_{};
   /** @brief Minor HTTP version. */
   unsigned minor_{};
   /** @brief Whether the request asks for a protocol upgrade. */
   bool upgrade_{};
   /** @brief Header fields, in receive order. */
   std::vector<std::pair<std::string, std::string>> headers_{};
   /** @brief Bytes that follow the header block, handed to the upgraded protocol. */
   std::string remaining_{};

   /**
    * @brief Request body, when one was sent.
    *
    * Bounded by `Limits::body_bytes_`: a larger body rejects the parse with `ErrorCode::TOO_LARGE`
    * rather than truncating. Empty for a bodyless request. Chunked bodies arrive de-chunked, since
    * llhttp decodes them before calling the body callback.
    */
   std::string body_{};

   /**
    * @brief Case-insensitive lookup of the first header with a known name.
    *
    * @param header Header to find.
    *
    * @return Its value, or `std::nullopt` when absent.
    */
   [[nodiscard]] std::optional<std::string_view> Get(Header header) const noexcept {
      auto const name = HeaderName(header);
      for (auto const& [field, value] : headers_) {
         if (EqualsAsciiNoCase(field, name)) {
            return std::string_view{value};
         }
      }

      return std::nullopt;
   }

   /**
    * @brief Case-insensitive lookup of any header, including ones without an enumerator.
    *
    * @param name Header name to find.
    *
    * @return Its value, or `std::nullopt` when absent.
    */
   [[nodiscard]] std::optional<std::string_view> Get(std::string_view name) const noexcept {
      for (auto const& [field, value] : headers_) {
         if (EqualsAsciiNoCase(field, name)) {
            return std::string_view{value};
         }
      }

      return std::nullopt;
   }

   /**
    * @brief Whether the connection should stay open after this request.
    *
    * HTTP/1.1 keeps alive unless `Connection: close`; HTTP/1.0 closes unless it asks for
    * `Connection: keep-alive`.
    *
    * @return True when the peer wants the connection reused.
    */
   [[nodiscard]] bool WantsKeepAlive() const noexcept;
};

/**
 * @brief Incremental HTTP/1.1 request parser fed with raw socket bytes.
 */
class HttpRequestParser {
public:
   /**
    * @brief Construct a parser for one HTTP request.
    *
    * @param limits Size limits to enforce; defaults to `Limits::Default()`.
    * @param stream_body When true, `Feed` pauses as soon as the header block is complete and again
    *        after every body fragment; fragments are collected by `TakeBodyChunk` instead of being
    *        retained whole. Used by request body streaming (`RequestStream`).
    */
   explicit HttpRequestParser(Limits limits = Limits::Default(), bool stream_body = false);
   /** @brief Destroy the parser and its state. */
   ~HttpRequestParser();
   /** @brief Parsers cannot be copied. */
   HttpRequestParser(HttpRequestParser const&) = delete;
   /** @brief Parsers cannot be copy-assigned. */
   HttpRequestParser& operator=(HttpRequestParser const&) = delete;
   HttpRequestParser(HttpRequestParser&&)                 = delete;
   HttpRequestParser& operator=(HttpRequestParser&&)      = delete;

   /**
    * @brief Parse input until the request is complete or the input is exhausted.
    *
    * @param input Bytes received from the peer.
    *
    * @return Number of bytes consumed; remaining bytes belong to the next protocol.
    *
    * @throws std::runtime_error for malformed or oversized requests.
    */
   [[nodiscard]] std::size_t Feed(std::span<char const> input);

   /**
    * @brief Return whether a complete request has been parsed.
    *
    * @return True once the message is complete.
    */
   [[nodiscard]] bool Complete() const;

   /**
    * @brief Return parsed metadata as soon as the headers are complete.
    *
    * @return The request, with `body_` and `remaining_` still empty.
    *
    * @throws std::logic_error when the headers are not complete yet.
    */
   [[nodiscard]] HttpRequest const& Headers() const;

   /**
    * @brief Return whether the header block is parsed while the body is still pending.
    *
    * This is the window in which an `Expect: 100-continue` peer waits for its interim response: the
    * request metadata (`method_`, `target_`, headers) is already valid and the body has not arrived
    * yet.
    *
    * @return True between header completion and message completion.
    */
   [[nodiscard]] bool HeaderBlockComplete() const;

   /**
    * @brief Return the parsed request.
    *
    * @return Request metadata and headers.
    *
    * @throws std::logic_error if the request is incomplete.
    */
   [[nodiscard]] HttpRequest const& Request() const;

   /**
    * @brief Take the body bytes collected since the last call (streaming mode only).
    *
    * In streaming mode the parser pauses after each body fragment and stores that fragment in the
    * request body buffer; the reader empties it with this call before resuming. Non-streaming
    * parsers never need it.
    *
    * @return Collected bytes, empty when none are pending.
    */
   [[nodiscard]] std::string TakeBodyChunk();

private:
   class Impl;
   std::unique_ptr<Impl> impl_{};
};

}  // namespace transport
