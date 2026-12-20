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

#include <jspronet/core/AsyncSocket.h>
#include <jspronet/core/Config.h>
#include <jspronet/http/HttpRequestParser.h>

#include <promise/promise.h>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace transport {

/**
 * @brief Streams the body of one HTTP/1.1 request chunk by chunk.
 *
 * Produced by `HttpRequestReader::ReadStream`: the request headers have been parsed (and any
 * `Expect: 100-continue` exchange answered) while the body is still on the wire, so a handler can
 * process an upload incrementally instead of buffering it up to `Limits::body_bytes_`. Chunked
 * transfer coding is decoded by the parser; each `Read()` yields a non-empty fragment of the
 * decoded body and `std::nullopt` once the body is complete. Body bytes remain bounded by
 * `Limits::body_bytes_` in total, and `Timeouts::body_` bounds the read.
 *
 * A `RequestStream` is not thread-safe and allows one reader at a time. The stream is owned by the
 * server for the duration of the handler call.
 */
class RequestStream : public std::enable_shared_from_this<RequestStream> {
public:
   /** @brief Default cap of `ReadAll`, one mebibyte. */
   static constexpr std::size_t DEFAULT_READ_ALL_BYTES = std::size_t{1024} * 1024;

   /** @brief Streams cannot be copied. */
   RequestStream(RequestStream const&) = delete;
   /** @brief Streams cannot be copy-assigned. */
   RequestStream& operator=(RequestStream const&) = delete;
   RequestStream(RequestStream&&)                 = delete;
   RequestStream& operator=(RequestStream&&)      = delete;

   /** @brief Release the stream and its parser. */
   ~RequestStream();

   /** @brief Parsed request metadata and headers; the body is not included. */
   [[nodiscard]] HttpRequest const& Headers() const noexcept { return head_; }

   /** @brief Request method. */
   [[nodiscard]] Method Method() const noexcept { return head_.method_; }

   /** @brief Request target, query string included. */
   [[nodiscard]] std::string_view Target() const noexcept { return head_.target_; }

   /** @brief Case-insensitive header lookup on the request head. */
   [[nodiscard]] std::optional<std::string_view> Header(std::string_view name) const noexcept {
      return head_.Get(name);
   }

   /** @brief Typed header lookup on the request head. */
   [[nodiscard]] std::optional<std::string_view> Header(transport::Header name) const noexcept {
      return head_.Get(name);
   }

   /** @brief Whether the whole body has been read. */
   [[nodiscard]] bool Complete() const noexcept { return complete_; }

   /** @brief Number of decoded body bytes already returned by `Read`. */
   [[nodiscard]] std::size_t BytesRead() const noexcept { return bytes_read_; }

   /**
    * @brief Read the next fragment of the decoded body.
    *
    * @return A non-empty string, or `std::nullopt` once the body is complete.
    *
    * @throws TransportError with `ErrorCode::TOO_LARGE` when the body exceeds
    * `Limits::body_bytes_`, `ErrorCode::TIMEOUT` when the body deadline passes, or
    * `ErrorCode::INVALID_HTTP` on a malformed or truncated body.
    */
   [[nodiscard]] Promise<std::optional<std::string>> Read();

   /**
    * @brief Read the remaining body into one string.
    *
    * @param max_bytes Largest body this call will accept; exceeding it rejects with
    *        `ErrorCode::TOO_LARGE` without buffering the excess.
    *
    * @return The remaining decoded body.
    */
   [[nodiscard]] Promise<std::string> ReadAll(std::size_t max_bytes = DEFAULT_READ_ALL_BYTES);

private:
   friend class HttpRequestReader;
   friend class Server;

   /**
    * @brief Construct a stream over a socket whose request head is still being read.
    *
    * @param socket Connection to stream from.
    * @param limits Header and body limits.
    * @param timeouts Deadlines for the header and body phases.
    */
   RequestStream(
     std::shared_ptr<AsyncSocket> socket,
     Limits                       limits,
     std::optional<Timeouts>      timeouts
   );

   /**
    * @brief Read and parse the request head.
    *
    * @param self Stream kept alive across suspension.
    * @param on_continue Decides whether an `Expect: 100-continue` upload is wanted.
    * @param prefix Bytes already received for the head.
    *
    * @return A promise resolved once the head is parsed and `head_` is set.
    */
   static Promise<void> ReadHeadImpl(
     std::shared_ptr<RequestStream>          self,
     std::function<bool(HttpRequest const&)> on_continue,
     std::string                             prefix
   );

   /**
    * @brief Read the next decoded body fragment.
    *
    * @param self Stream kept alive across suspension.
    *
    * @return A promise resolved with the next fragment, or `std::nullopt` at body end.
    */
   static Promise<std::optional<std::string>> ReadImpl(std::shared_ptr<RequestStream> self);

   /**
    * @brief Read the whole remaining body up to @p max_bytes.
    *
    * @param self Stream kept alive across suspension.
    * @param max_bytes Largest body accepted before `TOO_LARGE`.
    *
    * @return A promise resolved with the remaining body.
    */
   static Promise<std::string>
   ReadAllImpl(std::shared_ptr<RequestStream> self, std::size_t max_bytes);

   /**
    * @brief Head-reading phase, wrapped for awaiting.
    *
    * @param on_continue Decides whether an `Expect: 100-continue` upload is wanted.
    * @param prefix Bytes already received for the head.
    *
    * @return Handle for `ReadHeadImpl`.
    */
   Promise<void> ReadHead(std::function<bool(HttpRequest const&)> on_continue, std::string prefix);

   /** @brief Arm the body deadline on the socket before a read. */
   void ArmReadDeadline();
   /** @brief Clear the body deadline on the socket. */
   void ClearReadDeadline() noexcept;
   /**
    * @brief Take bytes already received beyond the request head.
    *
    * @return The leftover bytes; the stream retains none.
    */
   [[nodiscard]] std::string TakeRemaining();
   /**
    * @brief Build the upgrade request, carrying the leftover bytes.
    *
    * @return The parsed head plus the bytes following it.
    */
   [[nodiscard]] HttpRequest TakeUpgradeRequest();
   /**
    * @brief Decode the next body fragment from the buffered parser input.
    *
    * @return A fragment, or `std::nullopt` when more input is needed or the body is complete.
    *
    * @throws TransportError when the parser makes no progress or the body is invalid.
    */
   [[nodiscard]] std::optional<std::string> TakeChunk();

   /** @brief Connection the request body is read from. */
   std::shared_ptr<AsyncSocket> socket_;
   /** @brief Incremental request parser, in streaming mode. */
   HttpRequestParser parser_;
   /** @brief Parsed request head, valid once the head phase finished. */
   HttpRequest head_{};
   /** @brief Deadlines for the header and body phases. */
   std::optional<Timeouts> timeouts_;
   /** @brief Absolute body deadline, armed on first body read. */
   std::optional<std::chrono::steady_clock::time_point> deadline_{};
   /** @brief Bytes received but not yet consumed by the parser. */
   std::string pending_{};
   /** @brief Decoded body bytes returned to the caller so far. */
   std::size_t bytes_read_{};
   /** @brief Whether the whole body has been consumed. */
   bool complete_{false};
};

}  // namespace transport
