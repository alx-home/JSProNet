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

#include <jspronet/core/Types.h>

#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace transport {

/**
 * @brief Machine-readable reason a transport operation failed.
 *
 * Carried by `TransportError` so a caller can branch on the cause instead of matching message
 * text: closing a socket is `Cancelled`/`Stopped`, a malicious peer is `Invalid*` or `TooLarge`,
 * and an environment problem is `System`.
 */
enum class ErrorCode {
   /** @brief A pending wait was cancelled, typically because its socket is closing. */
   CANCELLED,
   /** @brief The readiness service or socket has been stopped. */
   STOPPED,
   /** @brief The peer closed the connection cleanly. */
   END_OF_STREAM,
   /** @brief The socket handle is not usable. */
   INVALID_HANDLE,
   /** @brief A readiness request asked for an event that is not READ or WRITE. */
   INVALID_EVENT,
   /** @brief The peer spoke something this library does not accept as HTTP. */
   INVALID_HTTP,
   /** @brief The peer sent a header block, body or trailer past its configured limit. */
   TOO_LARGE,
   /** @brief The peer did not complete a phase within its configured deadline. */
   TIMEOUT,
   /** @brief The peer stopped reading and the write could not make progress. */
   WRITE_STALLED,
   /** @brief The WebSocket upgrade was rejected. */
   INVALID_UPGRADE,
   /** @brief The peer violated WebSocket framing rules. */
   INVALID_FRAME,
   /** @brief The request cannot be served because the server is draining or overloaded. */
   UNAVAILABLE,
   /** @brief The TLS layer reported a protocol or certificate failure. */
   TLS,
   /** @brief A URL could not be parsed or uses a scheme this client does not support. */
   INVALID_URL,
   /** @brief Host name resolution failed. */
   DNS,
   /** @brief A TCP connection could not be established. */
   CONNECT,
   /** @brief Redirect following exceeded its configured limit. */
   TOO_MANY_REDIRECTS,
   /** @brief An HTTP/2 connection or stream failed. */
   HTTP2,
   /** @brief The requested client capability is not available in this build or configuration. */
   UNSUPPORTED,
   /** @brief The operating system reported an error that has no more specific code. */
   SYSTEM,
};

/**
 * @brief Name of an error code, for logs and tests.
 *
 * @param code Code to name.
 *
 * @return A stable, human-readable identifier.
 */
[[nodiscard]] constexpr std::string_view
ErrorCodeName(ErrorCode code) noexcept {
   switch (code) {
      case ErrorCode::CANCELLED:
         return "Cancelled";
      case ErrorCode::STOPPED:
         return "Stopped";
      case ErrorCode::END_OF_STREAM:
         return "EndOfStream";
      case ErrorCode::INVALID_HANDLE:
         return "InvalidSocket";
      case ErrorCode::INVALID_EVENT:
         return "InvalidEvent";
      case ErrorCode::INVALID_HTTP:
         return "InvalidHttp";
      case ErrorCode::TOO_LARGE:
         return "TooLarge";
      case ErrorCode::TIMEOUT:
         return "Timeout";
      case ErrorCode::WRITE_STALLED:
         return "WriteStalled";
      case ErrorCode::INVALID_UPGRADE:
         return "InvalidUpgrade";
      case ErrorCode::INVALID_FRAME:
         return "InvalidFrame";
      case ErrorCode::UNAVAILABLE:
         return "Unavailable";
      case ErrorCode::TLS:
         return "Tls";
      case ErrorCode::INVALID_URL:
         return "InvalidUrl";
      case ErrorCode::DNS:
         return "Dns";
      case ErrorCode::CONNECT:
         return "Connect";
      case ErrorCode::TOO_MANY_REDIRECTS:
         return "TooManyRedirects";
      case ErrorCode::HTTP2:
         return "Http2";
      case ErrorCode::UNSUPPORTED:
         return "Unsupported";
      case ErrorCode::SYSTEM:
         return "System";
   }

   return "Unknown";
}

/**
 * @brief The error every transport rejection carries.
 *
 * Derives from `std::runtime_error`, so existing `catch (std::exception const&)` handlers keep
 * working while new code branches on `Code()`. `what()` stays the human-readable detail, so message
 * matching and logs are unchanged; `Describe()` adds the code for diagnostics.
 */
class TransportError : public std::runtime_error {
public:
   /**
    * @brief Build an error from a code and a detail message.
    *
    * @param code Machine-readable cause.
    * @param detail Human-readable context, usually the failing operation.
    */
   explicit TransportError(ErrorCode code, std::string_view detail)
      : std::runtime_error{std::string{detail}}
      , code_{code} {}

   /**
    * @brief Build an error from a code, with the canonical name as detail.
    *
    * @param code Machine-readable cause.
    */
   explicit TransportError(ErrorCode code)
      : TransportError{code, ErrorCodeName(code)} {}

   /**
    * @brief Machine-readable cause.
    *
    * @return The code this error was built with.
    */
   [[nodiscard]] ErrorCode Code() const noexcept { return code_; }

   /**
    * @brief Full description, code included.
    *
    * @return `Code: what()`, which keeps logs greppable without changing exception messages.
    */
   [[nodiscard]] std::string Describe() const {
      std::string message{ErrorCodeName(code_)};
      message.append(": ");
      message.append(what());

      return message;
   }

private:
   ErrorCode code_;
};

/**
 * @brief Map an error code to the response status a server should answer with.
 *
 * @param code Cause of the failure.
 *
 * @return The status to send, or `std::nullopt` when the connection should simply be closed
 *         (peer gone, cancelled, stopped).
 */
[[nodiscard]] constexpr std::optional<Status>
StatusFor(ErrorCode code) noexcept {
   switch (code) {
      case ErrorCode::INVALID_HTTP:
         return Status::BAD_REQUEST;
      case ErrorCode::TOO_LARGE:
         return Status::CONTENT_TOO_LARGE;
      case ErrorCode::TIMEOUT:
         return Status::REQUEST_TIMEOUT;
      case ErrorCode::INVALID_UPGRADE:
      case ErrorCode::INVALID_FRAME:
         return Status::BAD_REQUEST;
      case ErrorCode::UNAVAILABLE:
         return Status::SERVICE_UNAVAILABLE;
      default:
         return std::nullopt;
   }
}

}  // namespace transport
