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

#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/http/HttpResponseParser.h>
#include <jspronet/websocket/WebSocketProtocol.h>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace transport {

/** @brief Length in bytes of a SHA-1 digest. */
constexpr std::size_t SHA1_DIGEST_BYTES = 20;

/**
 * @brief Validates an HTTP upgrade request and builds the matching WebSocket handshake response.
 */
class WebSocketHandshake {
public:
   /** @brief Upgrade response bytes together with the extensions negotiated for the stream. */
   struct AcceptResult {
      /** @brief Complete HTTP 101 response to write to the client. */
      std::string response_{};
      /** @brief Negotiated compression parameters; disabled when no extension was agreed. */
      WebSocketDeflate deflate_{};
   };

   /**
    * @brief Validate an HTTP request and create its WebSocket upgrade response.
    *
    * @param request Parsed HTTP request.
    *
    * @return HTTP 101 response bytes.
    *
    * @throws std::runtime_error if the handshake is invalid or hashing fails.
    */
   [[nodiscard]] static std::string Accept(HttpRequest const& request);

   /**
    * @brief Validate a request, negotiate `permessage-deflate` and build the 101 response.
    *
    * When the client offers `permessage-deflate` and this build has zlib, the response accepts it
    * with both `client_no_context_takeover` and `server_no_context_takeover`, so every message is
    * self-contained; `server_max_window_bits` is honoured when the offer requests a smaller window.
    * Any other extension offer is ignored, as RFC 6455 allows.
    *
    * @param request Parsed HTTP request.
    *
    * @return The response and the extension settings the stream must apply.
    *
    * @throws std::runtime_error if the handshake is invalid or hashing fails.
    */
   [[nodiscard]] static AcceptResult AcceptWithExtensions(HttpRequest const& request);

   /**
    * @brief Parse the `Sec-WebSocket-Extensions` header of a server response.
    *
    * @param response Parsed HTTP response to the client upgrade request.
    *
    * @return The negotiated compression settings, disabled when the header is absent.
    *
    * @throws TransportError with `ErrorCode::INVALID_UPGRADE` when the header is malformed or names
    *         an extension or parameter the client did not offer.
    */
   [[nodiscard]] static WebSocketDeflate NegotiateClientExtensions(
     HttpResponseMessage const& response
   );

   /** @brief Client upgrade request and the random key needed to validate its response. */
   struct ClientRequest {
      /** @brief Random Base64 key sent in `Sec-WebSocket-Key`; `ExpectedAccept` needs it. */
      std::string key_{};
      /** @brief Complete HTTP/1.1 upgrade request bytes. */
      std::string request_{};
   };

   /**
    * @brief Build a client WebSocket upgrade request.
    *
    * @param host Value of the `Host` header.
    * @param target Origin-form path and query.
    * @param extra_headers Optional additional headers, such as `Origin` or
    *        `Sec-WebSocket-Protocol`.
    *
    * @return Generated key and complete HTTP/1.1 request bytes.
    */
   [[nodiscard]] static ClientRequest BuildClientRequest(
     std::string_view                                 host,
     std::string_view                                 target,
     std::vector<std::pair<std::string, std::string>> extra_headers = {}
   );

   /**
    * @brief Compute the `Sec-WebSocket-Accept` value for a client key.
    *
    * @param key Base64 client key sent in the request.
    *
    * @return Expected accept token.
    */
   [[nodiscard]] static std::string ExpectedAccept(std::string_view key);

   /**
    * @brief Validate a server response to a client upgrade request.
    *
    * @param response Parsed HTTP response.
    * @param key Key sent in the upgrade request.
    *
    * @throws TransportError with `ErrorCode::INVALID_UPGRADE` when the response is not a valid
    *         WebSocket handshake for @p key.
    */
   static void ValidateClientResponse(HttpResponseMessage const& response, std::string_view key);

private:
   /** @brief Header requirements collected while scanning an upgrade request. */
   struct Upgrade {
      /** @brief Whether a `Connection: upgrade` token was seen. */
      bool connection_{};
      /** @brief Whether an `Upgrade: websocket` token was seen. */
      bool upgrade_{};
      /** @brief Whether a non-empty `Host` header was seen. */
      bool host_{};
      /** @brief Whether `Sec-WebSocket-Version: 13` was seen. */
      bool version_{};
      /** @brief Value of `Sec-WebSocket-Key`, empty until seen. */
      std::string_view key_{};
   };

   /** @brief Reject anything that is not an HTTP/1.1 GET. */
   static void RequireUpgradeRequest(HttpRequest const& request);
   /** @brief Record one request header into `upgrade`. */
   static void
   RecordUpgradeHeader(Upgrade& upgrade, std::string_view name, std::string_view rawValue);
   /** @brief Record a `Host` header. */
   static void RecordHost(Upgrade& upgrade, std::string_view value);
   /** @brief Record a `Sec-WebSocket-Version` header. */
   static void RecordVersion(Upgrade& upgrade, std::string_view value);
   /** @brief Record a `Sec-WebSocket-Key` header. */
   static void RecordKey(Upgrade& upgrade, std::string_view value);
   /** @brief Reject a request that misses a required upgrade header. */
   static void RequireCompleteUpgrade(Upgrade const& upgrade);
   /** @brief Build the HTTP 101 response for a validated key and optional extension header value.
    */
   [[nodiscard]] static std::string
   AcceptResponse(std::string_view key, std::string_view extensions = {});
   /**
    * @brief Negotiate `permessage-deflate` from a client's `Sec-WebSocket-Extensions` value.
    *
    * @param offered Header value offered by the client.
    * @param deflate Receives the settings when an offer is accepted.
    *
    * @return Value for the response `Sec-WebSocket-Extensions` header, empty when nothing is
    *         accepted.
    */
   [[nodiscard]] static std::string
   NegotiateServerExtensions(std::string_view offered, WebSocketDeflate& deflate);
   /** @brief Reject a client Host or target that would break the request line or headers. */
   static void RequireClientTarget(std::string_view host, std::string_view target);
   /** @brief Whether an extra header is one the handshake already owns. */
   [[nodiscard]] static bool ReservedClientHeader(std::string_view name);
   /** @brief Validate and append one extra client header to the upgrade request. */
   static void
   AppendClientHeader(std::string& request, std::string_view name, std::string_view value);

   /** @brief Compare two ASCII strings ignoring case. */
   [[nodiscard]] static bool EqualAscii(std::string_view left, std::string_view right);
   /** @brief Strip HTTP optional whitespace from both ends of a value. */
   [[nodiscard]] static std::string_view Trim(std::string_view value);
   /** @brief Find an ASCII case-insensitive token in a comma-separated header. */
   [[nodiscard]] static bool HasToken(std::string_view value, std::string_view token);
   /** @brief Validate the base64 encoding of a 16-byte client key. */
   [[nodiscard]] static bool ValidKey(std::string_view key);
   /** @brief Compute the SHA-1 digest required by RFC 6455. */
   [[nodiscard]] static std::array<std::uint8_t, SHA1_DIGEST_BYTES> Digest(std::string_view input);
   /** @brief Encode bytes in standard padded base64. */
   [[nodiscard]] static std::string Base64(std::span<std::uint8_t const> bytes);
};

}  // namespace transport
