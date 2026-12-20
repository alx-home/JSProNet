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

#if !defined(JSPRONET_HAS_WS_DEFLATE)
/** @brief Whether permessage-deflate is compiled in. Defined by the build system; absent is off. */
#   define JSPRONET_HAS_WS_DEFLATE 0
#endif

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace transport {

/**
 * @brief Negotiated parameters of the `permessage-deflate` WebSocket extension (RFC 7692).
 *
 * `enabled_` is false when the extension was not negotiated, in which case frames are sent and
 * received uncompressed. `client_no_context_takeover_` means the client resets its compressor for
 * every message (the server resets its decompressor to match), and
 * `server_no_context_takeover_` means the server resets its compressor for every message (the
 * client resets its decompressor). With both set, every message is self-contained, which is what
 * JSProNet negotiates; the window bits cap the LZ77 window of the respective compressor.
 */
struct WebSocketDeflate {
   /** @brief Default LZ77 window size negotiated for both directions. */
   static constexpr std::uint8_t DEFAULT_WINDOW_BITS = 15;

   /** @brief Whether permessage-deflate was negotiated. */
   bool enabled_{false};
   /** @brief The client does not reuse its compression context across messages. */
   bool client_no_context_takeover_{false};
   /** @brief The server does not reuse its compression context across messages. */
   bool server_no_context_takeover_{false};
   /** @brief LZ77 window size (9-15) the server compressor may use. */
   std::uint8_t server_max_window_bits_{DEFAULT_WINDOW_BITS};
   /** @brief LZ77 window size (9-15) the client compressor may use. */
   std::uint8_t client_max_window_bits_{DEFAULT_WINDOW_BITS};
};

/**
 * @brief RFC 6455 framing over a byte stream, backed by a wslay context.
 */
class WebSocketProtocol {
public:
   /** @brief Role of the endpoint: clients mask outgoing frames and expect unmasked input. */
   enum class Role : std::uint8_t {
      /** @brief Server endpoint: sends unmasked frames and requires masked input. */
      SERVER,
      /** @brief Client endpoint: masks outgoing frames and requires unmasked input. */
      CLIENT,
   };

   /** @brief Default largest accepted message, in bytes, when no explicit limit is given. */
   static constexpr std::size_t DEFAULT_MAX_MESSAGE_BYTES = std::size_t{16} * 1024 * 1024;

   /** @brief Initialize the WebSocket framing state for a server endpoint. */
   WebSocketProtocol();
   /** @brief Initialize the WebSocket framing state for the given role. */
   explicit WebSocketProtocol(Role role);
   /**
    * @brief Initialize the WebSocket framing state with an explicit message ceiling.
    *
    * @param role Which side of the connection frames are built for.
    * @param max_message_bytes Largest accepted incoming message, in bytes, applied to the wire
    *        payload (wslay receive limit) and to the inflated size after `permessage-deflate`.
    *        Zero selects `DEFAULT_MAX_MESSAGE_BYTES`.
    */
   WebSocketProtocol(Role role, std::size_t max_message_bytes);
   /** @brief Release the wslay context. */
   ~WebSocketProtocol();
   /** @brief Transfer ownership of the wslay context. */
   WebSocketProtocol(WebSocketProtocol&&) noexcept;
   /** @brief Transfer ownership of the wslay context. */
   WebSocketProtocol& operator=(WebSocketProtocol&&) noexcept;
   /** @brief Protocol states cannot be copied. */
   WebSocketProtocol(WebSocketProtocol const&) = delete;
   /** @brief Protocol states cannot be copy-assigned. */
   WebSocketProtocol& operator=(WebSocketProtocol const&) = delete;

   /**
    * @brief Decode bytes received from the client.
    *
    * @param input Bytes to decode.
    *
    * @return Complete text and binary messages in arrival order.
    *
    * @throws std::runtime_error on a framing error.
    *
    * @note Call TakeOutput to retrieve automatic pong and close frames.
    * @note Calls to this object must be serialized by the connection owner.
    */
   [[nodiscard]] std::vector<std::string> Feed(std::span<char const> input);

   /**
    * @brief Frame type of each message returned by the most recent `Feed` call.
    *
    * `Feed` returns every message as an opaque `std::string`, so the opcode would otherwise be lost
    * and a relay could not tell a text payload from a binary one. The flags are parallel to the
    * vector that call returned: `MessageTypes()[i]` is true when message `i` was a binary frame.
    *
    * @return One flag per message of the previous `Feed`, empty when nothing was decoded.
    *
    * @note Read it immediately after `Feed`; the next call replaces it. This mirrors `TakeOutput`,
    *       which is likewise read right after the call that produced the frames.
    */
   [[nodiscard]] std::vector<bool> const& MessageTypes() const;

   /**
    * @brief Queue a text message for framing.
    *
    * @param message UTF-8 message to send.
    *
    * @throws std::runtime_error if the message cannot be queued.
    *
    * @note The connection owner must provide bounded queuing and producer backpressure.
    */
   void QueueText(std::string_view message);

   /**
    * @brief Queue a binary message for framing.
    *
    * @param message Bytes to send; no UTF-8 validation is applied, which is the point of the frame
    *        type.
    *
    * @throws std::runtime_error if the message cannot be queued.
    */
   void QueueBinary(std::string_view message);

   /**
    * @brief Produce pending frames, including automatic pong and close responses.
    *
    * @return Bytes to write to the peer.
    *
    * @throws std::runtime_error on a framing error.
    */
   [[nodiscard]] std::string TakeOutput();

   /** @brief Return whether further client input is accepted. */
   [[nodiscard]] bool WantsInput() const;

   /**
    * @brief Enable `permessage-deflate` for this connection.
    *
    * Must be called after the handshake negotiated the extension and before any message is fed or
    * queued. Messages queued through `QueueText`/`QueueBinary` are then compressed and sent with
    * `RSV1` set, and incoming messages carrying `RSV1` are decompressed before they are returned
    * from `Feed`.
    *
    * @param config Negotiated parameters.
    *
    * @throws std::logic_error when compression is requested but this build has no zlib.
    */
   void EnableDeflate(WebSocketDeflate const& config);

private:
   class Impl;
   std::unique_ptr<Impl> impl_{};
   /** @brief Frame types of the messages returned by the most recent `Feed`. */
   std::vector<bool> types_{};
};

}  // namespace transport
