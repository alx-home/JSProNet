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

#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace transport {

/**
 * @brief RFC 6455 framing over a byte stream, backed by a wslay context.
 */
class WebSocketProtocol {
public:
   /** @brief Initialize the WebSocket server framing state. */
   WebSocketProtocol();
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
    * @brief Produce pending frames, including automatic pong and close responses.
    *
    * @return Bytes to write to the peer.
    *
    * @throws std::runtime_error on a framing error.
    */
   [[nodiscard]] std::string TakeOutput();

   /** @brief Return whether further client input is accepted. */
   [[nodiscard]] bool WantsInput() const;

private:
   class Impl;
   std::unique_ptr<Impl> impl_{};
};

}  // namespace transport
