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
#include <jspronet/websocket/WebSocketProtocol.h>

#include <atomic>
#include <deque>
#include <exception>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace transport {

/** @brief WebSocket over a Promise socket, with one reader and bounded writes. */
class WebSocketStream : public std::enable_shared_from_this<WebSocketStream> {
   struct UpgradeKey {
      explicit UpgradeKey() = default;
   };

public:
   /** @brief Construct an upgraded stream; only Accept/Connect can supply the key. */
   WebSocketStream(
     UpgradeKey,
     std::shared_ptr<AsyncSocket> socket,
     std::string                  input,
     WebSocketProtocol::Role      role    = WebSocketProtocol::Role::SERVER,
     WebSocketDeflate             deflate = {},
     Limits                       limits  = Limits::Default()
   );
   /**
    * @brief Validate and write the upgrade, keeping already-received frame bytes for Read.
    *
    * @param socket Adopted connection.
    * @param request Parsed upgrade request.
    * @param limits Size limits for the stream: `ws_message_bytes_` bounds incoming and outgoing
    *        messages (including the inflated size after `permessage-deflate`), `ws_output_bytes_`
    *        bounds the queued plus in-flight output. Defaults to `Limits::Default()`.
    */
   static Promise<std::shared_ptr<WebSocketStream>> Accept(
     std::shared_ptr<AsyncSocket> socket,
     HttpRequest                  request,
     Limits                       limits = Limits::Default()
   );

   /**
    * @brief Perform a client WebSocket upgrade over an already-connected socket.
    *
    * @param socket Connected transport socket.
    * @param host Value of the `Host` header.
    * @param target Origin-form path and query.
    * @param extra_headers Optional `Origin`/`Sec-WebSocket-Protocol` headers.
    * @param limits Size limits for the stream.
    * @param timeouts Deadlines used for the handshake response.
    * @param permessage_deflate Offer the `permessage-deflate` extension when compiled in, and
    *        enable it if the server accepts. Pass `false` for endpoints that mishandle it.
    *
    * @return Promise resolved with a client-role stream; leftover bytes after the 101 response are
    *         preserved as the first frame input.
    */
   [[nodiscard]] static Promise<std::shared_ptr<WebSocketStream>> Connect(
     std::shared_ptr<AsyncSocket>                     socket,
     std::string                                      host,
     std::string                                      target,
     std::vector<std::pair<std::string, std::string>> extra_headers      = {},
     Limits                                           limits             = Limits::Default(),
     Timeouts                                         timeouts           = Timeouts::Default(),
     bool                                             permessage_deflate = true
   );
   /** @brief Read one complete message, or nullopt on peer close. Use one reader at a time. */
   Promise<std::optional<std::string>> Read();
   /**
    * @brief Whether the message most recently returned by `Read` arrived as a binary frame.
    *
    * Read it immediately after the `Read` it belongs to: the value describes that message, and a
    * relay that forwards payloads in both directions needs it to preserve the frame type.
    *
    * @return True when the last message read was a binary frame.
    */
   [[nodiscard]] bool LastMessageWasBinary() const noexcept;
   /** @brief Queue a UTF-8 message and resolve only after writing it to the socket. */
   Promise<void> WriteText(std::string_view message);
   /** @brief Queue a binary message and resolve only after writing it to the socket. */
   Promise<void> WriteBinary(std::string_view message);
   /** @brief Cancel reads and reject queued writes. Safe to call repeatedly. */
   void Stop();
   /** @brief Return whether local shutdown has started. */
   bool Stopped() const noexcept { return stopped_.load(); }

private:
   /** @brief Send the opening handshake before exposing the stream to the caller. */
   static Promise<std::shared_ptr<WebSocketStream>>
   AcceptImpl(std::shared_ptr<AsyncSocket> socket, HttpRequest request, Limits limits);
   static Promise<std::shared_ptr<WebSocketStream>> ConnectImpl(
     std::shared_ptr<AsyncSocket>                     socket,
     std::string                                      host,
     std::string                                      target,
     std::vector<std::pair<std::string, std::string>> extra_headers,
     Limits                                           limits,
     Timeouts                                         timeouts,
     bool                                             permessage_deflate
   );
   /** @brief Keep the stream alive while waiting for messages and writing control frames. */
   static Promise<std::optional<std::string>> ReadImpl(std::shared_ptr<WebSocketStream> self);
   /**
    * @brief Feed received bytes to the protocol, collect completed messages and control output.
    *
    * @param input   Bytes read from the socket.
    * @param control Receives queued control frames (for example the close frame) on success.
    * @param failure Receives the first protocol error raised while feeding or collecting output.
    */
   void
   DrainProtocol(std::span<char const> input, std::string& control, std::exception_ptr& failure);
   /**
    * @brief Feed one received chunk and write any control frame it produced.
    *
    * @param self  Stream to feed.
    * @param input Bytes read from the socket.
    *
    * @return The first failure observed while feeding or writing, or null when the step succeeded.
    */
   static Promise<std::exception_ptr>
   FeedAndFlush(std::shared_ptr<WebSocketStream> self, std::string input);
   /** @brief Reserve output capacity and serialize frame writes. */
   Promise<void> QueueFrame(std::string frame);
   /** @brief Release the capacity reserved by the active write. */
   void FinishFrame(std::size_t size);
   /** @brief Write the next queued frames and settle their producers' promises. */
   void SendNext();

   /** @brief Frames one gathered write may retire, bounded so a stalled peer cannot pin a batch. */
   static constexpr std::size_t MAX_COALESCED_FRAMES = 16;

   struct OutputFrame {
      std::string                             data_{};
      std::shared_ptr<promise::Resolve<void>> resolve_{};
      std::shared_ptr<promise::Reject>        reject_{};
   };
   std::shared_ptr<AsyncSocket> socket_;
   Limits                       limits_{};
   WebSocketProtocol            protocol_;
   std::mutex                   protocol_mutex_{};
   std::string                  initial_input_;
   /** @brief One decoded message with the frame type it arrived in. */
   struct IncomingMessage {
      std::string data_{};
      bool        binary_{};
   };
   std::deque<IncomingMessage> received_{};
   std::mutex                  received_mutex_{};
   bool                        last_binary_{};
   std::mutex                  output_mutex_{};
   std::deque<OutputFrame>     output_{};
   std::size_t                 output_size_{};
   bool                        writing_{};
   std::atomic<bool>           stopped_{};
};

}  // namespace transport
