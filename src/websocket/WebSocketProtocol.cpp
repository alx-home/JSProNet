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

#include <jspronet/websocket/WebSocketProtocol.h>
#include "WslayCompat.h"
#include <wslay/wslay.h>

#ifdef _WIN32
#   include <windows.h>
#   include <bcrypt.h>
#else
#   include <openssl/rand.h>
#endif

#include <algorithm>
#include <exception>
#include <limits>
#include <stdexcept>
#include <utility>

namespace transport {

class WebSocketProtocol::Impl {
public:
   /** @brief Create the framing context for the requested role. */
   explicit Impl(WebSocketProtocol::Role role) {
      wslay_event_callbacks callbacks{};
      callbacks.recv_callback        = Receive;
      callbacks.send_callback        = Send;
      callbacks.genmask_callback     = GenerateMask;
      callbacks.on_msg_recv_callback = Message;

      int const result = role == WebSocketProtocol::Role::CLIENT
                           ? wslay_event_context_client_init(&context_, &callbacks, this)
                           : wslay_event_context_server_init(&context_, &callbacks, this);
      if (result != 0) {
         throw std::runtime_error(
           "Unable to initialize WebSocket framing: " + std::to_string(result)
         );
      }

      wslay_event_config_set_max_recv_msg_length(context_, 16 * 1024 * 1024);
   }

   /** @brief Free the wslay context. */
   ~Impl() { wslay_event_context_free(context_); }

   /**
    * @brief Feed input and return complete application messages.
    *
    * @param input Bytes received from the client.
    *
    * @return Complete messages, with their frame types alongside.
    */
   std::pair<std::vector<std::string>, std::vector<bool>> Feed(std::span<char const> input) {
      if (!WantsInput()) {
         throw std::logic_error("WebSocket is not accepting input");
      }

      input_ = input;

      int const result = wslay_event_recv(context_);
      input_           = {};

      if (callback_error_) {
         std::rethrow_exception(callback_error_);
      }

      if (result != 0) {
         throw std::runtime_error("WebSocket receive failed: " + std::to_string(result));
      }

      return {std::exchange(messages_, {}), std::exchange(types_, {})};
   }

   /**
    * @brief Queue a message with an explicit opcode.
    * @param message Payload; not validated, which is what separates a binary frame from a text one.
    * @param opcode Frame type.
    */
   void QueueMessage(std::string_view message, wslay_opcode opcode) {
      wslay_event_msg const item{
        .opcode     = static_cast<std::uint8_t>(opcode),
        .msg        = reinterpret_cast<std::uint8_t const*>(message.data()),
        .msg_length = message.size()
      };

      int const result = wslay_event_queue_msg(context_, &item);
      if (result != 0) {
         throw std::runtime_error("WebSocket queue failed: " + std::to_string(result));
      }
   }

   /** @brief Queue a UTF-8 text message. */
   void QueueText(std::string_view message) { QueueMessage(message, WSLAY_TEXT_FRAME); }

   /** @brief Queue a binary message. */
   void QueueBinary(std::string_view message) { QueueMessage(message, WSLAY_BINARY_FRAME); }

   /** @brief Produce and return queued frames. */
   std::string TakeOutput() {
      int const result = wslay_event_send(context_);

      if (callback_error_) {
         std::rethrow_exception(callback_error_);
      }

      if (result != 0) {
         throw std::runtime_error("WebSocket send failed: " + std::to_string(result));
      }

      return std::exchange(output_, {});
   }

   /** @brief Return whether the peer may send more frames. */
   bool WantsInput() const { return wslay_event_want_read(context_) != 0; }

private:
   /**
    * @brief Supply available bytes to wslay.
    *
    * @param context wslay context.
    * @param buffer Destination supplied by wslay.
    * @param length Destination capacity.
    * @param flags wslay receive flags.
    * @param user_data Callback state.
    *
    * @return Bytes copied, or -1 when input is exhausted.
    */
   static ssize_t Receive(
     wslay_event_context_ptr context,
     std::uint8_t*           buffer,
     std::size_t             length,
     int                     flags,
     void*                   user_data
   ) noexcept {
      (void)flags;
      auto& self = *static_cast<Impl*>(user_data);

      if (self.input_.empty()) {
         wslay_event_set_error(context, WSLAY_ERR_WOULDBLOCK);
         return -1;
      }

      auto const count = std::min(
        {length, self.input_.size(), static_cast<std::size_t>(std::numeric_limits<ssize_t>::max())}
      );

      auto output = std::as_writable_bytes(std::span{buffer, count});
      std::ranges::copy(std::as_bytes(self.input_.first(count)), output.begin());

      self.input_ = self.input_.subspan(count);
      return static_cast<ssize_t>(count);
   }

   /**
    * @brief Accumulate bytes emitted by wslay.
    *
    * @param context wslay context.
    * @param data Frame bytes.
    * @param length Number of bytes.
    * @param flags wslay send flags.
    * @param user_data Callback state.
    *
    * @return Bytes copied, or -1 on allocation failure.
    */
   static ssize_t Send(
     wslay_event_context_ptr context,
     std::uint8_t const*     data,
     std::size_t             length,
     [[maybe_unused]] int    flags,
     void*                   user_data
   ) noexcept {
      auto& self = *static_cast<Impl*>(user_data);

      try {
         auto const old_size = self.output_.size();
         auto const count =
           std::min(length, static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()));

         if (count > self.output_.max_size() - old_size) {
            throw std::length_error("WebSocket output is too large");
         }

         self.output_.resize(old_size + count);

         auto output = std::as_writable_bytes(std::span{self.output_}).subspan(old_size);
         std::ranges::copy(std::as_bytes(std::span{data, count}), output.begin());

         return static_cast<ssize_t>(count);
      } catch (...) {
         self.callback_error_ = std::current_exception();
         wslay_event_set_error(context, WSLAY_ERR_CALLBACK_FAILURE);
         return -1;
      }
   }

   /**
    * @brief Supply a fresh masking key for client frames.
    *
    * wslay only invokes this callback in client mode; a null pointer would be dereferenced on the
    * first outgoing client frame.
    */
   static int GenerateMask(
     wslay_event_context_ptr context,
     std::uint8_t*           buffer,
     std::size_t             length,
     void*                   user_data
   ) noexcept {
      (void)user_data;
#ifdef _WIN32
      auto const status = BCryptGenRandom(
        nullptr, buffer, static_cast<ULONG>(length), BCRYPT_USE_SYSTEM_PREFERRED_RNG
      );
      if (status < 0) {
#else
      if (
        length > static_cast<std::size_t>(std::numeric_limits<int>::max())
        || RAND_bytes(buffer, static_cast<int>(length)) != 1
      ) {
#endif
         wslay_event_set_error(context, WSLAY_ERR_CALLBACK_FAILURE);
         return -1;
      }
      return 0;
   }

   /**
    * @brief Capture completed application messages.
    *
    * @param context wslay context.
    * @param message Completed message supplied by wslay.
    * @param user_data Callback state.
    */
   static void Message(
     [[maybe_unused]] wslay_event_context_ptr context,
     wslay_event_on_msg_recv_arg const*       message,
     void*                                    user_data
   ) noexcept {
      auto& self = *static_cast<Impl*>(user_data);

      if (message->opcode != WSLAY_TEXT_FRAME && message->opcode != WSLAY_BINARY_FRAME) {
         return;
      }

      try {
         std::string value(message->msg_length, '\0');
         auto        output = std::as_writable_bytes(std::span{value});
         std::ranges::copy(
           std::as_bytes(std::span{message->msg, message->msg_length}), output.begin()
         );

         self.messages_.push_back(std::move(value));
         // Parallel to `messages_`, so a relay can pick the outgoing frame type without inspecting
         // the bytes: the opcode is the only place that information exists.
         self.types_.push_back(message->opcode == WSLAY_BINARY_FRAME);
      } catch (...) {
         self.callback_error_ = std::current_exception();
      }
   }

   wslay_event_context_ptr  context_{};
   std::span<char const>    input_{};
   std::vector<std::string> messages_{};
   std::vector<bool>        types_{};
   std::string              output_{};
   std::exception_ptr       callback_error_{};
};

WebSocketProtocol::WebSocketProtocol()
   : WebSocketProtocol(Role::SERVER) {}

WebSocketProtocol::WebSocketProtocol(Role role)
   : impl_(std::make_unique<Impl>(role)) {}

WebSocketProtocol::~WebSocketProtocol() = default;

WebSocketProtocol::WebSocketProtocol(WebSocketProtocol&&) noexcept = default;

WebSocketProtocol& WebSocketProtocol::operator=(WebSocketProtocol&&) noexcept = default;

std::vector<std::string>
WebSocketProtocol::Feed(std::span<char const> input) {
   auto [messages, types] = impl_->Feed(input);
   // Kept on the protocol object, not on the implementation: the caller needs to recover the frame
   // type of a message whose payload is an opaque string, and it is this object the caller holds.
   types_ = std::move(types);

   return messages;
}

std::vector<bool> const&
WebSocketProtocol::MessageTypes() const {
   return types_;
}

void
WebSocketProtocol::QueueText(std::string_view message) {
   impl_->QueueText(message);
}

void
WebSocketProtocol::QueueBinary(std::string_view message) {
   impl_->QueueBinary(message);
}

std::string
WebSocketProtocol::TakeOutput() {
   return impl_->TakeOutput();
}

bool
WebSocketProtocol::WantsInput() const {
   return impl_->WantsInput();
}

}  // namespace transport
