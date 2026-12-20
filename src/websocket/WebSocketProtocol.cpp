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

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
#   define ZLIB_CONST
#   include <zlib.h>
#   include <array>
#endif

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <span>
#include <stdexcept>
#include <utility>

namespace transport {
namespace {

/**
 * @brief View a byte range as the unsigned-byte element type a C API expects.
 *
 * zlib and wslay take `unsigned char const*` where the standard library stores `char`. The address
 * round-trips through an integer of pointer width so no pointer-to-pointer cast is performed.
 */
template <typename T>
[[nodiscard]] std::span<T const>
AsByteSpan(std::span<char const> bytes) noexcept {
   auto const address = std::bit_cast<std::uintptr_t>(bytes.data());
   return {std::bit_cast<T const*>(address), bytes.size()};
}

/** @brief Append the object representation of `bytes` to `output`. */
void
AppendBytes(std::string& output, std::span<std::byte const> bytes) {
   auto const old_size = output.size();
   output.resize(old_size + bytes.size());
   std::ranges::copy(bytes, std::as_writable_bytes(std::span{output}).subspan(old_size).begin());
}

}  // namespace

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
namespace {

/** @brief Tail of a deflated message per RFC 7692 7.2.1, stripped on send and restored on receive.
 */
constexpr std::array<char, 4> DEFLATE_TAIL{'\x00', '\x00', '\xff', '\xff'};
constexpr std::size_t         DEFLATE_CHUNK_BYTES = 4096;

/** @brief Result of one raw-DEFLATE inflate call. */
struct InflateStep {
   int         status_{};
   std::size_t produced_{};
};

/** @brief What the decompression loop should do after one inflate call. */
enum class InflateOutcome : std::uint8_t {
   CONTINUE,   /**< More input remains buffered; inflate again. */
   DONE,       /**< The message is complete. */
   STREAM_END, /**< The peer ended the DEFLATE stream; reset and stop. */
   INVALID,    /**< The compressed data is malformed. */
};

/** @brief Inflate one chunk of a compressed message into `output`. */
InflateStep
InflateChunk(z_stream& inflater, std::string& output) {
   std::array<unsigned char, DEFLATE_CHUNK_BYTES> chunk{};
   inflater.next_out  = chunk.data();
   inflater.avail_out = static_cast<uInt>(chunk.size());
   int const status   = inflate(&inflater, Z_SYNC_FLUSH);

   auto const produced = chunk.size() - inflater.avail_out;
   AppendBytes(output, std::as_bytes(std::span{chunk}.first(produced)));
   return InflateStep{.status_ = status, .produced_ = produced};
}

/** @brief Whether inflate consumed all input and produced all output it can. */
bool
InflateDrained(z_stream const& inflater, InflateStep const& step) {
   if (inflater.avail_in != 0) {
      return false;
   }

   return step.produced_ == 0 || inflater.avail_out != 0;
}

/** @brief Classify one inflate call into the next loop action. */
InflateOutcome
ClassifyInflate(z_stream const& inflater, InflateStep const& step) {
   if (step.status_ == Z_STREAM_END) {
      return InflateOutcome::STREAM_END;
   }

   if (step.status_ == Z_OK) {
      return InflateDrained(inflater, step) ? InflateOutcome::DONE : InflateOutcome::CONTINUE;
   }

   if (step.status_ == Z_BUF_ERROR && inflater.avail_in == 0 && step.produced_ == 0) {
      return InflateOutcome::DONE;
   }

   return InflateOutcome::INVALID;
}

}  // namespace
#endif

class WebSocketProtocol::Impl {
public:
   Impl(Impl const&)            = delete;
   Impl& operator=(Impl const&) = delete;
   Impl(Impl&&)                 = delete;
   Impl& operator=(Impl&&)      = delete;

   /** @brief Create the framing context for the requested role and message ceiling. */
   explicit Impl(
     WebSocketProtocol::Role role,
     std::size_t             max_message_bytes = WebSocketProtocol::DEFAULT_MAX_MESSAGE_BYTES
   )
      : role_{role}
      , max_message_bytes_{
          max_message_bytes == 0 ? WebSocketProtocol::DEFAULT_MAX_MESSAGE_BYTES : max_message_bytes
        } {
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

      wslay_event_config_set_max_recv_msg_length(context_, max_message_bytes_);
   }

   /** @brief Free the wslay context. */
   ~Impl() {
#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
      if (deflater_ready_) {
         deflateEnd(&deflater_);
      }

      if (inflater_ready_) {
         inflateEnd(&inflater_);
      }
#endif

      wslay_event_context_free(context_);
   }

   /**
    * @brief Configure and activate permessage-deflate.
    *
    * @param config Negotiated parameters.
    */
   void EnableDeflate(WebSocketDeflate const& config) {
#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
      if (!config.enabled_) {
         return;
      }

      deflate_            = config;
      auto const our_bits = role_ == WebSocketProtocol::Role::CLIENT
                              ? config.client_max_window_bits_
                              : config.server_max_window_bits_;
      deflater_.zalloc    = Z_NULL;
      deflater_.zfree     = Z_NULL;
      deflater_.opaque    = Z_NULL;

      if (
        deflateInit2(
          &deflater_,
          Z_DEFAULT_COMPRESSION,
          Z_DEFLATED,
          -static_cast<int>(our_bits),
          8,
          Z_DEFAULT_STRATEGY
        )
        != Z_OK
      ) {
         throw std::runtime_error("Unable to initialize WebSocket compression");
      }
      deflater_ready_ = true;

      inflater_.zalloc = Z_NULL;
      inflater_.zfree  = Z_NULL;
      inflater_.opaque = Z_NULL;

      if (inflateInit2(&inflater_, -MAX_WBITS) != Z_OK) {
         deflateEnd(&deflater_);
         deflater_ready_ = false;

         throw std::runtime_error("Unable to initialize WebSocket decompression");
      }

      inflater_ready_ = true;

      wslay_event_config_set_allowed_rsv_bits(context_, WSLAY_RSV1_BIT);
#else
      if (config.enabled_) {
         throw std::logic_error("WebSocket compression is not built in this configuration");
      }
#endif
   }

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
#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
      bool const is_data = opcode == WSLAY_TEXT_FRAME || opcode == WSLAY_BINARY_FRAME;
      if (is_data && deflate_.enabled_ && deflater_ready_) {
         std::string           compressed = Compress(message);
         wslay_event_msg const item{
           .opcode     = static_cast<std::uint8_t>(opcode),
           .msg        = AsByteSpan<std::uint8_t>(std::span<char const>{compressed}).data(),
           .msg_length = compressed.size()
         };

         int const result = wslay_event_queue_msg_ex(context_, &item, WSLAY_RSV1_BIT);
         if (result != 0) {
            throw std::runtime_error("WebSocket queue failed: " + std::to_string(result));
         }

         return;
      }
#endif

      wslay_event_msg const item{
        .opcode     = static_cast<std::uint8_t>(opcode),
        .msg        = AsByteSpan<std::uint8_t>(std::span<char const>{message}).data(),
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
   [[nodiscard]] bool WantsInput() const { return wslay_event_want_read(context_) != 0; }

private:
#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
   /** @brief Compress one message with raw DEFLATE (RFC 7692 7.2.1). */
   std::string Compress(std::string_view message) {
      auto const our_no_context_takeover = role_ == WebSocketProtocol::Role::CLIENT
                                             ? deflate_.client_no_context_takeover_
                                             : deflate_.server_no_context_takeover_;
      if (our_no_context_takeover) {
         static_cast<void>(deflateReset(&deflater_));
      }

      deflater_.next_in  = AsByteSpan<Bytef>(std::span<char const>{message}).data();
      deflater_.avail_in = static_cast<uInt>(message.size());

      std::string compressed{};
      for (;;) {
         std::array<unsigned char, DEFLATE_CHUNK_BYTES> chunk{};
         deflater_.next_out  = chunk.data();
         deflater_.avail_out = static_cast<uInt>(chunk.size());
         int const status    = deflate(&deflater_, Z_SYNC_FLUSH);
         if (status != Z_OK && status != Z_BUF_ERROR) {
            throw std::runtime_error("WebSocket compression failed");
         }

         auto const produced = chunk.size() - deflater_.avail_out;
         AppendBytes(compressed, std::as_bytes(std::span{chunk}.first(produced)));
         if (deflater_.avail_out != 0 && deflater_.avail_in == 0) {
            break;
         }
      }

      if (
        compressed.size() >= DEFLATE_TAIL.size()
        && std::equal(DEFLATE_TAIL.begin(), DEFLATE_TAIL.end(), compressed.end() - 4)
      ) {
         compressed.resize(compressed.size() - DEFLATE_TAIL.size());
      }

      return compressed;
   }

   /** @brief Decompress one message with raw DEFLATE (RFC 7692 7.2.2). */
   std::string Decompress(std::span<std::byte const> message) {
      auto const peer_no_context_takeover = role_ == WebSocketProtocol::Role::CLIENT
                                              ? deflate_.server_no_context_takeover_
                                              : deflate_.client_no_context_takeover_;
      if (peer_no_context_takeover) {
         static_cast<void>(inflateReset(&inflater_));
      }

      std::string input(message.size(), '\0');
      std::ranges::copy(message, std::as_writable_bytes(std::span{input}).begin());
      input.append(DEFLATE_TAIL.data(), DEFLATE_TAIL.size());

      inflater_.next_in  = AsByteSpan<Bytef>(std::span<char const>{input}).data();
      inflater_.avail_in = static_cast<uInt>(input.size());

      std::string output{};
      for (;;) {
         auto const outcome = ClassifyInflate(inflater_, InflateChunk(inflater_, output));
         if (output.size() > max_message_bytes_) {
            throw std::runtime_error("WebSocket decompressed message is too large");
         }

         if (outcome == InflateOutcome::STREAM_END) {
            // A peer that ended the DEFLATE stream itself; re-arm for the next message.
            static_cast<void>(inflateReset(&inflater_));
            break;
         }

         if (outcome == InflateOutcome::DONE) {
            break;
         }

         if (outcome == InflateOutcome::INVALID) {
            throw std::runtime_error("Invalid compressed WebSocket message");
         }
      }
      return output;
   }
#endif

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
         std::string value{};
         bool const  compressed = (message->rsv & WSLAY_RSV1_BIT) != 0;
         if (compressed) {
#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
            if (!self.deflate_.enabled_ || !self.inflater_ready_) {
               throw std::runtime_error("Compressed WebSocket message was not negotiated");
            }

            value = self.Decompress(std::as_bytes(std::span{message->msg, message->msg_length}));
#else
            throw std::runtime_error(
              "Compressed WebSocket message received without compression support"
            );
#endif
         } else if (message->msg_length > 0) {
            value.resize(message->msg_length);
            std::ranges::copy(
              std::as_bytes(std::span{message->msg, message->msg_length}),
              std::as_writable_bytes(std::span{value}).begin()
            );
         }

         self.messages_.push_back(std::move(value));
         // Parallel to `messages_`, so a relay can pick the outgoing frame type without inspecting
         // the bytes: the opcode is the only place that information exists.
         self.types_.push_back(message->opcode == WSLAY_BINARY_FRAME);
      } catch (...) {
         self.callback_error_ = std::current_exception();
      }
   }

   WebSocketProtocol::Role role_{WebSocketProtocol::Role::SERVER};
#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
   WebSocketDeflate deflate_{};
   z_stream         deflater_{};
   z_stream         inflater_{};
   bool             deflater_ready_{false};
   bool             inflater_ready_{false};
#endif
   std::size_t              max_message_bytes_{WebSocketProtocol::DEFAULT_MAX_MESSAGE_BYTES};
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

WebSocketProtocol::WebSocketProtocol(Role role, std::size_t max_message_bytes)
   : impl_(std::make_unique<Impl>(role, max_message_bytes)) {}

WebSocketProtocol::~WebSocketProtocol() = default;

void
WebSocketProtocol::EnableDeflate(WebSocketDeflate const& config) {
   impl_->EnableDeflate(config);
}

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
