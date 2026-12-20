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

#include <jspronet/websocket/WebSocketStream.h>
#include <jspronet/websocket/WebSocketHandshake.h>

#include <jspronet/core/Error.h>
#include <jspronet/http/HttpResponseParser.h>

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
#   include <algorithm>
#endif
#include <cassert>
#include <stdexcept>
#include <utility>

namespace transport {
#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
namespace {

/** @brief Case-insensitive comparison of two HTTP header names. */
bool
SameHeaderName(std::string_view left, std::string_view right) {
   if (left.size() != right.size()) {
      return false;
   }

   for (std::size_t i = 0; i < left.size(); ++i) {
      auto const lower = [](char value) {
         return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
      };

      if (lower(left.at(i)) != lower(right.at(i))) {
         return false;
      }
   }

   return true;
}

}  // namespace
#endif

WebSocketStream::WebSocketStream(
  UpgradeKey,
  std::shared_ptr<AsyncSocket> socket,
  std::string                  input,
  WebSocketProtocol::Role      role,
  WebSocketDeflate             deflate,
  Limits                       limits
)
   : socket_(std::move(socket))
   , limits_(limits)
   , protocol_(role, limits.ws_message_bytes_)
   , initial_input_(std::move(input)) {
   if (deflate.enabled_) {
      protocol_.EnableDeflate(deflate);
   }
}

Promise<std::shared_ptr<WebSocketStream>>
WebSocketStream::Connect(
  std::shared_ptr<AsyncSocket>                     socket,
  std::string                                      host,
  std::string                                      target,
  std::vector<std::pair<std::string, std::string>> extra_headers,
  Limits                                           limits,
  Timeouts                                         timeouts,
  bool                                             permessage_deflate
) {
   return Promise<std::shared_ptr<WebSocketStream>>{[socket        = std::move(socket),
                                                     host          = std::move(host),
                                                     target        = std::move(target),
                                                     extra_headers = std::move(extra_headers),
                                                     limits,
                                                     timeouts,
                                                     permessage_deflate]() mutable {
      return ConnectImpl(
        std::move(socket),
        std::move(host),
        std::move(target),
        std::move(extra_headers),
        limits,
        timeouts,
        permessage_deflate
      );
   }};
}

Promise<std::shared_ptr<WebSocketStream>>
WebSocketStream::ConnectImpl(
  std::shared_ptr<AsyncSocket>                     socket,
  std::string                                      host,
  std::string                                      target,
  std::vector<std::pair<std::string, std::string>> extra_headers,
  Limits                                           limits,
  Timeouts                                         timeouts,
  bool                                             permessage_deflate
) {
#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
   if (permessage_deflate) {
      bool const custom = std::ranges::any_of(extra_headers, [](auto const& header) {
         return SameHeaderName(header.first, "Sec-WebSocket-Extensions");
      });

      if (!custom) {
         extra_headers.emplace_back("Sec-WebSocket-Extensions", "permessage-deflate");
      }
   }
#else
   static_cast<void>(permessage_deflate);
#endif

   auto request = WebSocketHandshake::BuildClientRequest(host, target, std::move(extra_headers));
   socket->SetReadDeadline(timeouts.header_);

   try {
      co_await socket->Write(request.request_);
   } catch (...) {
      socket->Stop();
      throw;
   }

   HttpResponseParser parser{limits};
   std::string        leftover{};
   try {
      while (!parser.Complete()) {
         auto input = co_await socket->Read();
         if (input.empty()) {
            parser.Finish();
            break;
         }

         auto const consumed = parser.Feed(input);
         if (parser.Complete()) {
            leftover = input.substr(consumed);
         }
      }

      socket->SetReadDeadline(Duration::zero());
      WebSocketHandshake::ValidateClientResponse(parser.Response(), request.key_);
      auto const deflate = WebSocketHandshake::NegotiateClientExtensions(parser.Response());

      auto stream = std::make_shared<WebSocketStream>(
        UpgradeKey{},
        std::move(socket),
        std::move(leftover),
        WebSocketProtocol::Role::CLIENT,
        deflate,
        limits
      );
      co_return stream;
   } catch (...) {
      socket->SetReadDeadline(Duration::zero());
      socket->Stop();
      throw;
   }
}

Promise<std::shared_ptr<WebSocketStream>>
WebSocketStream::Accept(std::shared_ptr<AsyncSocket> socket, HttpRequest request, Limits limits) {
   return Promise<std::shared_ptr<WebSocketStream>>{
     [socket = std::move(socket), request = std::move(request), limits]() mutable {
        return AcceptImpl(std::move(socket), std::move(request), limits);
     }
   };
}

Promise<std::shared_ptr<WebSocketStream>>
WebSocketStream::AcceptImpl(
  std::shared_ptr<AsyncSocket> socket,
  HttpRequest                  request,
  Limits                       limits
) {
   auto negotiated = WebSocketHandshake::AcceptWithExtensions(request);
   auto stream     = std::make_shared<WebSocketStream>(
     UpgradeKey{},
     std::move(socket),
     std::move(request.remaining_),
     WebSocketProtocol::Role::SERVER,
     negotiated.deflate_,
     limits
   );

   co_await stream->socket_->Write(std::move(negotiated.response_));
   co_return stream;
}

Promise<std::optional<std::string>>
WebSocketStream::Read() {
   return Promise<std::optional<std::string>>{[self = shared_from_this()] {
      return ReadImpl(self);
   }};
}

void
WebSocketStream::DrainProtocol(
  std::span<char const> input,
  std::string&          control,
  std::exception_ptr&   failure
) {
   std::scoped_lock lock{protocol_mutex_};
   try {
      auto messages = protocol_.Feed(input);
      // The frame type travels with the message: a relay has to forward a binary payload
      // as a binary frame, and the bytes alone cannot tell it that.
      auto const types = protocol_.MessageTypes();
      for (std::size_t i = 0; i < messages.size(); ++i) {
         received_.push_back(
           IncomingMessage{
             .data_   = std::move(messages.at(i)),
             .binary_ = i < types.size() && types.at(i),
           }
         );
      }
   } catch (...) {
      failure = std::current_exception();
   }

   // Even when feeding failed (oversized message, protocol error) wslay queues the close
   // frame the peer is owed (for instance 1009 Message Too Big). Take it now so it can be
   // written before the connection is torn down.
   try {
      control = protocol_.TakeOutput();
   } catch (...) {
      if (!failure) {
         failure = std::current_exception();
      }
   }
}

Promise<std::exception_ptr>
WebSocketStream::FeedAndFlush(std::shared_ptr<WebSocketStream> self, std::string input) {
   std::string        control{};
   std::exception_ptr failure{};
   self->DrainProtocol(std::span<char const>{input}, control, failure);

   if (!control.empty()) {
      try {
         co_await self->QueueFrame(std::move(control));
      } catch (...) {
         if (!failure) {
            failure = std::current_exception();
         }
      }
   }

   co_return failure;
}

Promise<std::optional<std::string>>
WebSocketStream::ReadImpl(std::shared_ptr<WebSocketStream> self) {
   auto input = std::exchange(self->initial_input_, {});
   while (self->received_.empty()) {
      {
         std::scoped_lock lock{self->protocol_mutex_};
         if (!self->protocol_.WantsInput()) {
            co_return std::nullopt;
         }
      }

      if (input.empty()) {
         input = co_await self->socket_->Read();
         if (input.empty()) {
            co_return std::nullopt;
         }
      }

      auto const failure = co_await FeedAndFlush(self, std::exchange(input, {}));
      if (failure) {
         std::rethrow_exception(failure);
      }
   }
   auto message = std::move(self->received_.front());
   self->received_.pop_front();
   self->last_binary_ = message.binary_;
   co_return std::optional<std::string>{std::move(message.data_)};
}

bool
WebSocketStream::LastMessageWasBinary() const noexcept {
   return last_binary_;
}

Promise<void>
WebSocketStream::WriteText(std::string_view message) {
   if (limits_.ws_message_bytes_ != 0 && message.size() > limits_.ws_message_bytes_) {
      auto [promise, _, reject] = Promise<void>::Create();

      (*reject)(std::make_exception_ptr(std::runtime_error("WebSocket message exceeds limit")));

      return std::move(promise);
   }

   std::string frame;
   try {
      std::scoped_lock lock{protocol_mutex_};
      protocol_.QueueText(message);
      frame = protocol_.TakeOutput();
   } catch (...) {
      auto [promise, _, reject] = Promise<void>::Create();

      (*reject)(std::current_exception());

      return std::move(promise);
   }

   return QueueFrame(std::move(frame));
}

Promise<void>
WebSocketStream::WriteBinary(std::string_view message) {
   if (limits_.ws_message_bytes_ != 0 && message.size() > limits_.ws_message_bytes_) {
      auto [promise, _, reject] = Promise<void>::Create();

      (*reject)(std::make_exception_ptr(std::runtime_error("WebSocket message exceeds limit")));

      return std::move(promise);
   }

   std::string frame;
   try {
      std::scoped_lock lock{protocol_mutex_};
      protocol_.QueueBinary(message);
      frame = protocol_.TakeOutput();
   } catch (...) {
      auto [promise, _, reject] = Promise<void>::Create();

      (*reject)(std::current_exception());

      return std::move(promise);
   }

   return QueueFrame(std::move(frame));
}

Promise<void>
WebSocketStream::QueueFrame(std::string frame) {
   auto [promise, resolve, reject] = Promise<void>::Create();
   if (frame.empty()) {
      (*resolve)();
      return std::move(promise);
   }

   std::exception_ptr failure{};
   bool               start_writing{false};
   {
      std::scoped_lock lock{output_mutex_};
      auto const       max_output_bytes =
        limits_.ws_output_bytes_ == 0 ? std::size_t{2} * 1024 * 1024 : limits_.ws_output_bytes_;

      if (stopped_) {
         failure = std::make_exception_ptr(std::runtime_error("WebSocket is stopped"));
      } else if (
        (frame.size() > max_output_bytes) || (output_size_ > (max_output_bytes - frame.size()))
      ) {
         failure =
           std::make_exception_ptr(std::runtime_error("WebSocket output queue limit exceeded"));
      } else {
         output_size_ += frame.size();
         output_.push_back(
           OutputFrame{.data_ = std::move(frame), .resolve_ = std::move(resolve), .reject_ = reject}
         );

         if (!writing_) {
            writing_      = true;
            start_writing = true;
         }
      }
   }

   if (failure) {
      (*reject)(failure);
   } else if (start_writing) {
      SendNext();
   }

   return std::move(promise);
}

void
WebSocketStream::FinishFrame(std::size_t size) {
   std::scoped_lock lock{output_mutex_};
   assert(size <= output_size_);
   output_size_ -= size;
}

void
WebSocketStream::SendNext() {
   auto pending = std::make_shared<std::vector<OutputFrame>>();
   {
      std::scoped_lock lock{output_mutex_};
      if (stopped_ || output_.empty()) {
         writing_ = false;
         return;
      }

      // Coalesce a run of queued frames into one gathered send. A producer that fans out to many
      // peers queues faster than one write retires, so this is the common case, and it turns N
      // syscalls into ceil(N / MAX_COALESCED_FRAMES) while keeping per-frame ordering.
      while (!output_.empty() && (pending->size() < MAX_COALESCED_FRAMES)) {
         pending->push_back(std::move(output_.front()));
         output_.pop_front();
      }
   }

   std::vector<std::string> parts{};
   parts.reserve(pending->size());
   std::size_t size = 0;
   for (auto& frame : *pending) {
      size += frame.data_.size();
      parts.push_back(std::move(frame.data_));
   }

   try {
      auto write = socket_->WriteMany(std::move(parts));
      auto completion{
        std::move(write)
          .Then([self = shared_from_this(), pending, size] {
             self->FinishFrame(size);

             for (auto& frame : *pending) {
                (*frame.resolve_)();
             }

             self->SendNext();
          })
          .Catch([self = shared_from_this(), pending, size](std::exception_ptr const& error) {
             self->FinishFrame(size);
             self->Stop();

             for (auto& frame : *pending) {
                (*frame.reject_)(error);
             }
          })
      };

      std::move(completion).Detach();
   } catch (...) {
      auto const error = std::current_exception();
      FinishFrame(size);
      Stop();

      for (auto& frame : *pending) {
         (*frame.reject_)(error);
      }
   }
}
void
WebSocketStream::Stop() {
   std::deque<OutputFrame> pending;
   {
      std::scoped_lock lock{output_mutex_};
      if (stopped_) {
         return;
      }

      stopped_ = true;
      pending.swap(output_);
      for (auto const& frame : pending) {
         assert(frame.data_.size() <= output_size_);
         output_size_ -= frame.data_.size();
      }

      writing_ = false;
   }

   auto const error = std::make_exception_ptr(std::runtime_error("WebSocket is stopped"));
   for (auto& frame : pending) {
      (*frame.reject_)(error);
   }

   socket_->Stop();
}

}  // namespace transport
