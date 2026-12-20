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

#include <jspronet/client/Http2Client.h>

#include <bit>
#include <memory>
#include <cstdint>
#include <span>

#if JSPRONET_HAS_HTTP2

#   include <jspronet/core/Error.h>

#   if defined(_WIN32) && !defined(_WIN32_WCE)
#      include <basetsd.h>
#      if !defined(ssize_t)
using ssize_t = SSIZE_T;
#      endif
#   endif

#   include <nghttp2/nghttp2.h>

#   include <promise/Mutex.h>

#   include <algorithm>
#   include <atomic>
#   include <charconv>
#   include <condition_variable>
#   include <cstring>
#   include <map>
#   include <mutex>
#   include <stdexcept>
#   include <string_view>
#   include <utility>

namespace transport {
namespace {

char
LowerAscii(char value) noexcept {
   return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

std::string
Lowercase(std::string_view value) {
   std::string result{value};
   std::ranges::transform(result, result.begin(), LowerAscii);
   return result;
}

bool
SkippedHttp2Header(std::string_view name) noexcept {
   return EqualsAsciiNoCase(name, "host") || EqualsAsciiNoCase(name, "connection")
          || EqualsAsciiNoCase(name, "keep-alive") || EqualsAsciiNoCase(name, "proxy-connection")
          || EqualsAsciiNoCase(name, "transfer-encoding") || EqualsAsciiNoCase(name, "upgrade")
          || EqualsAsciiNoCase(name, "content-length");
}

bool
BodyMethod(Method method) noexcept {
   return method == Method::POST || method == Method::PUT || method == Method::PATCH
          || method == Method::DEL;
}

std::exception_ptr
MakeError(ErrorCode code, std::string_view detail) {
   return std::make_exception_ptr(TransportError{code, detail});
}

/** @brief Reinterpret a pointer to a byte buffer for the nghttp2 C API without reinterpret_cast. */
template <typename T, typename U>
[[nodiscard]] T*
BytePtr(U* pointer) noexcept {
   auto const address = std::bit_cast<std::uintptr_t>(pointer);
   return std::bit_cast<T*>(address);
}

constexpr std::uint16_t HTTP_INFORMATIONAL_MIN   = 100;
constexpr std::uint16_t HTTP_SUCCESS_MIN         = 200;
constexpr std::uint16_t HTTP_SWITCHING_PROTOCOLS = 101;

}  // namespace

class Http2ClientConnection::Impl
   : public std::enable_shared_from_this<Http2ClientConnection::Impl> {
public:
   Impl(Impl const&)            = delete;
   Impl& operator=(Impl const&) = delete;
   Impl(Impl&&)                 = delete;
   Impl& operator=(Impl&&)      = delete;
   struct Pending {
      Http2ClientResponse                                    response_{};
      std::shared_ptr<promise::Resolve<Http2ClientResponse>> resolve_{};
      std::shared_ptr<promise::Reject>                       reject_{};
      std::string                                            body_{};
      std::size_t                                            offset_{};
      std::size_t                                            body_bytes_{};
      std::size_t                                            header_bytes_{};
      bool                                                   interim_{};
      std::unique_ptr<nghttp2_data_provider>                 provider_{};
      std::exception_ptr                                     error_{};
   };

   Impl(std::shared_ptr<AsyncSocket> socket, Limits limits, Timeouts timeouts)
      : socket_(std::move(socket))
      , limits_(std::move(limits))
      , timeouts_(std::move(timeouts)) {
      nghttp2_session_callbacks* callbacks = nullptr;
      if (nghttp2_session_callbacks_new(&callbacks) != 0) {
         throw TransportError{ErrorCode::HTTP2, "Cannot create HTTP/2 callbacks"};
      }

      nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, &OnBeginHeaders);
      nghttp2_session_callbacks_set_on_header_callback(callbacks, &OnHeader);
      nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, &OnDataChunk);
      nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, &OnFrameRecv);
      nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, &OnStreamClose);

      auto const status = nghttp2_session_client_new(&session_, callbacks, this);
      nghttp2_session_callbacks_del(callbacks);
      if (status != 0) {
         throw TransportError{ErrorCode::HTTP2, "Cannot create HTTP/2 client session"};
      }

      if (nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, nullptr, 0) != 0) {
         nghttp2_session_del(session_);
         session_ = nullptr;
         throw TransportError{ErrorCode::HTTP2, "Cannot submit HTTP/2 settings"};
      }
   }

   ~Impl() {
      if (session_ != nullptr) {
         nghttp2_session_del(session_);
      }
   }

   void Start() {
      auto self       = shared_from_this();
      auto completion = Promise<void>{[self]() {
                           return RunImpl(self);
                        }}.Catch([self](std::exception_ptr const& error) {
         self->FailAll(error);
      });
      std::move(completion).Detach();
   }

   bool Closed() const noexcept {
      return closed_.load(std::memory_order_acquire) || goaway_.load(std::memory_order_acquire);
   }

   void Close() {
      closed_.store(true, std::memory_order_release);
      if (socket_) {
         socket_->Stop();
      }
   }

   void WaitClosed() {
      std::unique_lock lock{done_mutex_};
      done_cv_.wait(lock, [this] {
         return run_done_;
      });
   }

   Promise<Http2ClientResponse> Request(Http2ClientRequest request) {
      auto [response_promise, resolve, reject] = Promise<Http2ClientResponse>::Create();
      auto pending                             = std::make_shared<Pending>();
      pending->resolve_                        = std::move(resolve);
      pending->reject_                         = std::move(reject);
      pending->body_                           = request.body_;

      std::exception_ptr failure{};
      {
         std::scoped_lock lock{session_mutex_};
         try {
            if (
              closed_.load(std::memory_order_acquire) || goaway_.load(std::memory_order_acquire)
              || session_ == nullptr
            ) {
               throw TransportError{ErrorCode::STOPPED, "HTTP/2 connection is closed"};
            }

            auto method = MethodName(request.method_);
            if (method.empty() && request.method_ == Method::UNKNOWN) {
               method = request.method_raw_;
            }
            if (method.empty()) {
               method = "GET";
            }

            std::vector<std::pair<std::string, std::string>> storage{};
            storage.emplace_back(":method", std::string{method});
            storage.emplace_back(
              ":scheme", request.scheme_.empty() ? std::string{"http"} : request.scheme_
            );
            storage.emplace_back(":authority", request.authority_);
            storage.emplace_back(":path", request.path_.empty() ? std::string{"/"} : request.path_);

            bool has_length = false;
            for (auto const& [name, value] : request.headers_) {
               if (SkippedHttp2Header(name)) {
                  continue;
               }
               if (
                 name.empty() || name.find_first_of(":\r\n") != std::string::npos
                 || value.find_first_of("\r\n") != std::string::npos
               ) {
                  throw TransportError{ErrorCode::INVALID_HTTP, "Invalid HTTP/2 request header"};
               }
               storage.emplace_back(Lowercase(name), value);
               has_length = has_length || EqualsAsciiNoCase(name, "content-length");
            }
            if (!has_length && (BodyMethod(request.method_) || !request.body_.empty())) {
               storage.emplace_back("content-length", std::to_string(request.body_.size()));
            }

            std::vector<nghttp2_nv> views{};
            views.reserve(storage.size());
            for (auto& [name, value] : storage) {
               nghttp2_nv view{};
               view.name     = BytePtr<std::uint8_t>(name.data());
               view.value    = BytePtr<std::uint8_t>(value.data());
               view.namelen  = name.size();
               view.valuelen = value.size();
               view.flags    = NGHTTP2_NV_FLAG_NONE;
               views.push_back(view);
            }

            std::unique_ptr<nghttp2_data_provider> provider{};
            if (!request.body_.empty()) {
               provider                = std::make_unique<nghttp2_data_provider>();
               provider->read_callback = &ReadRequestBody;
               provider->source.ptr    = pending.get();
            }

            auto const stream_id = nghttp2_submit_request(
              session_, nullptr, views.data(), views.size(), provider.get(), pending.get()
            );
            if (stream_id <= 0) {
               throw TransportError{ErrorCode::HTTP2, "Cannot submit HTTP/2 request"};
            }

            if (provider) {
               pending->provider_ = std::move(provider);
            }
            pending_[stream_id] = pending;
         } catch (...) {
            failure = std::current_exception();
         }
      }

      if (failure) {
         (*pending->reject_)(failure);
         return std::move(response_promise);
      }

      return Promise<Http2ClientResponse>{
        [self             = shared_from_this(),
         response_promise = std::move(response_promise)]() mutable -> Promise<Http2ClientResponse> {
           try {
              co_await self->Flush();
           } catch (...) {
              self->FailAll(std::current_exception());
           }
           co_return co_await response_promise;
        }
      };
   }

   Promise<void> Flush() {
      return Promise<void>{[self = shared_from_this()]() {
         return self->FlushImpl();
      }};
   }

   Promise<void> FlushImpl() {
      co_await write_mutex_.Lock();
      try {
         for (;;) {
            std::string output{};
            {
               std::scoped_lock lock{session_mutex_};
               if (closed_.load(std::memory_order_acquire) || session_ == nullptr) {
                  break;
               }
               output = TakeOutputLocked();
            }

            if (output.empty()) {
               break;
            }
            co_await socket_->Write(std::move(output));
         }
         write_mutex_.UnLock();
      } catch (...) {
         write_mutex_.UnLock();
         throw;
      }
   }

   std::string TakeOutputLocked() {
      std::string output{};
      for (;;) {
         std::uint8_t const* buffer  = nullptr;
         auto const          written = nghttp2_session_mem_send(session_, &buffer);
         if (written < 0) {
            throw TransportError{ErrorCode::HTTP2, "HTTP/2 send failed"};
         }
         if (written == 0 || buffer == nullptr) {
            break;
         }
         output.append(BytePtr<char const>(buffer), static_cast<std::size_t>(written));
      }

      return output;
   }

   static Promise<void> RunImpl(std::shared_ptr<Impl> self) {
      std::exception_ptr failure{};
      try {
         co_await self->Flush();

         while (!self->closed_.load(std::memory_order_acquire)) {
            auto input = co_await self->socket_->Read();
            if (input.empty()) {
               break;
            }

            {
               std::scoped_lock lock{self->session_mutex_};
               if (self->session_ == nullptr) {
                  break;
               }
               auto const consumed = nghttp2_session_mem_recv(
                 self->session_, BytePtr<std::uint8_t const>(input.data()), input.size()
               );
               if (consumed < 0) {
                  throw TransportError{ErrorCode::HTTP2, "HTTP/2 protocol error"};
               }
            }

            self->DrainCompleted();
            co_await self->Flush();
         }
      } catch (...) {
         failure = std::current_exception();
      }

      if (!failure) {
         failure = MakeError(ErrorCode::HTTP2, "HTTP/2 connection closed");
      }
      self->FailAll(failure);
      {
         std::scoped_lock lock{self->done_mutex_};
         self->run_done_ = true;
      }
      self->done_cv_.notify_all();
   }

   void DrainCompleted() {
      std::vector<std::pair<std::shared_ptr<Pending>, std::uint32_t>> ready{};
      {
         std::scoped_lock lock{session_mutex_};
         for (auto const& [stream_id, error_code] : closed_streams_) {
            auto const it = pending_.find(stream_id);
            if (it == pending_.end()) {
               continue;
            }
            ready.emplace_back(std::move(it->second), error_code);
            pending_.erase(it);
         }
         closed_streams_.clear();
      }

      for (auto& [pending, error_code] : ready) {
         if (pending->error_) {
            (*pending->reject_)(pending->error_);
         } else if (error_code != NGHTTP2_NO_ERROR) {
            (*pending->reject_)(MakeError(
              ErrorCode::HTTP2, "HTTP/2 stream closed with error " + std::to_string(error_code)
            ));
         } else if (pending->response_.status_code_ == 0) {
            (*pending->reject_)(MakeError(ErrorCode::HTTP2, "HTTP/2 response has no status"));
         } else {
            (*pending->resolve_)(std::move(pending->response_));
         }
      }
   }

   void FailAll(std::exception_ptr error) {
      closed_.store(true, std::memory_order_release);
      std::vector<std::shared_ptr<Pending>> pending{};
      {
         std::scoped_lock lock{session_mutex_};
         for (auto& [id, state] : pending_) {
            pending.push_back(std::move(state));
         }
         pending_.clear();
         closed_streams_.clear();
      }
      for (auto& state : pending) {
         (*state->reject_)(error);
      }
   }

   static nghttp2_ssize ReadRequestBody(
     nghttp2_session*,
     std::int32_t,
     std::uint8_t*        buffer,
     std::size_t          length,
     std::uint32_t*       data_flags,
     nghttp2_data_source* source,
     void*
   ) {
      auto&      state     = *static_cast<Pending*>(source->ptr);
      auto const remaining = state.body_.size() - state.offset_;
      auto const take      = std::min(length, remaining);
      if (take > 0) {
         std::span<char const> const body{state.body_};
         auto const                  slice = body.subspan(state.offset_, take);
         std::memcpy(buffer, slice.data(), slice.size());
         state.offset_ += take;
      }
      if (state.offset_ >= state.body_.size()) {
         *data_flags |= NGHTTP2_DATA_FLAG_EOF;
      }
      return static_cast<nghttp2_ssize>(take);
   }

   Pending* Find(std::int32_t stream_id) {
      auto const it = pending_.find(stream_id);
      return it == pending_.end() ? nullptr : it->second.get();
   }

   static int OnBeginHeaders(
     [[maybe_unused]] nghttp2_session*     session,
     [[maybe_unused]] nghttp2_frame const* frame,
     void*
   ) noexcept {
      return 0;
   }

   static int OnHeader(
     [[maybe_unused]] nghttp2_session* session,
     nghttp2_frame const*              frame,
     std::uint8_t const*               name,
     std::size_t                       namelen,
     std::uint8_t const*               value,
     std::size_t                       valuelen,
     [[maybe_unused]] std::uint8_t     flags,
     void*                             user_data
   ) noexcept {
      auto& self  = *static_cast<Impl*>(user_data);
      auto* state = self.Find(frame->hd.stream_id);
      if (state == nullptr) {
         return 0;
      }

      try {
         auto const field      = std::string_view{BytePtr<char const>(name), namelen};
         auto const text       = std::string_view{BytePtr<char const>(value), valuelen};
         auto const text_chars = std::span{text};
         if (field == ":status") {
            std::uint32_t code = 0;
            auto const [end, error] =
              std::from_chars(text_chars.data(), std::to_address(text_chars.end()), code);
            if (error != std::errc{} || end != std::to_address(text_chars.end())) {
               state->error_ = MakeError(ErrorCode::HTTP2, "Invalid HTTP/2 status");
               return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            if (
              code >= HTTP_INFORMATIONAL_MIN && code < HTTP_SUCCESS_MIN
              && code != HTTP_SWITCHING_PROTOCOLS
            ) {
               state->interim_ = true;
               return 0;
            }
            state->interim_      = false;
            state->header_bytes_ = 0;
            state->response_.headers_.clear();
            state->response_.body_.clear();
            state->body_bytes_            = 0;
            state->response_.status_code_ = static_cast<std::uint16_t>(code);
            state->response_.status_      = FromCode(static_cast<std::uint16_t>(code));
            return 0;
         }

         if (state->interim_ || field.empty() || field.front() == ':') {
            return 0;
         }

         auto const required = field.size() + text.size();
         if (required > self.limits_.header_bytes_ - state->header_bytes_) {
            state->error_ = MakeError(ErrorCode::TOO_LARGE, "HTTP/2 response headers exceed limit");
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
         }
         state->header_bytes_ += required;
         state->response_.headers_.emplace_back(std::string{field}, std::string{text});
         return 0;
      } catch (...) {
         state->error_ = std::current_exception();
         return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
      }
   }

   static int OnDataChunk(
     [[maybe_unused]] nghttp2_session* session,
     [[maybe_unused]] std::uint8_t     flags,
     std::int32_t                      stream_id,
     std::uint8_t const*               data,
     std::size_t                       length,
     void*                             user_data
   ) noexcept {
      auto& self  = *static_cast<Impl*>(user_data);
      auto* state = self.Find(stream_id);
      if (state == nullptr || state->interim_) {
         return 0;
      }

      try {
         if (length > self.limits_.body_bytes_ - state->body_bytes_) {
            state->error_ =
              MakeError(ErrorCode::TOO_LARGE, "HTTP/2 response body exceeds the size limit");
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
         }
         state->body_bytes_ += length;
         state->response_.body_.append(BytePtr<char const>(data), length);
         return 0;
      } catch (...) {
         state->error_ = std::current_exception();
         return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
      }
   }

   static int OnFrameRecv(
     [[maybe_unused]] nghttp2_session* session,
     nghttp2_frame const*              frame,
     void*                             user_data
   ) noexcept {
      auto& self = *static_cast<Impl*>(user_data);
      if (frame->hd.type == NGHTTP2_GOAWAY) {
         self.goaway_.store(true, std::memory_order_release);
      }
      return 0;
   }

   static int OnStreamClose(
     [[maybe_unused]] nghttp2_session* session,
     std::int32_t                      stream_id,
     std::uint32_t                     error_code,
     void*                             user_data
   ) noexcept {
      auto& self = *static_cast<Impl*>(user_data);
      try {
         self.closed_streams_.emplace_back(stream_id, error_code);
      } catch (...) {
         return NGHTTP2_ERR_CALLBACK_FAILURE;
      }
      return 0;
   }

   std::shared_ptr<AsyncSocket>                        socket_;
   Limits                                              limits_;
   Timeouts                                            timeouts_;
   nghttp2_session*                                    session_{};
   std::mutex                                          session_mutex_;
   promise::Mutex                                      write_mutex_;
   std::map<std::int32_t, std::shared_ptr<Pending>>    pending_{};
   std::vector<std::pair<std::int32_t, std::uint32_t>> closed_streams_{};
   std::atomic<bool>                                   closed_{false};
   std::atomic<bool>                                   goaway_{false};
   std::mutex                                          done_mutex_;
   std::condition_variable                             done_cv_;
   bool                                                run_done_{false};
};

Http2ClientConnection::Http2ClientConnection(std::shared_ptr<Impl> impl)
   : impl_(std::move(impl)) {}

Http2ClientConnection::~Http2ClientConnection() {
   if (impl_) {
      impl_->Close();
   }
}

std::shared_ptr<Http2ClientConnection>
Http2ClientConnection::Create(
  std::shared_ptr<AsyncSocket> socket,
  Limits                       limits,
  Timeouts                     timeouts
) {
   auto impl = std::make_shared<Impl>(std::move(socket), std::move(limits), std::move(timeouts));
   auto connection = std::shared_ptr<Http2ClientConnection>(new Http2ClientConnection{impl});
   impl->Start();
   return connection;
}

Promise<Http2ClientResponse>
Http2ClientConnection::Request(Http2ClientRequest request) {
   return impl_->Request(std::move(request));
}

void
Http2ClientConnection::Close() {
   if (impl_) {
      impl_->Close();
   }
}

void
Http2ClientConnection::WaitClosed() {
   if (impl_) {
      impl_->WaitClosed();
   }
}

bool
Http2ClientConnection::Closed() const noexcept {
   return !impl_ || impl_->Closed();
}

}  // namespace transport

#endif  // JSPRONET_HAS_HTTP2
