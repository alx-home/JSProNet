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

#include <jspronet/http/Http2.h>

#if JSPRONET_HAS_HTTP2

#   include <jspronet/http/Compression.h>
#   include <jspronet/core/Error.h>

// nghttp2's public header uses `ssize_t`, which comes from its own build configuration. A consumer
// compiling against it on MSVC has to supply the type: `SSIZE_T` from `basetsd.h` is the same
// pointer-sized signed integer.
#   if defined(_WIN32) && !defined(_WIN32_WCE)
#      include <basetsd.h>
#      if !defined(ssize_t)
using ssize_t = SSIZE_T;
#      endif
#   endif

#   include <nghttp2/nghttp2.h>

#   include <algorithm>
#   include <array>
#   include <bit>
#   include <chrono>
#   include <cstdint>
#   include <cstring>
#   include <deque>
#   include <map>
#   include <memory>
#   include <mutex>
#   include <optional>
#   include <set>
#   include <span>
#   include <string>
#   include <utility>
#   include <vector>

namespace transport {
namespace {

/** @brief Frame size advertised, in kibibytes: 16 KiB is the protocol default and the safe value.
 */
constexpr std::size_t FRAME_SIZE_KIB = 16;
/** @brief Bytes in one kibibyte. */
constexpr std::size_t BYTES_PER_KIB = 1024;
/** @brief Largest frame this server advertises. */
constexpr std::size_t MAX_FRAME_SIZE = FRAME_SIZE_KIB * BYTES_PER_KIB;

/** @brief How much request body one stream may accumulate before the parser rejects it. */
constexpr std::size_t MAX_CONCURRENT_STREAMS = 128;

/** @brief Length in bytes of an HTTP/2 frame header (RFC 9113 4.1). */
constexpr std::size_t FRAME_HEADER_BYTES = 9;
/** @brief Byte index of the length field's most significant byte in a frame header. */
constexpr std::size_t FRAME_LENGTH_HIGH_BYTE = 0;
/** @brief Byte index of the length field's middle byte. */
constexpr std::size_t FRAME_LENGTH_MID_BYTE = 1;
/** @brief Byte index of the length field's low byte. */
constexpr std::size_t FRAME_LENGTH_LOW_BYTE = 2;
/** @brief Byte index of the frame type byte. */
constexpr std::size_t FRAME_TYPE_BYTE = 3;
/** @brief Byte index of the stream identifier's high byte (holds the reserved bit too). */
constexpr std::size_t FRAME_STREAM_HIGH_BYTE = 5;
/** @brief Byte index of the stream identifier's second byte. */
constexpr std::size_t FRAME_STREAM_MID_HIGH_BYTE = 6;
/** @brief Byte index of the stream identifier's third byte. */
constexpr std::size_t FRAME_STREAM_MID_LOW_BYTE = 7;
/** @brief Byte index of the stream identifier's low byte. */
constexpr std::size_t FRAME_STREAM_LOW_BYTE = 8;
/** @brief Bit mask removing the reserved bit from the stream identifier's high byte. */
constexpr std::uint32_t STREAM_ID_HIGH_MASK = 0x7Fu;

/** @brief Time allowed to drain unread bytes before the HTTP/2 socket is closed, in milliseconds.
 */
constexpr std::int64_t DRAIN_READ_TIMEOUT_MS = 50;

/** @brief View a pointer as a pointer to another byte type without `reinterpret_cast`. */
template <typename T, typename U>
[[nodiscard]] T*
BytePtr(U* pointer) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(pointer);
   return std::bit_cast<T*>(raw);
}

/** @brief Convert a string pair to the `nghttp2_nv` view the submission call reads. */
nghttp2_nv
ToNv(std::string& name, std::string& value) noexcept {
   nghttp2_nv view{};
   view.name     = BytePtr<std::uint8_t>(name.data());
   view.value    = BytePtr<std::uint8_t>(value.data());
   view.namelen  = name.size();
   view.valuelen = value.size();
   view.flags    = NGHTTP2_NV_FLAG_NONE;

   return view;
}

/**
 * @brief One connection's HTTP/2 state: the nghttp2 session, the partial requests and the queue of
 * frames waiting to be written.
 */
class Http2Connection : public std::enable_shared_from_this<Http2Connection> {
public:
   Http2Connection(
     std::shared_ptr<AsyncSocket>                                 socket,
     Http2AsyncRequestHandler                                     handler,
     Limits                                                       limits,
     CompressionPolicy                                            compression,
     std::function<void(HttpRequest const&, HttpResponse const&)> on_exchange
   )
      : socket_{std::move(socket)}
      , handler_{std::move(handler)}
      , limits_{std::move(limits)}
      , compression_{std::move(compression)}
      , on_exchange_{std::move(on_exchange)} {
      nghttp2_session_callbacks* callbacks = nullptr;
      if (nghttp2_session_callbacks_new(&callbacks) != 0) {
         throw TransportError{ErrorCode::INVALID_HTTP, "Cannot allocate HTTP/2 callbacks"};
      }

      // The callbacks receive this object through `user_data`, so they are all thin forwarders.
      nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, &OnBeginHeaders);
      nghttp2_session_callbacks_set_on_header_callback(callbacks, &OnHeader);
      nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, &OnDataChunk);
      nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, &OnFrameRecv);
      nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, &OnStreamClose);
      nghttp2_session_callbacks_set_send_callback(callbacks, &OnSend);

      // nghttp2 otherwise retains up to MAX_CONCURRENT_STREAMS closed streams per session to keep
      // them in its RFC 7540 priority tree. Nothing here schedules streams by priority, so that
      // retention is pure overhead: a soak of 500 connections showed about twenty kilobytes per
      // connection for it.
      nghttp2_option* option = nullptr;
      if (nghttp2_option_new(&option) != 0) {
         nghttp2_session_callbacks_del(callbacks);
         throw TransportError{ErrorCode::INVALID_HTTP, "Cannot allocate HTTP/2 options"};
      }
      nghttp2_option_set_no_closed_streams(option, 1);

      auto const status = nghttp2_session_server_new2(&session_, callbacks, this, option);
      nghttp2_option_del(option);
      nghttp2_session_callbacks_del(callbacks);

      if (status != 0) {
         throw TransportError{ErrorCode::INVALID_HTTP, "Cannot create an HTTP/2 session"};
      }

      // SETTINGS_MAX_CONCURRENT_STREAMS tells the peer how much parallelism it may use; without it
      // a client is entitled to open as many streams as it likes.
      std::array<nghttp2_settings_entry, 2> settings{{
        {.settings_id = NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS,
         .value       = static_cast<std::uint32_t>(MAX_CONCURRENT_STREAMS)},
        {.settings_id = NGHTTP2_SETTINGS_MAX_FRAME_SIZE,
         .value       = static_cast<std::uint32_t>(MAX_FRAME_SIZE)},
      }};

      if (
        nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, settings.data(), settings.size()) != 0
      ) {
         throw TransportError{ErrorCode::INVALID_HTTP, "Cannot submit HTTP/2 settings"};
      }

      auto [drain, resolve, reject] = Promise<void>::Create();
      drain_promise_                = std::move(drain);
      drain_resolve_                = std::move(resolve);
      static_cast<void>(reject);
   }

   ~Http2Connection() {
      if (session_ != nullptr) {
         nghttp2_session_del(session_);
      }
   }

   Http2Connection(Http2Connection const&)            = delete;
   Http2Connection& operator=(Http2Connection const&) = delete;
   Http2Connection(Http2Connection&&)                 = delete;
   Http2Connection& operator=(Http2Connection&&)      = delete;

   /** @brief Whether the session wants more input. */
   [[nodiscard]] bool WantsInput() {
      std::scoped_lock lock{mutex_};
      return nghttp2_session_want_read(session_) != 0;
   }

   /**
    * @brief Feed received bytes into the session and start the newly completed requests.
    *
    * @param data Bytes received from the peer.
    *
    * @return False when the connection has to close (a protocol error was answered with GOAWAY).
    */
   [[nodiscard]] bool Feed(std::string_view data) noexcept(false) {
      std::vector<ReadyRequest> ready{};
      std::exception_ptr        failure{};
      bool                      protocol_error = false;
      {
         std::scoped_lock lock{mutex_};
         try {
            if (!invalid_stream_ && !closed_stream_violation_) {
               ScanFrames(data);
            }

            if (invalid_stream_ || closed_stream_violation_) {
               protocol_error = true;

               // RFC 9113 5.1: DATA or HEADERS received after the stream closed (RST_STREAM or
               // END_STREAM) is a STREAM_CLOSED error. With closed streams not retained by
               // nghttp2, the frame scanner is what remembers the stream was closed, so the
               // connection error is raised here on its behalf.
               auto const error =
                 closed_stream_violation_ ? NGHTTP2_STREAM_CLOSED : NGHTTP2_PROTOCOL_ERROR;
               if (nghttp2_session_terminate_session(session_, error) == 0) {
                  FlushLocked();
               }

               QueueOutputLocked();
            } else {
               auto const bytes    = std::span{data};
               auto const consumed = nghttp2_session_mem_recv(
                 session_, BytePtr<std::uint8_t const>(bytes.data()), data.size()
               );

               if (consumed < 0) {
                  throw TransportError{ErrorCode::INVALID_HTTP, "HTTP/2 protocol error"};
               }

               PullReadyLocked(ready);
               FlushLocked();
               QueueOutputLocked();
            }
         } catch (...) {
            failure = std::current_exception();
         }
      }

      StartWritePump();
      if (failure) {
         std::rethrow_exception(failure);
      }

      if (protocol_error) {
         return false;
      }

      Launch(std::move(ready));
      return true;
   }

   /** @brief Note that no further input will be read; resolves `Drained` once work and output end.
    */
   void SetInputDone() {
      std::shared_ptr<promise::Resolve<void>> finished{};
      {
         std::scoped_lock lock{mutex_};
         input_done_ = true;
         finished    = FinishIfDrainedLocked();
      }

      if (finished) {
         (*finished)();
      }
   }

   /** @brief Resolves when input ended, every started handler answered and all output was written.
    */
   [[nodiscard]] Promise<void> Drained() const { return drain_promise_; }

   /** @brief Flush whatever the session still wants to send and queue it for writing. */
   void DrainOutput() {
      {
         std::scoped_lock lock{mutex_};
         if (!write_failed_) {
            try {
               FlushLocked();
            } catch (std::exception const&) {
               write_failed_ = true;
            }

            QueueOutputLocked();
         }
      }
      StartWritePump();
   }

private:
   /** @brief One request being assembled. */
   struct PendingRequest {
      HttpRequest request_{};
      std::size_t body_bytes_{0};
      bool        header_block_done_{false};
      /** @brief Set when the request violates the limits, so the answer is 413 rather than a parse.
       */
      std::optional<Status> reject_{};
   };

   /** @brief Translate a pseudo-header to the enum this library uses. */
   static Method MethodOf(std::string_view value) noexcept { return MethodFromName(value); }

   /** @brief Callback: a new stream's header block started. */
   static int
   OnBeginHeaders(nghttp2_session* session, nghttp2_frame const* frame, void* user_data) {
      static_cast<void>(session);
      auto& self = *static_cast<Http2Connection*>(user_data);

      if (frame->hd.type != NGHTTP2_HEADERS) {
         return 0;  // trailers are ignored rather than treated as a new request
      }

      self.pending_.emplace(frame->hd.stream_id, PendingRequest{});
      return 0;
   }

   /**
    * @brief Walk the frame headers of incoming bytes and reject a stream id going backwards.
    *
    * RFC 9113 5.1.1 requires a client's new stream identifiers to be strictly increasing, and a
    * server that sees one smaller than a previous stream's must fail the connection with
    * PROTOCOL_ERROR. nghttp2 deliberately ignores such a HEADERS frame instead of failing the
    * connection (nghttp2_session.c: "we are very conservative here"), because a library cannot
    * remember every stream it has closed and a stale trailer must not kill a connection. This
    * layer does know: it sees every request on this connection, so a HEADERS frame for a stream
    * that is not currently being assembled and whose id is not greater than the highest seen is
    * unambiguously invalid. The check runs on the frame headers before nghttp2 sees them, keeping
    * the framing logic tiny: only the 9-byte frame header and the payload length to skip matter.
    *
    * @param data Raw bytes as received, possibly part-way through a frame.
    *
    * @throws std::bad_alloc if a stream identifier cannot be recorded in the opened/closed ranges.
    */
   void ScanFrames(std::string_view data) noexcept(false) {
      // The first 24 bytes of the connection are the client preface string, not a frame.
      std::size_t offset = 0;
      while (preface_remaining_ > 0 && offset < data.size()) {
         ++offset;
         --preface_remaining_;
      }

      for (; offset < data.size(); ++offset) {
         auto const byte = static_cast<std::uint8_t>(data.at(offset));

         if (scan_header_size_ < scan_header_.size()) {
            scan_header_.at(scan_header_size_++) = byte;

            if (scan_header_size_ < scan_header_.size()) {
               continue;
            }

            auto const length =
              (static_cast<std::uint32_t>(scan_header_.at(FRAME_LENGTH_HIGH_BYTE)) << 16)
              | (static_cast<std::uint32_t>(scan_header_.at(FRAME_LENGTH_MID_BYTE)) << 8)
              | static_cast<std::uint32_t>(scan_header_.at(FRAME_LENGTH_LOW_BYTE));
            auto const type = scan_header_.at(FRAME_TYPE_BYTE);
            auto const stream_id =
              ((static_cast<std::uint32_t>(scan_header_.at(FRAME_STREAM_HIGH_BYTE))
                & STREAM_ID_HIGH_MASK)
               << 24)
              | (static_cast<std::uint32_t>(scan_header_.at(FRAME_STREAM_MID_HIGH_BYTE)) << 16)
              | (static_cast<std::uint32_t>(scan_header_.at(FRAME_STREAM_MID_LOW_BYTE)) << 8)
              | static_cast<std::uint32_t>(scan_header_.at(FRAME_STREAM_LOW_BYTE));
            scan_remaining_ = length;

            if (stream_id != 0 && type != NGHTTP2_PRIORITY) {
               auto const id = static_cast<std::int32_t>(stream_id);

               if (type == NGHTTP2_RST_STREAM && WasOpened(id)) {
                  // The peer reset the stream: frames that follow in the same read are already
                  // addressed to a closed stream, before nghttp2 has reported the close.
                  RememberClosed(id);
               }

               if (type == NGHTTP2_HEADERS) {
                  if (WasClosed(id)) {
                     closed_stream_violation_ = true;
                     return;
                  }

                  if (id > highest_stream_id_) {
                     highest_stream_id_ = id;
                     RememberOpened(id);
                  } else if (!pending_.contains(id) && !WasOpened(id)) {
                     // Lower than a stream already accepted and never opened before: this is a new
                     // stream whose identifier goes backwards, not a trailer on an existing one.
                     invalid_stream_ = true;
                     return;
                  }
               } else if (type == NGHTTP2_DATA && WasClosed(id)) {
                  closed_stream_violation_ = true;
                  return;
               }
            }

            if (scan_remaining_ == 0) {
               scan_header_size_ = 0;
            }
         } else if (--scan_remaining_ == 0) {
            scan_header_size_ = 0;
         }
      }
   }

   /** @brief Callback: one header field arrived. */
   static int OnHeader(
     nghttp2_session*     session,
     nghttp2_frame const* frame,
     std::uint8_t const*  name,
     std::size_t          namelen,
     std::uint8_t const*  value,
     std::size_t          valuelen,
     std::uint8_t         flags,
     void*                user_data
   ) {
      static_cast<void>(session);
      static_cast<void>(flags);
      auto& self = *static_cast<Http2Connection*>(user_data);

      auto const it = self.pending_.find(frame->hd.stream_id);
      if (it == self.pending_.end() || it->second.reject_) {
         return 0;
      }

      auto&      pending = it->second;
      auto const field   = std::string_view{BytePtr<char const>(name), namelen};
      auto const content = std::string_view{BytePtr<char const>(value), valuelen};

      // Pseudo-headers carry the request line; they are not headers and must not be stored as such.
      if (!field.empty() && field.front() == ':') {
         if (field == ":method") {
            pending.request_.method_     = MethodOf(content);
            pending.request_.method_raw_ = std::string{content};
         } else if (field == ":path") {
            pending.request_.target_ = std::string{content};
         } else if (field == ":scheme") {
            // Not representable in the HTTP/1.1 request model; the target is what handlers read.
         } else if (field == ":authority") {
            pending.request_.headers_.emplace_back("Host", std::string{content});
         }
         return 0;
      }

      pending.request_.major_ = 2;
      pending.request_.minor_ = 0;

      if (EqualsAsciiNoCase(field, "host") && pending.request_.Get(Header::HOST)) {
         // `:authority` already supplied it; a duplicate Host is a request-smuggling shape.
         pending.reject_ = Status::BAD_REQUEST;
         return 0;
      }

      pending.request_.headers_.emplace_back(std::string{field}, std::string{content});

      // Header limits apply per stream: HTTP/2 lets one stream carry a header block as large as the
      // peer likes, and a limit that is only checked on the HTTP/1.1 path is not a limit.
      auto total = std::size_t{0};
      for (auto const& [header_name, header_value] : pending.request_.headers_) {
         total += header_name.size() + header_value.size() + 4;
      }
      if (total > self.limits_.header_bytes_) {
         pending.reject_ = Status::REQUEST_HEADER_FIELDS_TOO_LARGE;
      }

      return 0;
   }

   /** @brief Callback: body bytes arrived for a stream. */
   static int OnDataChunk(
     nghttp2_session*    session,
     std::uint8_t        flags,
     std::int32_t        stream_id,
     std::uint8_t const* data,
     std::size_t         length,
     void*               user_data
   ) {
      static_cast<void>(session);
      static_cast<void>(flags);
      auto& self = *static_cast<Http2Connection*>(user_data);

      auto const it = self.pending_.find(stream_id);
      if (it == self.pending_.end() || it->second.reject_) {
         return 0;
      }

      auto& pending = it->second;
      pending.body_bytes_ += length;

      if (pending.body_bytes_ > self.limits_.body_bytes_) {
         pending.reject_ = Status::CONTENT_TOO_LARGE;
      } else {
         pending.request_.body_.append(BytePtr<char const>(data), length);
      }

      // Credits are returned so the peer's send window reopens. Consuming as the data arrives is
      // what keeps flow control honest; withholding it until the handler finishes would stall a
      // multiplexed connection behind one slow request.
      nghttp2_session_consume(session, stream_id, length);
      return 0;
   }

   /** @brief Callback: a frame finished; `END_STREAM` means the request is complete. */
   static int OnFrameRecv(nghttp2_session* session, nghttp2_frame const* frame, void* user_data) {
      static_cast<void>(session);
      auto& self = *static_cast<Http2Connection*>(user_data);

      if (!(frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
         return 0;
      }

      if (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA) {
         return 0;
      }

      if (self.pending_.contains(frame->hd.stream_id)) {
         self.ready_.push_back(frame->hd.stream_id);
      }

      return 0;
   }

   /** @brief Callback: a stream finished, one way or another. */
   static int OnStreamClose(
     nghttp2_session* session,
     std::int32_t     stream_id,
     std::uint32_t    error_code,
     void*            user_data
   ) {
      static_cast<void>(session);
      static_cast<void>(error_code);

      auto& self = *static_cast<Http2Connection*>(user_data);
      try {
         self.pending_.erase(stream_id);
         // Closed streams are destroyed by nghttp2 (no_closed_streams), so the frame scanner
         // relies on this record to answer late DATA/HEADERS with STREAM_CLOSED.
         self.RememberClosed(stream_id);
      } catch (...) {
         // A C callback must not let an exception unwind into nghttp2; failing the callback makes
         // the library abort the session cleanly instead.
         return NGHTTP2_ERR_CALLBACK_FAILURE;
      }
      return 0;
   }

   /** @brief Callback: nghttp2 has bytes to write. */
   static ssize_t OnSend(
     nghttp2_session*    session,
     std::uint8_t const* data,
     std::size_t         length,
     int                 flags,
     void*               user_data
   ) {
      static_cast<void>(session);
      static_cast<void>(flags);

      auto& self = *static_cast<Http2Connection*>(user_data);
      self.output_.append(BytePtr<char const>(data), length);
      return static_cast<ssize_t>(length);
   }

   /** @brief Submit a response for a stream; the caller holds `mutex_`. */
   void SubmitLocked(std::int32_t stream_id, HttpResponse const& response, bool head) noexcept(
     false
   ) {
      // Header names and values are owned by this vector and must outlive
      // `nghttp2_submit_response`, which copies them - but the `nghttp2_nv` entries point into it,
      // so it is kept alive until after the call.
      std::vector<std::pair<std::string, std::string>> header_storage{};

      header_storage.emplace_back(":status", std::to_string(ToCode(response.status_)));

      // RFC 9110 6.6.1: a server generates a `Date` on every response except 1xx. The HTTP/1.1
      // serializer does this itself; here the header block is built by hand, so it has to be added.
      // Skipped when the caller already set one.
      auto const has_date = std::ranges::any_of(response.headers_, [](auto const& header) {
         return EqualsAsciiNoCase(header.first, "date");
      });
      if (!has_date && StatusClass(response.status_) != 1) {
         header_storage.emplace_back("date", std::string{HttpDate()});
      }

      for (auto const& [name, value] : response.headers_) {
         header_storage.emplace_back(name, value);
      }
      if (response.include_content_length_) {
         header_storage.emplace_back("content-length", std::to_string(response.body_.size()));
      }

      std::vector<nghttp2_nv> views{};
      views.reserve(header_storage.size());
      for (auto& [name, value] : header_storage) {
         views.push_back(ToNv(name, value));
      }

      // RFC 9110 9.3.2: a HEAD response carries the headers a GET would - `content-length`
      // included - and no body. Submitting without a data provider does exactly that: the HEADERS
      // frame carries `END_STREAM` and no DATA frame follows.
      if (head) {
         auto const submitted =
           nghttp2_submit_response(session_, stream_id, views.data(), views.size(), nullptr);
         if (submitted != 0) {
            throw TransportError{ErrorCode::INVALID_HTTP, "Cannot submit an HTTP/2 response"};
         }
         return;
      }

      // Bodies are owned by the session until the frame is read: the state is released into
      // `source.ptr` and destroyed by the data provider when it reports EOF.
      nghttp2_data_provider      provider{};
      std::unique_ptr<BodyState> state{};
      if (!response.body_.empty()) {
         state                  = std::make_unique<BodyState>(BodyState{.body_ = response.body_});
         provider.source.ptr    = state.get();
         provider.read_callback = &ReadBody;
      }

      auto const status = nghttp2_submit_response(
        session_, stream_id, views.data(), views.size(), state ? &provider : nullptr
      );

      if (status != 0) {
         throw TransportError{ErrorCode::INVALID_HTTP, "Cannot submit an HTTP/2 response"};
      }

      // The session now owns the state; ReadBody releases it when the body reached EOF.
      [[maybe_unused]] auto* const released = state.release();
   }

   /** @brief Per-response body state, owned by the session until the frame is complete. */
   struct BodyState {
      std::string body_{};
      std::size_t offset_{0};
   };

   /** @brief Data provider for a response body: streams it out in frame-sized pieces. */
   static ssize_t ReadBody(
     nghttp2_session*     session,
     std::int32_t         stream_id,
     std::uint8_t*        buffer,
     std::size_t          length,
     std::uint32_t*       data_flags,
     nghttp2_data_source* source,
     void*                user_data
   ) {
      static_cast<void>(session);
      static_cast<void>(stream_id);
      static_cast<void>(user_data);

      auto&      state     = *static_cast<BodyState*>(source->ptr);
      auto const remaining = state.body_.size() - state.offset_;
      auto const take      = std::min(length, remaining);

      if (take > 0) {
         auto const slice = std::span{state.body_}.subspan(state.offset_, take);
         std::memcpy(buffer, slice.data(), take);
         state.offset_ += take;
      }

      if (state.offset_ >= state.body_.size()) {
         *data_flags |= NGHTTP2_DATA_FLAG_EOF;
         // The body is released here because this is the last callback for it.
         auto const owned = std::unique_ptr<BodyState>{&state};
      }

      return static_cast<ssize_t>(take);
   }

   std::shared_ptr<AsyncSocket>                                 socket_;
   Http2AsyncRequestHandler                                     handler_;
   Limits                                                       limits_{};
   CompressionPolicy                                            compression_{};
   std::function<void(HttpRequest const&, HttpResponse const&)> on_exchange_{};

   /** @brief Guards the nghttp2 session, request assembly and the output queue. */
   mutable std::mutex mutex_{};

   nghttp2_session*                       session_{nullptr};
   std::map<std::int32_t, PendingRequest> pending_{};
   std::vector<std::int32_t>              ready_{};
   std::string                            output_{};
   /** @brief Complete frames waiting for the write pump, in order; guarded by `mutex_`. */
   std::deque<std::string> write_queue_{};
   /** @brief Whether a socket write is currently in flight; guarded by `mutex_`. */
   bool writing_{false};
   /** @brief Set when a write failed; further output is dropped; guarded by `mutex_`. */
   bool write_failed_{false};
   /** @brief Handlers started and not finished yet; guarded by `mutex_`. */
   std::size_t in_flight_{0};
   /** @brief Whether the read loop ended; guarded by `mutex_`. */
   bool input_done_{false};
   /** @brief Whether the drain promise was already resolved; guarded by `mutex_`. */
   bool                                    drained_{false};
   std::shared_ptr<promise::Resolve<void>> drain_resolve_{};
   Promise<void>                           drain_promise_{Promise<void>::Resolve()};

   /** @brief One request that finished arriving and is ready for the handler. */
   struct ReadyRequest {
      std::int32_t          stream_id_{0};
      HttpRequest           request_{};
      std::optional<Status> reject_{};
   };

   /** @brief Move completed requests out of `ready_`, counting them as in flight. */
   void PullReadyLocked(std::vector<ReadyRequest>& out) {
      auto ready = std::exchange(ready_, {});
      for (auto const stream_id : ready) {
         auto const it = pending_.find(stream_id);
         if (it == pending_.end()) {
            continue;
         }

         ReadyRequest item{};
         item.stream_id_ = stream_id;
         item.request_   = std::move(it->second.request_);
         item.reject_    = it->second.reject_;

         pending_.erase(it);
         out.push_back(std::move(item));
         ++in_flight_;
      }
   }

   /** @brief Start the handler of every ready request as its own detached task. */
   void Launch(std::vector<ReadyRequest> ready) {
      for (auto& item : ready) {
         Promise<void> task{
           [self = shared_from_this(), item = std::move(item)]() mutable -> Promise<void> {
              HttpResponse response{};
              if (item.reject_) {
                 response =
                   HttpResponse::Text(*item.reject_, std::string{ReasonPhrase(*item.reject_)});
              } else {
                 try {
                    response = co_await self->handler_(item.request_);
                 } catch (...) {
                    response =
                      HttpResponse::Text(Status::INTERNAL_SERVER_ERROR, "Internal Server Error");
                 }
              }

              self->Complete(
                item.stream_id_, item.request_, std::move(response), item.reject_.has_value()
              );
              co_return;
           }
         };
         std::move(task).Detach();
      }
   }

   /** @brief Submit one handler's response, flush it and account for the finished stream. */
   void Complete(
     std::int32_t       stream_id,
     HttpRequest const& request,
     HttpResponse       response,
     bool               rejected
   ) noexcept {
      std::shared_ptr<promise::Resolve<void>> finished{};
      bool                                    failed = false;
      {
         std::scoped_lock lock{mutex_};
         try {
            if (!write_failed_) {
               // Same coding as the HTTP/1.1 path, from the same policy: a client that asked for
               // gzip must not have to notice which protocol it got. Applied before the exchange
               // report, so the log records the bytes that actually go out.
               if (!rejected) {
                  auto const accept = request.Get(Header::ACCEPT_ENCODING);
                  ApplyCompression(response, accept.value_or(std::string_view{}), compression_);
               }

               if (on_exchange_) {
                  on_exchange_(request, response);
               }

               SubmitLocked(stream_id, response, request.method_ == Method::HEAD);
               FlushLocked();
               QueueOutputLocked();
            }
         } catch (...) {
            failed = true;
         }
         if (in_flight_ > 0) {
            --in_flight_;
         }
         finished = FinishIfDrainedLocked();
      }

      if (failed) {
         socket_->Stop();
         return;
      }
      StartWritePump();
      if (finished) {
         (*finished)();
      }
   }

   /** @brief Flush the session's pending frames into `output_`; the caller holds `mutex_`. */
   void FlushLocked() noexcept(false) {
      if (nghttp2_session_send(session_) != 0) {
         throw TransportError{ErrorCode::INVALID_HTTP, "HTTP/2 send failed"};
      }
   }

   /** @brief Move `output_` into the write queue; the caller holds `mutex_`. */
   void QueueOutputLocked() {
      if (!output_.empty()) {
         write_queue_.push_back(std::exchange(output_, {}));
      }
   }

   /** @brief Resolve the drain promise when nothing is left to run or write; caller holds lock. */
   std::shared_ptr<promise::Resolve<void>> FinishIfDrainedLocked() {
      if (
        input_done_ && in_flight_ == 0 && (write_failed_ || (!writing_ && write_queue_.empty()))
        && !drained_
      ) {
         drained_ = true;
         return std::move(drain_resolve_);
      }
      return {};
   }

   /** @brief Start the next socket write when none is in flight and output is queued. */
   void StartWritePump() {
      std::string data{};
      {
         std::scoped_lock lock{mutex_};
         if (writing_ || write_failed_ || write_queue_.empty()) {
            return;
         }
         writing_ = true;
         data     = std::move(write_queue_.front());
         write_queue_.pop_front();
      }

      try {
         auto self       = shared_from_this();
         auto write      = socket_->Write(std::move(data));
         auto completion = std::move(write)
                             .Then([self] {
                                self->OnWriteComplete(false);
                             })
                             .Catch([self](std::exception_ptr const&) {
                                self->OnWriteComplete(true);
                             });
         std::move(completion).Detach();
      } catch (...) {
         OnWriteComplete(true);
      }
   }

   /** @brief Retire one socket write and continue the pump or finish the drain. */
   void OnWriteComplete(bool failed) noexcept {
      std::shared_ptr<promise::Resolve<void>> finished{};
      {
         std::scoped_lock lock{mutex_};
         writing_ = false;
         if (failed) {
            write_failed_ = true;
            write_queue_.clear();
         }

         finished = FinishIfDrainedLocked();
      }

      if (failed) {
         socket_->Stop();
      }

      if (finished) {
         (*finished)();
      }

      if (!failed) {
         StartWritePump();
      }
   }
   /** @brief Client preface bytes the scanner still has to skip before the first frame header. */
   std::size_t preface_remaining_{HTTP2_PREFACE.size()};
   /** @brief Frame-header scanner state: the bytes read so far and payload bytes left to skip. */
   std::array<std::uint8_t, FRAME_HEADER_BYTES> scan_header_{};
   std::size_t                                  scan_header_size_{0};
   std::uint32_t                                scan_remaining_{0};
   /** @brief Highest client-initiated stream id accepted so far; new ones must exceed it. */
   std::int32_t highest_stream_id_{0};

   /** @brief One contiguous run of opened client stream identifiers, each two apart. */
   struct StreamRange {
      std::int32_t first_{0};
      std::int32_t last_{0};
   };

   /**
    * @brief Client stream identifiers previously opened, as increasing ranges of step two.
    *
    * The frame scanner needs to tell a backwards *new* stream identifier from a frame on a stream
    * that was already opened - a trailer on an open stream, or a frame on a closed one. Keeping
    * every identifier ever seen in a set grows without bound on a long-lived connection (the HTTP/2
    * soak showed several megabytes per minute across a fleet). Client identifiers the peer
    * allocated sequentially form one range, and only a peer that skips identifiers creates a new
    * range, so the representation stays constant for normal traffic and is capped for hostile
    * skips.
    */
   std::vector<StreamRange> opened_ranges_{};
   /** @brief Set once a peer skipped more ranges than the cap; lower unknown ids are then left to
    *         nghttp2 rather than risking a false connection error. */
   bool opened_ranges_overflowed_{false};
   /** @brief Set when a new stream identifier went backwards. */
   bool invalid_stream_{false};
   /** @brief Set when DATA or HEADERS targets a stream that already closed. */
   bool closed_stream_violation_{false};

   /**
    * @brief Client stream identifiers that were closed, as increasing ranges of step two.
    *
    * nghttp2 is configured not to retain closed streams to keep long-lived connections small, so
    * it silently ignores DATA/HEADERS that arrive after a stream closed. RFC 9113 5.1 requires a
    * STREAM_CLOSED error for those frames; remembering which identifiers closed (compactly, with
    * the same range representation as `opened_ranges_`) lets the frame scanner detect them.
    * Concurrent active streams bound the number of gaps between closed ranges, so normal traffic
    * stays at a handful of ranges.
    */
   std::vector<StreamRange> closed_ranges_{};
   /** @brief Set once closed ranges could not be recorded; later frames are left to nghttp2. */
   bool closed_ranges_overflowed_{false};

   /** @brief Maximum ranges remembered per connection, about eight kilobytes. */
   static constexpr std::size_t MAX_OPENED_RANGES = 1024;
   /** @brief Maximum closed-stream ranges remembered per connection. */
   static constexpr std::size_t MAX_CLOSED_RANGES = 1024;

   /**
    * @brief Record that a client stream closed, merging adjacent ranges of step two.
    *
    * @param id Client stream identifier.
    *
    * @throws std::bad_alloc if a new closed range cannot be stored.
    */
   void RememberClosed(std::int32_t id) noexcept(false) {
      if (id <= 0 || (id & 1) == 0 || closed_ranges_overflowed_ || WasClosed(id)) {
         return;
      }

      // Fast path: sequential completions extend the last range.
      if (!closed_ranges_.empty() && std::int64_t{id} - closed_ranges_.back().last_ == 2) {
         closed_ranges_.back().last_ = id;
         return;
      }

      auto const pos =
        std::ranges::lower_bound(closed_ranges_, id, std::less<>{}, &StreamRange::first_);

      auto const previous_joins =
        pos != closed_ranges_.begin() && std::int64_t{std::prev(pos)->last_} + 2 == id;
      auto const next_joins = pos != closed_ranges_.end() && std::int64_t{id} + 2 == pos->first_;

      if (previous_joins && next_joins) {
         std::prev(pos)->last_ = pos->last_;
         closed_ranges_.erase(pos);
      } else if (previous_joins) {
         std::prev(pos)->last_ = id;
      } else if (next_joins) {
         pos->first_ = id;
      } else {
         if (closed_ranges_.size() >= MAX_CLOSED_RANGES) {
            // Hostile closure patterns only: stop tracking rather than grow without bound.
            closed_ranges_overflowed_ = true;
            return;
         }

         closed_ranges_.insert(pos, StreamRange{.first_ = id, .last_ = id});
      }
   }

   /** @brief Whether a client stream identifier has already closed. */
   [[nodiscard]] bool WasClosed(std::int32_t id) const noexcept {
      auto const it =
        std::ranges::lower_bound(closed_ranges_, id, std::less<>{}, &StreamRange::last_);

      return it != closed_ranges_.end() && it->first_ <= id && ((id - it->first_) % 2) == 0;
   }

   /**
    * @brief Record the highest stream identifier accepted so far.
    *
    * @param id Client stream identifier; greater than every identifier recorded so far.
    *
    * @throws std::bad_alloc if a new opened range cannot be stored.
    */
   void RememberOpened(std::int32_t id) noexcept(false) {
      // `id` is greater than every opened identifier, so the subtraction cannot overflow.
      if (!opened_ranges_.empty() && id - opened_ranges_.back().last_ == 2) {
         opened_ranges_.back().last_ = id;
         return;
      }

      if (opened_ranges_.size() < MAX_OPENED_RANGES) {
         opened_ranges_.push_back(StreamRange{.first_ = id, .last_ = id});
      } else {
         opened_ranges_overflowed_ = true;
      }
   }

   /** @brief Whether a lower identifier belongs to a stream opened earlier on this connection. */
   [[nodiscard]] bool WasOpened(std::int32_t id) const noexcept {
      auto const it =
        std::ranges::lower_bound(opened_ranges_, id, std::less<>{}, &StreamRange::last_);

      if (it != opened_ranges_.end() && it->first_ <= id) {
         return ((id - it->first_) % 2) == 0;
      }

      return opened_ranges_overflowed_;
   }
};

/** @brief Drive the connection until the peer closes or the session ends. */
Promise<void>
ServeImpl(
  std::shared_ptr<AsyncSocket>                                 socket,
  Http2AsyncRequestHandler                                     handler,
  Limits                                                       limits,
  CompressionPolicy                                            compression,
  std::string                                                  pending,
  std::function<void(HttpRequest const&, HttpResponse const&)> on_exchange
) {
   auto connection = std::make_shared<Http2Connection>(
     socket, std::move(handler), std::move(limits), std::move(compression), std::move(on_exchange)
   );

   std::exception_ptr failure{};
   try {
      // The preface (and possibly the first frames) arrived while the server was deciding which
      // protocol this connection speaks, so it is fed first. nghttp2 expects the preface as input.
      if (connection->Feed(pending)) {
         while (connection->WantsInput()) {
            auto input = co_await socket->Read();
            if (input.empty()) {
               break;
            }

            if (!connection->Feed(input)) {
               break;
            }
         }
      }
   } catch (...) {
      failure = std::current_exception();
   }

   // Flush anything still queued, then wait until every started handler answered and every frame
   // reached the socket. A response submitted from a handler thread is written by the pump, so this
   // wait is what keeps the connection alive until the last response is out.
   connection->DrainOutput();
   connection->SetInputDone();
   co_await connection->Drained();

   // Once nghttp2 has seen the peer's GOAWAY with no active streams it reports that it wants no
   // more input, and anything the peer sent after that stays unread in the kernel buffer. Closing
   // a socket with unread received bytes makes the OS send RST instead of FIN, so the peer sees a
   // connection reset rather than an orderly close - which is how h2spec's generic 3.8 test (send
   // GOAWAY, then PING) failed in CI while passing locally. Consume what is already there, bounded
   // by a short deadline, before returning so the close is clean.
   try {
      socket->SetReadDeadline(std::chrono::milliseconds{DRAIN_READ_TIMEOUT_MS});

      while (!(co_await socket->Read()).empty()) {
      }

      socket->SetReadDeadline(Duration::zero());
   } catch (std::exception const&) {
      // A timeout or reset during the drain is expected: the peer is gone either way.
      static_cast<void>(0);
   }

   if (failure) {
      std::rethrow_exception(failure);
   }
}

}  // namespace

bool
StartsWithHttp2Preface(std::string_view prefix) noexcept {
   // An empty buffer has matched nothing: the caller must keep reading rather than commit.
   if (prefix.empty()) {
      return false;
   }

   auto const length = std::min(prefix.size(), HTTP2_PREFACE.size());
   return std::string_view{HTTP2_PREFACE}.substr(0, length) == prefix.substr(0, length);
}

Promise<void>
ServeHttp2(
  std::shared_ptr<AsyncSocket>                                 socket,
  Http2RequestHandler                                          handler,
  Limits                                                       limits,
  CompressionPolicy                                            compression,
  std::string                                                  pending,
  std::function<void(HttpRequest const&, HttpResponse const&)> on_exchange
) {
   // The synchronous handler keeps its historical contract: it runs to completion before its
   // promise resolves. It is wrapped into the async seam so both overloads share one driver.
   Http2AsyncRequestHandler async_handler =
     [handler = std::move(handler)](HttpRequest const& request) -> Promise<HttpResponse> {
      return Promise<HttpResponse>::Resolve(handler(request));
   };

   return ServeHttp2(
     std::move(socket),
     std::move(async_handler),
     std::move(limits),
     std::move(compression),
     std::move(pending),
     std::move(on_exchange)
   );
}

Promise<void>
ServeHttp2(
  std::shared_ptr<AsyncSocket>                                 socket,
  Http2AsyncRequestHandler                                     handler,
  Limits                                                       limits,
  CompressionPolicy                                            compression,
  std::string                                                  pending,
  std::function<void(HttpRequest const&, HttpResponse const&)> on_exchange
) {
   return Promise<void>{[socket      = std::move(socket),
                         handler     = std::move(handler),
                         limits      = std::move(limits),
                         compression = std::move(compression),
                         pending     = std::move(pending),
                         on_exchange = std::move(on_exchange)]() mutable {
      return ServeImpl(
        socket, handler, limits, std::move(compression), std::move(pending), on_exchange
      );
   }};
}

}  // namespace transport

#endif
