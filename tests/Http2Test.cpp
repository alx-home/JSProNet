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

/**
 * @file Http2Test.cpp
 * @brief End-to-end cleartext HTTP/2 through a real client session.
 *
 * Nothing here is mocked: the test opens a loopback connection, drives an nghttp2 *client* session
 * with real HPACK-encoded frames, and parses the server's real response frames. A protocol layer
 * that only compiles is worth nothing, so the assertions are on what a client actually observes.
 */

#include <jspronet/http/Http2.h>

#if JSPRONET_HAS_HTTP2

#   include <jspronet/server/Server.h>
#   include <jspronet/core/SocketPlatform.h>
#   include <jspronet/core/Types.h>

#   include <catch2/catch_test_macros.hpp>

#   if defined(_WIN32)
// nghttp2's public header uses `ssize_t`, which comes from its own build configuration. On MSVC
// `SSIZE_T` is the same pointer-sized signed integer.
#      include <basetsd.h>
#      if !defined(ssize_t)
using ssize_t = SSIZE_T;
#      endif
#      include <ws2tcpip.h>
#   else
#      include <arpa/inet.h>
#      include <netinet/in.h>
#      include <sys/socket.h>
#   endif

#   include <nghttp2/nghttp2.h>

#   include <array>
#   include <bit>
#   include <chrono>
#   include <condition_variable>
#   include <cstddef>
#   include <cstdint>
#   include <cstring>
#   include <functional>
#   include <map>
#   include <memory>
#   include <mutex>
#   include <optional>
#   include <set>
#   include <span>
#   include <stdexcept>
#   include <string>
#   include <string_view>
#   include <utility>
#   include <vector>

namespace {

using namespace std::chrono_literals;

constexpr std::chrono::seconds      SHORT_WAIT{5};
constexpr std::chrono::seconds      LONG_WAIT{10};
constexpr std::chrono::seconds      DRAIN_WAIT{2};
constexpr std::chrono::milliseconds POLL_SLEEP{1};
constexpr std::size_t               READ_CHUNK_BYTES               = 4096;
constexpr std::size_t               EXCHANGE_CHUNK_BYTES           = 8192;
constexpr std::size_t               COMPRESS_BODY_BYTES            = 8192;
constexpr std::size_t               LARGE_POST_BYTES               = 40'000;
constexpr std::size_t               SMALL_BODY_LIMIT               = 64;
constexpr std::size_t               OVER_LIMIT_POST_BYTES          = 4096;
constexpr std::size_t               HEADER_LIMIT_BYTES             = 256;
constexpr std::size_t               PADDING_HEADER_BYTES           = 1024;
constexpr std::size_t               FRAME_HEADER_BYTES             = 9;
constexpr std::size_t               SETTINGS_FRAME_BYTES           = 9;
constexpr std::size_t               HEADERS_BLOCK_BYTES            = 14;
constexpr std::uint8_t              H2_TYPE_DATA                   = 0x00;
constexpr std::uint8_t              H2_TYPE_HEADERS                = 0x01;
constexpr std::uint8_t              H2_TYPE_RST_STREAM             = 0x03;
constexpr std::uint8_t              H2_TYPE_SETTINGS               = 0x04;
constexpr std::uint8_t              H2_TYPE_GOAWAY                 = 0x07;
constexpr std::uint8_t              H2_FLAG_END_STREAM             = 0x01;
constexpr std::uint8_t              H2_FLAG_END_HEADERS            = 0x04;
constexpr std::uint8_t              H2_FLAG_END_STREAM_END_HEADERS = 0x05;
constexpr std::uint8_t              H2_ERROR_PROTOCOL_ERROR        = 0x01;
constexpr std::uint8_t              H2_ERROR_STREAM_CLOSED         = 0x05;
constexpr std::uint32_t             BYTE_MASK                      = 0xFFU;
constexpr std::uint32_t             FRAME_LENGTH_MASK              = 0xFFFFFFU;
constexpr unsigned                  BITS_PER_BYTE                  = 8;
constexpr std::size_t               GOAWAY_ERROR_OFFSET            = 4;
constexpr std::size_t               GOAWAY_ERROR_BYTES             = 4;
constexpr std::uint32_t             H2_STREAM_ID_MASK              = 0x7FFFFFFFU;
constexpr std::uint32_t             FIRST_REQUEST_STREAM_ID        = 1;
constexpr std::uint32_t             THIRD_REQUEST_STREAM_ID        = 3;
constexpr std::uint32_t             FIFTH_REQUEST_STREAM_ID        = 5;
constexpr std::size_t               MAX_CONCURRENT_STREAM_THREADS  = 4;
constexpr std::size_t               CLIENT_STREAM_COUNT            = 3;

/** @brief View a pointer as a pointer to another byte type without `reinterpret_cast`. */
template <typename T, typename U>
[[nodiscard]] T*
BytePtr(U* pointer) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(pointer);
   return std::bit_cast<T*>(raw);
}

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
sockaddr*
SockAddr(sockaddr_in& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

/** @brief Read a big-endian unsigned integer from @p bytes. */
std::uint32_t
BigEndianValue(std::span<char const> bytes) noexcept {
   std::uint32_t value = 0;
   for (auto const byte : bytes) {
      value = (value << BITS_PER_BYTE) | static_cast<unsigned char>(byte);
   }
   return value;
}

/** @brief Append @p value as a big-endian integer of @p BYTES bytes to @p out. */
template <std::size_t BYTES>
void
AppendBigEndian(std::string& out, std::uint32_t value) {
   for (std::size_t i = 0; i < BYTES; ++i) {
      auto const shift = static_cast<unsigned>(BITS_PER_BYTE * (BYTES - 1 - i));
      out.push_back(static_cast<char>((value >> shift) & BYTE_MASK));
   }
}

/** @brief The client half of the exchange: an nghttp2 client session plus what it received. */
class Client {
public:
   Client() {
      nghttp2_session_callbacks* callbacks = nullptr;
      REQUIRE(nghttp2_session_callbacks_new(&callbacks) == 0);
      nghttp2_session_callbacks_set_on_header_callback(callbacks, &OnHeader);
      nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, &OnData);
      nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, &OnFrame);

      REQUIRE(nghttp2_session_client_new(&session_, callbacks, this) == 0);
      nghttp2_session_callbacks_del(callbacks);

      REQUIRE(nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, nullptr, 0) == 0);
   }

   ~Client() {
      if (session_ != nullptr) {
         nghttp2_session_del(session_);
      }
   }

   Client(Client const&)            = delete;
   Client& operator=(Client const&) = delete;
   Client(Client&&)                 = delete;
   Client& operator=(Client&&)      = delete;

   /** @brief Queue a request for a path. */
   void Get(
     std::string const&                               path,
     std::optional<std::string> const&                authority,
     std::string const&                               method = "GET",
     std::vector<std::pair<std::string, std::string>> extra  = {},
     std::string const&                               body   = {}
   ) {
      std::vector<std::pair<std::string, std::string>> storage{
        {":method", method},
        {":scheme", "http"},
        {":path", path},
      };

      // Absent entirely when nullopt, so a test can choose between no authority and an empty one.
      if (authority.has_value()) {
         storage.emplace_back(":authority", *authority);
      }

      for (auto const& header : extra) {
         storage.push_back(header);
      }

      std::vector<nghttp2_nv> views{};
      for (auto& [name, value] : storage) {
         nghttp2_nv view{};
         view.name     = BytePtr<std::uint8_t>(name.data());
         view.value    = BytePtr<std::uint8_t>(value.data());
         view.namelen  = name.size();
         view.valuelen = value.size();
         view.flags    = NGHTTP2_NV_FLAG_NONE;
         views.push_back(view);
      }

      // The body, if any, is owned by the session until the provider reports EOF. `state` keeps it
      // alive until the submission succeeded, then releases it into the session.
      auto                         provider = std::make_unique<nghttp2_data_provider>();
      std::unique_ptr<RequestBody> state{};
      provider->read_callback = &NoBody;
      if (!body.empty()) {
         provider->read_callback = &ReadRequestBody;
         state                   = std::make_unique<RequestBody>(RequestBody{.body_ = body});
         provider->source.ptr    = state.get();
      }

      stream_id_ =
        nghttp2_submit_request(session_, nullptr, views.data(), views.size(), provider.get(), this);
      REQUIRE(stream_id_ > 0);
      if (state) {
         [[maybe_unused]] auto* const released = state.release();
      }
   }

   /** @brief Identifier of the most recently queued request stream. */
   [[nodiscard]] std::int32_t StreamId() const noexcept { return stream_id_; }

   /** @brief Whether the response of @p stream_id ended. */
   [[nodiscard]] bool IsFinished(std::int32_t stream_id) const noexcept {
      return finished_streams_.contains(stream_id);
   }

   /** @brief Body received on one stream. */
   [[nodiscard]] std::string StreamBody(std::int32_t stream_id) const {
      auto const it = stream_bodies_.find(stream_id);
      return it == stream_bodies_.end() ? std::string{} : it->second;
   }

   /** @brief Drain frames the session wants to send. */
   std::string TakeOutput() {
      std::string output{};

      for (;;) {
         std::uint8_t const* buffer  = nullptr;
         auto const          written = nghttp2_session_mem_send(session_, &buffer);
         if (written <= 0 || buffer == nullptr) {
            break;
         }
         output.append(BytePtr<char const>(buffer), static_cast<std::size_t>(written));
      }

      return output;
   }

   /** @brief Feed bytes from the server. */
   void Consume(std::string_view data) {
      auto const bytes = std::span{data};
      auto const consumed =
        nghttp2_session_mem_recv(session_, BytePtr<std::uint8_t const>(bytes.data()), data.size());
      REQUIRE(consumed >= 0);
   }

   [[nodiscard]] bool               Done() const noexcept { return done_; }
   [[nodiscard]] std::string const& Body() const noexcept { return body_; }
   [[nodiscard]] std::string const& Status() const noexcept { return status_; }
   [[nodiscard]] std::string const& Frames() const noexcept { return frames_; }

   /** @brief Response header value, matched case-insensitively; empty when absent. */
   [[nodiscard]] std::string Header(std::string_view name) const {
      for (auto const& [field, value] : headers_) {
         if (transport::EqualsAsciiNoCase(field, name)) {
            return value;
         }
      }
      return {};
   }

private:
   /** @brief Per-request body, owned by the session until the provider reports EOF. */
   struct RequestBody {
      std::string body_{};
      std::size_t offset_{0};
   };

   /** @brief Data provider for a request that carries a body. */
   static nghttp2_ssize ReadRequestBody(
     nghttp2_session*,
     std::int32_t,
     std::uint8_t*        buffer,
     std::size_t          length,
     std::uint32_t*       data_flags,
     nghttp2_data_source* source,
     void*
   ) {
      auto&      state     = *static_cast<RequestBody*>(source->ptr);
      auto const remaining = state.body_.size() - state.offset_;
      auto const take      = std::min(length, remaining);

      if (take > 0) {
         auto const slice = std::span{state.body_}.subspan(state.offset_, take);
         std::memcpy(buffer, slice.data(), take);
         state.offset_ += take;
      }

      if (state.offset_ >= state.body_.size()) {
         *data_flags |= NGHTTP2_DATA_FLAG_EOF;
         auto const owned = std::unique_ptr<RequestBody>{&state};
      }

      return static_cast<nghttp2_ssize>(take);
   }

   /** @brief Data provider for the request: a GET has no body. */
   static nghttp2_ssize NoBody(
     nghttp2_session*,
     std::int32_t,
     std::uint8_t*,
     std::size_t,
     std::uint32_t* data_flags,
     nghttp2_data_source*,
     void*
   ) {
      *data_flags |= NGHTTP2_DATA_FLAG_EOF;
      return 0;
   }

   static int OnHeader(
     nghttp2_session*,
     nghttp2_frame const*,
     std::uint8_t const* name,
     std::size_t         namelen,
     std::uint8_t const* value,
     std::size_t         valuelen,
     std::uint8_t,
     void* user_data
   ) {
      auto&      self  = *static_cast<Client*>(user_data);
      auto const field = std::string_view{BytePtr<char const>(name), namelen};

      if (field == ":status") {
         self.status_.assign(BytePtr<char const>(value), valuelen);
      } else if (field.empty() || field.front() != ':') {
         self.headers_.emplace_back(
           std::string{field}, std::string{BytePtr<char const>(value), valuelen}
         );
      }

      return 0;
   }

   static int OnData(
     nghttp2_session*,
     std::uint8_t,
     std::int32_t        stream_id,
     std::uint8_t const* data,
     std::size_t         length,
     void*               user_data
   ) {
      auto& self = *static_cast<Client*>(user_data);
      self.body_.append(BytePtr<char const>(data), length);
      self.stream_bodies_[stream_id].append(BytePtr<char const>(data), length);

      return 0;
   }

   static int OnFrame(nghttp2_session*, nghttp2_frame const* frame, void* user_data) {
      auto& self = *static_cast<Client*>(user_data);

      // Recorded so a test that waits for the end of a stream can report what it did receive
      // instead of only that it timed out.
      switch (frame->hd.type) {
         case NGHTTP2_DATA:
            self.frames_ += 'D';
            break;
         case NGHTTP2_HEADERS:
            self.frames_ += 'H';
            break;
         case NGHTTP2_RST_STREAM:
            self.frames_ += 'R';
            break;
         case NGHTTP2_GOAWAY:
            self.frames_ += 'G';
            break;
         default:
            break;
      }

      if (frame->hd.type == NGHTTP2_DATA && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0) {
         self.done_ = true;
         self.finished_streams_.insert(frame->hd.stream_id);
      }

      if (frame->hd.type == NGHTTP2_HEADERS && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0) {
         self.done_ = true;
         self.finished_streams_.insert(frame->hd.stream_id);
      }

      return 0;
   }

   nghttp2_session*                                 session_{nullptr};
   std::int32_t                                     stream_id_{0};
   std::map<std::int32_t, std::string>              stream_bodies_{};
   std::set<std::int32_t>                           finished_streams_{};
   std::string                                      status_{};
   std::string                                      body_{};
   std::vector<std::pair<std::string, std::string>> headers_{};
   std::string                                      frames_{};
   bool                                             done_{false};
};

/** @brief Connect to the server's loopback port, ready for non-blocking reads. */
transport::NativeSocket
Connect(transport::Server& server) {
   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   address.sin_port        = htons(server.Port());

   auto const socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   if (socket == transport::SocketPlatform::INVALID) {
      throw std::runtime_error("socket() failed");
   }

   if (::connect(socket, SockAddr(address), sizeof(address)) != 0) {
      transport::SocketPlatform::Close(socket);
      throw std::runtime_error("connect() failed");
   }

   transport::SocketPlatform::Nonblocking(socket);

   return socket;
}

/** @brief Send everything, waiting out a full send buffer rather than dropping bytes. */
void
SendAll(transport::NativeSocket socket, std::string_view data) {
   auto const  bytes    = std::span{data};
   auto const  deadline = std::chrono::steady_clock::now() + LONG_WAIT;
   std::size_t sent     = 0;

   while (sent < bytes.size() && std::chrono::steady_clock::now() < deadline) {
      auto const count =
        send(socket, bytes.subspan(sent).data(), static_cast<int>(bytes.size() - sent), 0);
      if (count > 0) {
         sent += static_cast<std::size_t>(count);
      } else {
         std::this_thread::sleep_for(POLL_SLEEP);
      }
   }

   REQUIRE(sent == data.size());
}

/** @brief Serialise one HTTP/2 frame with a 9-byte header. */
std::string
MakeHttp2Frame(
  std::uint8_t     type,
  std::uint8_t     flags,
  std::uint32_t    stream_id,
  std::string_view payload
) {
   std::string bytes{};
   bytes.reserve(FRAME_HEADER_BYTES + payload.size());
   auto const length = static_cast<std::uint32_t>(payload.size());
   AppendBigEndian<3>(bytes, length & FRAME_LENGTH_MASK);
   bytes.push_back(static_cast<char>(type));
   bytes.push_back(static_cast<char>(flags));
   AppendBigEndian<4>(bytes, stream_id & H2_STREAM_ID_MASK);
   bytes.append(payload);
   return bytes;
}

/** @brief Whether the byte stream contains a GOAWAY frame carrying @p expected as error code. */
bool
HasGoawayError(std::string_view bytes, std::uint32_t expected) noexcept {
   auto const  view   = std::span{bytes};
   std::size_t offset = 0;
   while (offset + FRAME_HEADER_BYTES <= view.size()) {
      auto const header = view.subspan(offset, FRAME_HEADER_BYTES);
      auto const length = BigEndianValue(header.subspan(0, 3));
      auto const type   = static_cast<unsigned char>(header.subspan(3).front());
      auto const total  = FRAME_HEADER_BYTES + static_cast<std::size_t>(length);
      if (offset + total > view.size()) {
         return false;
      }
      if (type == H2_TYPE_GOAWAY && length >= GOAWAY_ERROR_OFFSET + GOAWAY_ERROR_BYTES) {
         auto const payload = view.subspan(offset + FRAME_HEADER_BYTES, length);
         auto const error =
           BigEndianValue(payload.subspan(GOAWAY_ERROR_OFFSET, GOAWAY_ERROR_BYTES));
         return error == expected;
      }
      offset += total;
   }

   return false;
}

/** @brief Read until @p needle shows up in the received bytes, or the deadline expires. */
std::string
ReadUntilContains(transport::NativeSocket socket, std::string_view needle) {
   std::string                        seen{};
   std::array<char, READ_CHUNK_BYTES> buffer{};
   auto const                         deadline = std::chrono::steady_clock::now() + SHORT_WAIT;

   while (seen.find(needle) == std::string::npos && std::chrono::steady_clock::now() < deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(POLL_SLEEP);
      }
   }

   return seen;
}

/** @brief Read whatever the server sends until it closes the connection, or the deadline expires.
 */
std::string
ReadUntilClosed(transport::NativeSocket socket) {
   std::string                        seen{};
   std::array<char, READ_CHUNK_BYTES> buffer{};
   auto const                         deadline = std::chrono::steady_clock::now() + SHORT_WAIT;

   while (std::chrono::steady_clock::now() < deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else if (count == 0) {
         break;
      } else {
         std::this_thread::sleep_for(POLL_SLEEP);
      }
   }

   return seen;
}

/**
 * @brief Drive one client session against the server until `done` reports it finished.
 *
 * Shared by every case here: open a connection, send the client's frames, pump until the exchange
 * the test cares about has arrived, then close and check the server lets the connection go. A
 * connection the server never releases is what `Drain` reports, so the shutdown is part of the
 * assertion rather than cleanup.
 *
 * @param server Server to talk to.
 * @param running Handle returned by `Server::Run`, waited on so the threads are joined.
 * @param client Session to drive; observations are read from it afterwards.
 * @param done Predicate that becomes true when the expected frames have arrived.
 */
void
RunExchange(
  transport::Server&           server,
  Promise<void> const&         running,
  Client&                      client,
  std::function<bool()> const& done
) {
   auto const socket = Connect(server);
   SendAll(socket, client.TakeOutput());

   std::array<char, EXCHANGE_CHUNK_BYTES> buffer{};
   auto const                             deadline = std::chrono::steady_clock::now() + LONG_WAIT;

   while (!done() && std::chrono::steady_clock::now() < deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         client.Consume(std::string_view{buffer.data(), static_cast<std::size_t>(count)});

         // Whatever the client wants to send back (WINDOW_UPDATE, SETTINGS ack) goes out.
         auto const out = client.TakeOutput();
         if (!out.empty()) {
            SendAll(socket, out);
         }
      } else {
         std::this_thread::sleep_for(POLL_SLEEP);
      }
   }

   transport::SocketPlatform::Close(socket);
   REQUIRE(server.Drain(DRAIN_WAIT) == 0);
   running.WaitDone();

   // Reported before the assertion so a timeout says what did arrive: a stream that was reset looks
   // nothing like one whose response never came.
   INFO("frames seen: " << client.Frames());
   REQUIRE(done());
}

}  // namespace

TEST_CASE("The preface is recognised even on a short read", "[http2]") {
   // A TCP segment can split the 24-byte preface; the server must keep waiting rather than route
   // the connection to the HTTP/1.1 parser.
   REQUIRE(transport::StartsWithHttp2Preface("PRI"));
   REQUIRE(transport::StartsWithHttp2Preface("PRI * HTTP/2.0\r\n"));
   REQUIRE(transport::StartsWithHttp2Preface(transport::HTTP2_PREFACE));

   // ...and must reject anything that diverges, at the first differing byte.
   REQUIRE_FALSE(transport::StartsWithHttp2Preface("GET "));
   REQUIRE_FALSE(transport::StartsWithHttp2Preface("PRI * HTTP/1.1\r\n"));
   REQUIRE_FALSE(transport::StartsWithHttp2Preface(""));
}

TEST_CASE("A cleartext HTTP/2 request is answered end to end", "[http2]") {
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/h2", authority);

   RunExchange(*server, running, client, [&client] {
      return client.Done();
   });

   REQUIRE(client.Status() == "200");
   // The handler echoes the target, so this proves the `:path` pseudo-header reached it.
   REQUIRE(client.Body() == "/h2");
   // RFC 9110 6.6.1: the HTTP/2 header block is built by hand, so `Date` has to be added there too.
   REQUIRE_FALSE(client.Header("date").empty());
   REQUIRE(client.Header("date").ends_with("GMT"));
}

TEST_CASE("Two HTTP/2 requests multiplex over one connection", "[http2]") {
   // The point of HTTP/2: several requests in flight on one socket. A server that answered only the
   // first would still pass a single-request test.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/one", authority);
   client.Get("/two", authority);
   client.Get("/three", authority);

   auto const seen = [&client] {
      auto const& body = client.Body();
      return body.find("/one") != std::string::npos && body.find("/two") != std::string::npos
             && body.find("/three") != std::string::npos;
   };

   // `Body()` accumulates every stream's data, so this is "all three arrived", not "in order".
   RunExchange(*server, running, client, seen);

   REQUIRE(client.Status() == "200");
}

TEST_CASE("HTTP/2 streams of one connection execute in parallel on workers", "[http2]") {
   // A slow handler on one stream must not hold up another stream of the same connection: each
   // request is dispatched to the handler pool, so `/fast` completes while `/slow` is still waiting
   // for it. A server that ran handlers sequentially on the connection would make `/slow` time out.
   transport::ServerConfig config{};
   config.port_    = 0;
   config.threads_ = MAX_CONCURRENT_STREAM_THREADS;

   std::mutex              gate_mutex{};
   std::condition_variable gate{};
   bool                    fast_done{false};

   auto server = transport::Server::Create(config);
   server->OnRequest([&](transport::Server::Request const& request) {
      if (request.Target() == "/slow") {
         std::unique_lock lock{gate_mutex};
         bool const       parallel = gate.wait_for(lock, SHORT_WAIT, [&] {
            return fast_done;
         });
         return transport::HttpResponse::Text(
           parallel ? transport::Status::OK : transport::Status::INTERNAL_SERVER_ERROR,
           parallel ? "slow" : "serial"
         );
      }

      if (request.Target() == "/fast") {
         {
            std::scoped_lock lock{gate_mutex};
            fast_done = true;
         }
         gate.notify_all();
         return transport::HttpResponse::Text(transport::Status::OK, "fast");
      }

      return transport::HttpResponse::Text(transport::Status::NOT_FOUND, "?");
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/slow", authority);
   auto const slow_id = client.StreamId();
   client.Get("/fast", authority);
   auto const fast_id = client.StreamId();

   RunExchange(*server, running, client, [&client, slow_id, fast_id] {
      return client.IsFinished(slow_id) && client.IsFinished(fast_id);
   });

   REQUIRE(client.StreamBody(fast_id) == "fast");
   REQUIRE(client.StreamBody(slow_id) == "slow");
}

TEST_CASE("An HTTP/2 response is compressed like an HTTP/1.1 one", "[http2]") {
   // A client that asked for gzip must not have to notice which protocol it got: the coding policy
   // is the same object on both paths.
   if (!transport::CompressionSupport::Gzip()) {
      SUCCEED("no coder compiled in");
      return;
   }

   transport::ServerConfig config{};
   config.port_ = 0;

   // Repetitive, and well over the default 1 KiB threshold.
   std::string const body(COMPRESS_BODY_BYTES, 'a');

   auto server = transport::Server::Create(config);
   server->OnRequest([&body](transport::Server::Request const&) {
      auto response = transport::HttpResponse::Text(transport::Status::OK, body);
      response.SetHeader("Content-Type", "text/html");
      return response;
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/", authority, "GET", {{"accept-encoding", "gzip"}});

   RunExchange(*server, running, client, [&client] {
      return client.Done();
   });

   REQUIRE(client.Status() == "200");
   REQUIRE(client.Header("content-encoding") == "gzip");
   // `content-length` describes the encoded body, which is what actually crosses the wire.
   REQUIRE(client.Header("content-length") == std::to_string(client.Body().size()));
   REQUIRE(client.Body().size() < body.size());
}

TEST_CASE("An HTTP/2 HEAD response carries the length and no body", "[http2]") {
   // RFC 9110 9.3.2 over HTTP/2: the HEADERS frame ends the stream, `content-length` still
   // describes what a GET would return, and no DATA frame follows.
   transport::ServerConfig config{};
   config.port_ = 0;

   std::string const body = "twelve bytes";

   auto server = transport::Server::Create(config);
   server->OnRequest([&body](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, body);
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/", authority, "HEAD");

   RunExchange(*server, running, client, [&client] {
      return client.Done();
   });

   REQUIRE(client.Status() == "200");
   REQUIRE(client.Body().empty());
   REQUIRE(client.Header("content-length") == std::to_string(body.size()));
}

TEST_CASE("An HTTP/2 request body reaches the handler", "[http2]") {
   // `OnDataChunk` is the only place a stream's body is assembled, and a GET never touches it. A
   // POST that arrives with a body is what proves the DATA path works at all: the bytes have to be
   // appended per chunk and the stream's credits returned, not just counted.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Raw().body_});
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   // Larger than one 16 KiB frame, so the body genuinely arrives in several DATA frames.
   auto const body = std::string(LARGE_POST_BYTES, 'x');

   Client client{};
   client.Get("/post", authority, "POST", {}, body);

   RunExchange(*server, running, client, [&client] {
      return client.Done();
   });

   REQUIRE(client.Status() == "200");
   REQUIRE(client.Body() == body);
}

TEST_CASE("An HTTP/2 body over the limit is refused without being buffered", "[http2]") {
   // `Limits::body_bytes_` is what stops one stream from allocating without bound. The rejection
   // has to happen as the data arrives: a limit checked after the body is complete is not a limit.
   transport::ServerConfig config{};
   config.port_               = 0;
   config.limits_.body_bytes_ = SMALL_BODY_LIMIT;

   bool handler_called = false;

   auto server = transport::Server::Create(config);
   server->OnRequest([&handler_called](transport::Server::Request const& request) {
      handler_called = true;
      return transport::HttpResponse::Text(
        transport::Status::OK, std::to_string(request.Raw().body_.size())
      );
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/post", authority, "POST", {}, std::string(OVER_LIMIT_POST_BYTES, 'y'));

   RunExchange(*server, running, client, [&client] {
      return client.Done();
   });

   REQUIRE(client.Status() == "413");
   // The body is refused as it arrives, so the handler never sees the request.
   REQUIRE_FALSE(handler_called);
}

TEST_CASE("An HTTP/2 header block over the limit is refused", "[http2]") {
   // HTTP/2 lets a peer send a header block as large as it likes; the per-stream limit is what
   // stops one stream from spending the whole connection's memory on headers.
   transport::ServerConfig config{};
   config.port_                 = 0;
   config.limits_.header_bytes_ = HEADER_LIMIT_BYTES;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "unreachable");
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/big", authority, "GET", {{"x-padding", std::string(PADDING_HEADER_BYTES, 'p')}});

   RunExchange(*server, running, client, [&client] {
      return client.Done();
   });

   REQUIRE(client.Status() == "431");
   REQUIRE(client.Body().find("unreachable") == std::string::npos);
}

TEST_CASE("A duplicate authority over HTTP/2 is refused", "[http2]") {
   // `:authority` becomes `Host`, so a request that also carries its own `Host` has two
   // authorities. That is the request-smuggling shape RFC 9113 8.3.1 requires a server to reject.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "unreachable");
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/", authority, "GET", {{"host", "somewhere-else"}});

   RunExchange(*server, running, client, [&client] {
      return client.Done();
   });

   REQUIRE(client.Status() == "400");
   REQUIRE(client.Body().find("unreachable") == std::string::npos);
}

TEST_CASE("Every HTTP/2 request is reported to the access log", "[http2]") {
   // The access log is the other half of the exchange: without a record per stream, an HTTP/2
   // deployment is the only one where the log says nothing.
   transport::ServerConfig config{};
   config.port_ = 0;

   std::mutex                     mutex{};
   std::vector<transport::Status> seen{};
   std::vector<std::string>       targets{};

   config.access_log_ = [&mutex, &seen, &targets](
                          transport::ExchangeResult const& result,
                          transport::HttpRequest const&    request
                        ) {
      std::scoped_lock lock{mutex};
      seen.push_back(result.status_);
      targets.push_back(request.target_);
   };

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/logged", authority);

   RunExchange(*server, running, client, [&client] {
      return client.Done();
   });

   REQUIRE(client.Status() == "200");

   std::scoped_lock lock{mutex};
   REQUIRE(seen.size() == 1);
   REQUIRE(seen.front() == transport::Status::OK);
   REQUIRE(targets.front() == "/logged");
}

TEST_CASE("A malformed HTTP/2 frame closes the connection without a fault", "[http2]") {
   // A protocol error is the peer's mistake, not the server's. The connection has to be released -
   // a driver that threw and left the socket tracked would leave `Drain()` waiting for a client
   // that is already gone.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "unreachable");
   });

   auto const running = server->Run();
   auto const socket  = Connect(*server);

   // Preface, then a frame header with an invalid type and a length that does not fit it.
   std::string bytes{transport::HTTP2_PREFACE};
   bytes.append("\x00\x00\x00\xff\xff\xff\xff\xff", SETTINGS_FRAME_BYTES);
   SendAll(socket, bytes);

   // The server must drop the connection on its own, without waiting for a deadline.
   auto const deadline = std::chrono::steady_clock::now() + 5s;
   while (server->Connections() != 0 && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(POLL_SLEEP);
   }

   REQUIRE(server->Connections() == 0);

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(DRAIN_WAIT) == 0);
   running.WaitDone();
}

TEST_CASE("An HTTP/2 stream identifier that goes backwards is a connection error", "[http2]") {
   // RFC 9113 5.1.1: a new client stream id must exceed every previous one. nghttp2 ignores such a
   // HEADERS frame rather than failing the connection, so the server's own frame scanner has to
   // catch it. This is the case h2spec 5.1.1 #2 checks; without the scanner the server answers
   // stream 5 happily and ignores stream 3 instead of sending GOAWAY(PROTOCOL_ERROR).
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });

   auto const running = server->Run();
   auto const socket  = Connect(*server);

   // HPACK for GET http://localhost/ using only indexed static-table entries plus a literal
   // :authority, so the test needs no encoder.
   std::string const headers = std::string{"\x82\x86\x84\x01\x09localhost", HEADERS_BLOCK_BYTES};

   // Preface and an empty SETTINGS frame, then a valid request on stream 5.
   std::string first{transport::HTTP2_PREFACE};
   first += MakeHttp2Frame(H2_TYPE_SETTINGS, 0, 0, {});
   first += MakeHttp2Frame(
     H2_TYPE_HEADERS, H2_FLAG_END_STREAM_END_HEADERS, FIFTH_REQUEST_STREAM_ID, headers
   );
   SendAll(socket, first);

   std::array<char, READ_CHUNK_BYTES> buffer{};
   std::string                        seen{};
   auto const response_deadline = std::chrono::steady_clock::now() + SHORT_WAIT;
   while (seen.find("ok") == std::string::npos
          && std::chrono::steady_clock::now() < response_deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(POLL_SLEEP);
      }
   }
   REQUIRE(seen.find("ok") != std::string::npos);

   // Now a new stream whose identifier (3) is smaller than the highest already opened (5).
   seen.clear();
   SendAll(
     socket,
     MakeHttp2Frame(
       H2_TYPE_HEADERS, H2_FLAG_END_STREAM_END_HEADERS, THIRD_REQUEST_STREAM_ID, headers
     )
   );

   auto const goaway_deadline = std::chrono::steady_clock::now() + SHORT_WAIT;
   while (std::chrono::steady_clock::now() < goaway_deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else if (count == 0) {
         break;
      } else {
         std::this_thread::sleep_for(POLL_SLEEP);
      }
   }

   bool const found_goaway = HasGoawayError(seen, H2_ERROR_PROTOCOL_ERROR);
   REQUIRE(found_goaway);

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(DRAIN_WAIT) == 0);
   running.WaitDone();
}

TEST_CASE("An HTTP/2 DATA frame after RST_STREAM is a STREAM_CLOSED connection error", "[http2]") {
   // RFC 9113 5.1 (closed state): frames received after a RST_STREAM are a STREAM_CLOSED error.
   // nghttp2 does not retain closed streams here (no_closed_streams), so it would silently drop
   // the frame; the frame scanner has to raise the error on its behalf. This is h2spec 5.1 #8.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });

   auto const running = server->Run();
   auto const socket  = Connect(*server);

   std::string const headers = std::string{"\x82\x86\x84\x01\x09localhost", HEADERS_BLOCK_BYTES};

   std::string bytes{transport::HTTP2_PREFACE};
   bytes += MakeHttp2Frame(H2_TYPE_SETTINGS, 0, 0, {});
   bytes += MakeHttp2Frame(
     H2_TYPE_HEADERS, H2_FLAG_END_STREAM_END_HEADERS, FIRST_REQUEST_STREAM_ID, headers
   );
   bytes += MakeHttp2Frame(
     H2_TYPE_RST_STREAM, 0, FIRST_REQUEST_STREAM_ID, std::string_view{"\x00\x00\x00\x08", 4}
   );
   bytes += MakeHttp2Frame(H2_TYPE_DATA, 0, FIRST_REQUEST_STREAM_ID, "x");
   SendAll(socket, bytes);

   auto const seen = ReadUntilClosed(socket);
   REQUIRE(HasGoawayError(seen, H2_ERROR_STREAM_CLOSED));

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(DRAIN_WAIT) == 0);
   running.WaitDone();
}

TEST_CASE(
  "An HTTP/2 HEADERS frame on a closed stream is a STREAM_CLOSED connection error",
  "[http2]"
) {
   // RFC 9113 5.1: a HEADERS frame after the stream completed (request END_STREAM received and
   // response sent) is a STREAM_CLOSED connection error. h2spec 5.1 #12 covers this shape; it is
   // the path where the stream closed through nghttp2's OnStreamClose callback rather than the
   // scanner's inline RST_STREAM handling.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "ok");
   });

   auto const running = server->Run();
   auto const socket  = Connect(*server);

   std::string const headers = std::string{"\x82\x86\x84\x01\x09localhost", HEADERS_BLOCK_BYTES};

   std::string first{transport::HTTP2_PREFACE};
   first += MakeHttp2Frame(H2_TYPE_SETTINGS, 0, 0, {});
   first += MakeHttp2Frame(
     H2_TYPE_HEADERS, H2_FLAG_END_STREAM_END_HEADERS, FIRST_REQUEST_STREAM_ID, headers
   );
   SendAll(socket, first);

   REQUIRE(ReadUntilContains(socket, "ok").find("ok") != std::string::npos);

   SendAll(
     socket,
     MakeHttp2Frame(
       H2_TYPE_HEADERS, H2_FLAG_END_STREAM_END_HEADERS, FIRST_REQUEST_STREAM_ID, headers
     )
   );
   auto const seen = ReadUntilClosed(socket);
   REQUIRE(HasGoawayError(seen, H2_ERROR_STREAM_CLOSED));

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(DRAIN_WAIT) == 0);
   running.WaitDone();
}

TEST_CASE("HTTP/1.1 still works on a server with HTTP/2 enabled", "[http2]") {
   // The protocol decision costs one read before parsing. A server that routed everything to the
   // HTTP/2 driver after the sniff would fail every existing client, so this is the regression
   // guard for the branch itself rather than for HTTP/2.
   transport::ServerConfig config{};
   config.port_ = 0;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(transport::Status::OK, std::string{request.Target()});
   });

   auto const running = server->Run();
   auto const socket  = Connect(*server);

   auto const request =
     std::string_view{"GET /plain HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"};
   SendAll(socket, request);

   std::string                        seen{};
   std::array<char, READ_CHUNK_BYTES> buffer{};
   auto const                         deadline = std::chrono::steady_clock::now() + LONG_WAIT;

   while (std::chrono::steady_clock::now() < deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         if (!seen.empty() && seen.ends_with("/plain")) {
            break;
         }
         std::this_thread::sleep_for(POLL_SLEEP);
      }
   }

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(DRAIN_WAIT) == 0);
   running.WaitDone();

   REQUIRE(seen.starts_with("HTTP/1.1 200 OK\r\n"));
   REQUIRE(seen.ends_with("/plain"));
}
#endif
