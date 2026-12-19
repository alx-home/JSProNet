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
#   include <condition_variable>
#   include <map>
#   include <mutex>
#   include <optional>
#   include <chrono>
#   include <cstring>
#   include <set>
#   include <string>
#   include <vector>

namespace {

using namespace std::chrono_literals;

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
         view.name     = reinterpret_cast<std::uint8_t*>(name.data());
         view.value    = reinterpret_cast<std::uint8_t*>(value.data());
         view.namelen  = name.size();
         view.valuelen = value.size();
         view.flags    = NGHTTP2_NV_FLAG_NONE;
         views.push_back(view);
      }

      // The body, if any, is owned by the session until the provider reports EOF, so it is leaked
      // into it deliberately and released by `ReadRequestBody`.
      auto* provider          = new nghttp2_data_provider{};
      provider->read_callback = body.empty() ? &NoBody : &ReadRequestBody;
      provider->source.ptr = body.empty() ? nullptr : new RequestBody{.body_ = body, .offset_ = 0};

      stream_id_ =
        nghttp2_submit_request(session_, nullptr, views.data(), views.size(), provider, this);
      REQUIRE(stream_id_ > 0);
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
         output.append(reinterpret_cast<char const*>(buffer), static_cast<std::size_t>(written));
      }

      return output;
   }

   /** @brief Feed bytes from the server. */
   void Consume(std::string_view data) {
      auto const consumed = nghttp2_session_mem_recv(
        session_, reinterpret_cast<std::uint8_t const*>(data.data()), data.size()
      );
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
         std::memcpy(buffer, state.body_.data() + state.offset_, take);
         state.offset_ += take;
      }

      if (state.offset_ >= state.body_.size()) {
         *data_flags |= NGHTTP2_DATA_FLAG_EOF;
         delete &state;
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
      auto const field = std::string_view{reinterpret_cast<char const*>(name), namelen};

      if (field == ":status") {
         self.status_.assign(reinterpret_cast<char const*>(value), valuelen);
      } else if (field.empty() || field.front() != ':') {
         self.headers_.emplace_back(
           std::string{field}, std::string{reinterpret_cast<char const*>(value), valuelen}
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
      self.body_.append(reinterpret_cast<char const*>(data), length);
      self.stream_bodies_[stream_id].append(reinterpret_cast<char const*>(data), length);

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
   REQUIRE(transport::SocketPlatform::Valid(socket));
   REQUIRE(connect(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
   transport::SocketPlatform::Nonblocking(socket);

   return socket;
}

/** @brief Send everything, waiting out a full send buffer rather than dropping bytes. */
void
SendAll(transport::NativeSocket socket, std::string_view data) {
   auto const  deadline = std::chrono::steady_clock::now() + 10s;
   std::size_t sent     = 0;

   while (sent < data.size() && std::chrono::steady_clock::now() < deadline) {
      auto const count = send(socket, data.data() + sent, static_cast<int>(data.size() - sent), 0);
      if (count > 0) {
         sent += static_cast<std::size_t>(count);
      } else {
         std::this_thread::sleep_for(1ms);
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
   bytes.reserve(9 + payload.size());
   bytes.push_back(static_cast<char>((payload.size() >> 16) & 0xFF));
   bytes.push_back(static_cast<char>((payload.size() >> 8) & 0xFF));
   bytes.push_back(static_cast<char>(payload.size() & 0xFF));
   bytes.push_back(static_cast<char>(type));
   bytes.push_back(static_cast<char>(flags));
   bytes.push_back(static_cast<char>((stream_id >> 24) & 0xFF));
   bytes.push_back(static_cast<char>((stream_id >> 16) & 0xFF));
   bytes.push_back(static_cast<char>((stream_id >> 8) & 0xFF));
   bytes.push_back(static_cast<char>(stream_id & 0xFF));
   bytes.append(payload);
   return bytes;
}

/** @brief Whether the byte stream contains a GOAWAY frame carrying @p expected as error code. */
bool
HasGoawayError(std::string_view bytes, std::uint32_t expected) noexcept {
   std::size_t offset = 0;
   while (offset + 9 <= bytes.size()) {
      auto const length =
        (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset])) << 16)
        | (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 1])) << 8)
        | static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 2]));
      auto const type = static_cast<unsigned char>(bytes[offset + 3]);
      if (offset + 9 + length > bytes.size()) {
         return false;
      }
      if (type == 0x07 && length >= 8) {
         auto const error =
           (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 13])) << 24)
           | (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 14])) << 16)
           | (static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 15])) << 8)
           | static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[offset + 16]));
         return error == expected;
      }
      offset += 9 + length;
   }

   return false;
}

/** @brief Read until @p needle shows up in the received bytes, or the deadline expires. */
std::string
ReadUntilContains(transport::NativeSocket socket, std::string_view needle) {
   std::string            seen{};
   std::array<char, 4096> buffer{};
   auto const             deadline = std::chrono::steady_clock::now() + 5s;

   while (seen.find(needle) == std::string::npos && std::chrono::steady_clock::now() < deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   return seen;
}

/** @brief Read whatever the server sends until it closes the connection, or the deadline expires.
 */
std::string
ReadUntilClosed(transport::NativeSocket socket) {
   std::string            seen{};
   std::array<char, 4096> buffer{};
   auto const             deadline = std::chrono::steady_clock::now() + 5s;

   while (std::chrono::steady_clock::now() < deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else if (count == 0) {
         break;
      } else {
         std::this_thread::sleep_for(1ms);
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

   std::array<char, 8192> buffer{};
   auto const             deadline = std::chrono::steady_clock::now() + 10s;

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
         std::this_thread::sleep_for(1ms);
      }
   }

   transport::SocketPlatform::Close(socket);
   REQUIRE(server.Drain(2s) == 0);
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
   config.threads_ = 4;

   std::mutex              gate_mutex{};
   std::condition_variable gate{};
   bool                    fast_done{false};

   auto server = transport::Server::Create(config);
   server->OnRequest([&](transport::Server::Request const& request) {
      if (request.Target() == "/slow") {
         std::unique_lock lock{gate_mutex};
         bool const       parallel = gate.wait_for(lock, std::chrono::seconds{5}, [&] {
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
   std::string const body(8192, 'a');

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
   auto const body = std::string(40000, 'x');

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
   config.limits_.body_bytes_ = 64;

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
   client.Get("/post", authority, "POST", {}, std::string(4096, 'y'));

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
   config.limits_.header_bytes_ = 256;

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "unreachable");
   });

   auto const running   = server->Run();
   auto const authority = "localhost:" + std::to_string(server->Port());

   Client client{};
   client.Get("/big", authority, "GET", {{"x-padding", std::string(1024, 'p')}});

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
   bytes.append("\x00\x00\x00\xff\xff\xff\xff\xff", 9);
   SendAll(socket, bytes);

   // The server must drop the connection on its own, without waiting for a deadline.
   auto const deadline = std::chrono::steady_clock::now() + 5s;
   while (server->Connections() != 0 && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(1ms);
   }

   REQUIRE(server->Connections() == 0);

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(2s) == 0);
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

   auto const frame =
     [](std::uint8_t type, std::uint8_t flags, std::uint32_t stream_id, std::string_view payload) {
        std::string bytes{};
        bytes.push_back(static_cast<char>((payload.size() >> 16) & 0xFF));
        bytes.push_back(static_cast<char>((payload.size() >> 8) & 0xFF));
        bytes.push_back(static_cast<char>(payload.size() & 0xFF));
        bytes.push_back(static_cast<char>(type));
        bytes.push_back(static_cast<char>(flags));
        bytes.push_back(static_cast<char>((stream_id >> 24) & 0xFF));
        bytes.push_back(static_cast<char>((stream_id >> 16) & 0xFF));
        bytes.push_back(static_cast<char>((stream_id >> 8) & 0xFF));
        bytes.push_back(static_cast<char>(stream_id & 0xFF));
        bytes.append(payload);
        return bytes;
     };

   // HPACK for GET http://localhost/ using only indexed static-table entries plus a literal
   // :authority, so the test needs no encoder.
   std::string const headers = std::string{"\x82\x86\x84\x01\x09localhost", 14};

   // Preface and an empty SETTINGS frame, then a valid request on stream 5.
   std::string first{transport::HTTP2_PREFACE};
   first += frame(0x04, 0x00, 0, {});
   first += frame(0x01, 0x05, 5, headers);
   SendAll(socket, first);

   std::array<char, 4096> buffer{};
   std::string            seen{};
   auto const             response_deadline = std::chrono::steady_clock::now() + 5s;
   while (seen.find("ok") == std::string::npos
          && std::chrono::steady_clock::now() < response_deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }
   REQUIRE(seen.find("ok") != std::string::npos);

   // Now a new stream whose identifier (3) is smaller than the highest already opened (5).
   seen.clear();
   SendAll(socket, frame(0x01, 0x05, 3, headers));

   auto const goaway_deadline = std::chrono::steady_clock::now() + 5s;
   while (std::chrono::steady_clock::now() < goaway_deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else if (count == 0) {
         break;
      } else {
         std::this_thread::sleep_for(1ms);
      }
   }

   bool        found_goaway = false;
   std::size_t offset       = 0;
   while (offset + 9 <= seen.size()) {
      auto const length =
        (static_cast<std::uint32_t>(static_cast<unsigned char>(seen[offset])) << 16)
        | (static_cast<std::uint32_t>(static_cast<unsigned char>(seen[offset + 1])) << 8)
        | static_cast<std::uint32_t>(static_cast<unsigned char>(seen[offset + 2]));
      auto const type = static_cast<unsigned char>(seen[offset + 3]);
      if (offset + 9 + length > seen.size()) {
         break;
      }
      if (type == 0x07 && length >= 8) {
         auto const error =
           (static_cast<std::uint32_t>(static_cast<unsigned char>(seen[offset + 13])) << 24)
           | (static_cast<std::uint32_t>(static_cast<unsigned char>(seen[offset + 14])) << 16)
           | (static_cast<std::uint32_t>(static_cast<unsigned char>(seen[offset + 15])) << 8)
           | static_cast<std::uint32_t>(static_cast<unsigned char>(seen[offset + 16]));
         found_goaway = error == 0x01;  // PROTOCOL_ERROR
         break;
      }
      offset += 9 + length;
   }
   REQUIRE(found_goaway);

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(2s) == 0);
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

   std::string const headers = std::string{"\x82\x86\x84\x01\x09localhost", 14};

   std::string bytes{transport::HTTP2_PREFACE};
   bytes += MakeHttp2Frame(0x04, 0x00, 0, {});       // SETTINGS
   bytes += MakeHttp2Frame(0x01, 0x05, 1, headers);  // HEADERS, END_STREAM | END_HEADERS
   bytes += MakeHttp2Frame(0x03, 0x00, 1, std::string_view{"\x00\x00\x00\x08", 4});  // RST_STREAM
   bytes += MakeHttp2Frame(0x00, 0x00, 1, "x");  // DATA on the reset stream
   SendAll(socket, bytes);

   auto const seen = ReadUntilClosed(socket);
   REQUIRE(HasGoawayError(seen, 0x05));  // STREAM_CLOSED

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(2s) == 0);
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

   std::string const headers = std::string{"\x82\x86\x84\x01\x09localhost", 14};

   std::string first{transport::HTTP2_PREFACE};
   first += MakeHttp2Frame(0x04, 0x00, 0, {});
   first += MakeHttp2Frame(0x01, 0x05, 1, headers);
   SendAll(socket, first);

   REQUIRE(ReadUntilContains(socket, "ok").find("ok") != std::string::npos);

   SendAll(socket, MakeHttp2Frame(0x01, 0x05, 1, headers));
   auto const seen = ReadUntilClosed(socket);
   REQUIRE(HasGoawayError(seen, 0x05));  // STREAM_CLOSED

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(2s) == 0);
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

   std::string            seen{};
   std::array<char, 4096> buffer{};
   auto const             deadline = std::chrono::steady_clock::now() + 10s;

   while (std::chrono::steady_clock::now() < deadline) {
      auto const count = recv(socket, buffer.data(), static_cast<int>(buffer.size()), 0);
      if (count > 0) {
         seen.append(buffer.data(), static_cast<std::size_t>(count));
      } else {
         if (!seen.empty() && seen.ends_with("/plain")) {
            break;
         }
         std::this_thread::sleep_for(1ms);
      }
   }

   transport::SocketPlatform::Close(socket);
   REQUIRE(server->Drain(2s) == 0);
   running.WaitDone();

   REQUIRE(seen.starts_with("HTTP/1.1 200 OK\r\n"));
   REQUIRE(seen.ends_with("/plain"));
}
#endif
