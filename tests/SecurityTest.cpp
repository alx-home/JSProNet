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

#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/server/SchannelTls.h>
#include <jspronet/server/Security.h>
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketProtocol.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <catch2/catch_test_macros.hpp>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <sys/time.h>
#   include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace transport;

constexpr std::uint16_t PROXY_PORT        = 8080;
constexpr std::uint16_t TLS_PORT          = 8443;
constexpr int           SOCKET_TIMEOUT_MS = 5000;
constexpr std::size_t   IO_CHUNK_BYTES    = 4096;

/** @brief Shared secret used by the reverse-proxy scenarios. */
std::string const&
ProxySecret() {
   static std::string const SECRET = "0123456789abcdef-proxy-secret";
   return SECRET;
}

SecurityOptions
ProxyOptions() {
   SecurityOptions options{
     .exposure_      = Exposure::REVERSE_PROXY,
     .allowed_hosts_ = {"vfrnav.example.com"},
     .shared_secret_ = ProxySecret(),
     .port_          = PROXY_PORT,
   };

   return options;
}

/** @brief TLS engine that reports itself secured; never used to accept a connection in tests. */
class StubTlsEngine final : public ITlsEngine {
public:
   Promise<std::shared_ptr<ITransport>> Wrap(
     SocketReadiness& /*readiness*/,
     NativeSocket /*socket*/,
     Limits /*limits*/,
     Timeouts /*timeouts*/
   ) noexcept(false) override {
      auto [promise, resolve, reject] = Promise<std::shared_ptr<ITransport>>::Create();

      static_cast<void>(resolve);
      (*reject)(std::make_exception_ptr(std::runtime_error("StubTlsEngine cannot wrap")));

      return std::move(promise);
   }

   [[nodiscard]] bool Secured() const noexcept override { return true; }

   bool Reload() noexcept(false) override {
      reloaded_.store(true);
      return true;
   }

   [[nodiscard]] bool Reloaded() const noexcept { return reloaded_.load(); }

private:
   std::atomic<bool> reloaded_{false};
};

bool
EqualsAsciiNoCase(std::string_view left, std::string_view right) {
   if (left.size() != right.size()) {
      return false;
   }

   for (std::size_t i = 0; i < left.size(); ++i) {
      if (
        std::tolower(static_cast<unsigned char>(left.at(i)))
        != std::tolower(static_cast<unsigned char>(right.at(i)))
      ) {
         return false;
      }
   }

   return true;
}

std::optional<std::string>
HeaderValue(HttpResponse const& response, std::string_view name) {
   for (auto const& [field, value] : response.headers_) {
      if (EqualsAsciiNoCase(field, name)) {
         return value;
      }
   }

   return std::nullopt;
}

std::optional<std::string_view>
HeaderFromWire(std::string_view response, std::string_view name) {
   auto const                  end_of_head = response.find("\r\n\r\n");
   auto const                  head        = response.substr(0, end_of_head);
   std::string_view::size_type position    = 0;

   while (position < head.size()) {
      auto const line_end = head.find("\r\n", position);
      auto const line     = head.substr(
        position, line_end == std::string_view::npos ? head.size() - position : line_end - position
      );
      auto const colon = line.find(':');

      if (colon != std::string_view::npos) {
         auto const field = line.substr(0, colon);
         auto       value = line.substr(colon + 1);

         while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
            value.remove_prefix(1);
         }

         if (EqualsAsciiNoCase(field, name)) {
            return value;
         }
      }

      if (line_end == std::string_view::npos) {
         break;
      }

      position = line_end + 2;
   }

   return std::nullopt;
}

HttpRequest
MakeRequest(
  Method                                                  method,
  std::string                                             target,
  std::vector<std::pair<std::string, std::string>> const& headers = {}
) {
   HttpRequest request{};
   request.method_ = method;
   request.target_ = std::move(target);

   for (auto const& [name, value] : headers) {
      request.headers_.emplace_back(name, value);
   }

   return request;
}

std::string
CookieIdFrom(std::string_view set_cookie) {
   auto const start = set_cookie.find('=');
   if (start == std::string_view::npos) {
      return {};
   }

   auto const end = set_cookie.find(';', start);
   return std::string{set_cookie.substr(
     start + 1, end == std::string_view::npos ? std::string_view::npos : end - start - 1
   )};
}

int
StatusCodeOf(std::string_view response) {
   auto const space = response.find(' ');
   if (space == std::string_view::npos) {
      return 0;
   }

   constexpr int DECIMAL_BASE = 10;
   int           status       = 0;
   for (char const digit : response.substr(space + 1, 3)) {
      if (digit < '0' || digit > '9') {
         return 0;
      }
      status = status * DECIMAL_BASE + (digit - '0');
   }
   return status;
}

std::string
BodyOf(std::string_view response) {
   auto const separator = response.find("\r\n\r\n");
   return separator == std::string_view::npos ? std::string{}
                                              : std::string{response.substr(separator + 4)};
}

void
SetSocketTimeout(NativeSocket socket, int milliseconds) {
#ifdef _WIN32
   auto timeout = static_cast<DWORD>(milliseconds);
   setsockopt(
     socket,
     SOL_SOCKET,
     SO_RCVTIMEO,
     reinterpret_cast<char const*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
       &timeout
     ),
     sizeof(timeout)
   );
#else
   constexpr std::int64_t MILLIS_PER_SECOND = 1000;
   constexpr std::int64_t MICROS_PER_MILLI  = 1000;
   auto const             millis            = static_cast<std::int64_t>(milliseconds);
   timeval                timeout{};
   timeout.tv_sec = static_cast<decltype(timeout.tv_sec)>(millis / MILLIS_PER_SECOND);
   timeout.tv_usec =
     static_cast<decltype(timeout.tv_usec)>((millis % MILLIS_PER_SECOND) * MICROS_PER_MILLI);
   setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif
}

/** @brief Minimal blocking HTTP client for the loopback integration cases. */
class RawConnection {
public:
   explicit RawConnection(std::uint16_t port)
      : socket_(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) {
      if (socket_ == SocketPlatform::INVALID) {
         throw std::runtime_error("socket() failed");
      }

      SetSocketTimeout(socket_, SOCKET_TIMEOUT_MS);

      sockaddr_in address{};
      address.sin_family      = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(port);

      REQUIRE(
        connect(
          socket_,
          reinterpret_cast<sockaddr*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            &address
          ),
          sizeof(address)
        )
        == 0
      );
   }

   ~RawConnection() {
      if (SocketPlatform::Valid(socket_)) {
         SocketPlatform::Close(socket_);
      }
   }

   RawConnection(RawConnection const&)            = delete;
   RawConnection& operator=(RawConnection const&) = delete;
   RawConnection(RawConnection&&)                 = delete;
   RawConnection& operator=(RawConnection&&)      = delete;

   /**
    * @brief Send bytes, returning false if the peer has already closed or reset the connection.
    *
    * A server that rejects an oversized message closes the socket while the client is still
    * sending; on Linux the kernel may answer the remaining writes with RST, so a write failure is
    * a legitimate outcome of a hostile send and not a test failure.
    */
   bool TrySend(std::string_view data) {
      while (!data.empty()) {
         auto const sent = send(socket_, data.data(), static_cast<int>(data.size()), 0);
         if (sent <= 0) {
            return false;
         }
         data.remove_prefix(static_cast<std::size_t>(sent));
      }
      return true;
   }

   void Send(std::string_view data) { REQUIRE(TrySend(data)); }

   std::string ReadResponse() {
      for (;;) {
         auto const header_end = buffer_.find("\r\n\r\n");
         if (header_end != std::string::npos) {
            auto const head = std::string_view{buffer_}.substr(0, header_end);
            if (auto const length = HeaderFromWire(head, "Content-Length")) {
               auto const total = header_end + 4 + std::stoull(std::string{*length});
               if (buffer_.size() >= total) {
                  auto out = buffer_.substr(0, total);
                  buffer_.erase(0, total);
                  return out;
               }
            }
         }

         std::array<char, IO_CHUNK_BYTES> chunk{};
         auto const count = recv(socket_, chunk.data(), static_cast<int>(chunk.size()), 0);
         REQUIRE(count > 0);
         buffer_.append(chunk.data(), static_cast<std::size_t>(count));
      }
   }

   std::string Request(std::string_view data) {
      Send(data);
      return ReadResponse();
   }

   /** @brief Read bytes until `marker` is found (inclusive), keeping the remainder buffered. */
   std::string ReadUntil(std::string_view marker) {
      for (;;) {
         auto const found = buffer_.find(marker);
         if (found != std::string::npos) {
            auto const end = found + marker.size();
            auto       out = buffer_.substr(0, end);
            buffer_.erase(0, end);
            return out;
         }

         if (!Fill()) {
            auto out = std::exchange(buffer_, {});
            return out;
         }
      }
   }

   /** @brief Read exactly `count` bytes, or what remains before EOF. */
   std::string ReadBytes(std::size_t count) {
      while (buffer_.size() < count) {
         if (!Fill()) {
            break;
         }
      }

      auto const length = std::min(count, buffer_.size());
      auto       out    = buffer_.substr(0, length);
      buffer_.erase(0, length);
      return out;
   }

   /** @brief Read until the peer closes the connection (or the receive timeout fires). */
   std::string ReadUntilClosed() {
      while (Fill()) {
      }

      return std::exchange(buffer_, {});
   }

private:
   bool Fill() {
      std::array<char, IO_CHUNK_BYTES> chunk{};
      auto const count = recv(socket_, chunk.data(), static_cast<int>(chunk.size()), 0);
      if (count <= 0) {
         return false;
      }

      buffer_.append(chunk.data(), static_cast<std::size_t>(count));
      return true;
   }

   NativeSocket socket_{SocketPlatform::INVALID};
   std::string  buffer_{};
};

/** @brief Stops a running test server when the guard goes out of scope. */
struct ServerGuard {
   Server*              server_{};
   Promise<void> const* running_{};

   ServerGuard(Server& server, Promise<void> const& running) noexcept
      : server_{&server}
      , running_{&running} {}

   ServerGuard(ServerGuard const&)            = delete;
   ServerGuard& operator=(ServerGuard const&) = delete;
   ServerGuard(ServerGuard&&)                 = delete;
   ServerGuard& operator=(ServerGuard&&)      = delete;

   ~ServerGuard() noexcept {
      try {
         server_->Stop();
         running_->WaitDone();
      } catch (...) {
         static_cast<void>(0);  // A failing wait must not terminate the test process.
      }
   }
};

/** @brief Write the canned upgrade acceptance response, then finish. */
Promise<void>
ReplyAccepted(std::shared_ptr<AsyncSocket> socket) {
   co_await socket->Write(
     std::string{"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nACCEPTED"}
   );
}

/** @brief Accept one hardened WebSocket stream and echo messages within its output budget. */
Promise<void>
ServeLimitedWebSocket(std::shared_ptr<AsyncSocket> socket, Server::Request request) {
   auto stream =
     co_await WebSocketStream::Accept(socket, request.Raw(), request.ConfiguredLimits());

   // Outgoing message above the listener limit is rejected, not queued.
   constexpr std::size_t EXTRA_BYTE         = 1;
   bool                  oversized_rejected = false;
   try {
      co_await stream->WriteText(
        std::string(request.ConfiguredLimits().ws_message_bytes_ + EXTRA_BYTE, 'x')
      );
   } catch (std::exception const&) {
      oversized_rejected = true;
   }

   co_await stream->WriteText(oversized_rejected ? "OUT-REJECTED" : "OUT-ACCEPTED");

   try {
      while (auto message = co_await stream->Read()) {
         co_await stream->WriteText(*message);
      }
   } catch (std::exception const&) {
      // An oversized inbound message tears the stream down; that is the intended outcome.
      static_cast<void>(0);
   }
}

}  // namespace

TEST_CASE("Security primitives encode, compare, format and redact", "[security]") {
   std::vector<std::uint8_t> const bytes{0x00, 0x0f, 0xa5, 0xff};
   REQUIRE(HexEncode(bytes) == "000fa5ff");
   REQUIRE(HexEncode({}).empty());

   REQUIRE(ConstantTimeEquals("secret-value", "secret-value"));
   REQUIRE_FALSE(ConstantTimeEquals("secret-value", "secret-valuE"));
   REQUIRE_FALSE(ConstantTimeEquals("secret", "secret-longer"));
   REQUIRE_FALSE(ConstantTimeEquals("", "x"));
   REQUIRE(ConstantTimeEquals("", ""));

   auto const first  = RandomTokenHex(32);
   auto const second = RandomTokenHex(32);
   REQUIRE(first.size() == 64);
   REQUIRE(second.size() == 64);
   REQUIRE(first != second);
   REQUIRE(std::ranges::all_of(first, [](char character) {
      return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
   }));
   REQUIRE(RandomTokenHex(0).empty());

   constexpr std::uint8_t IPV4_FAMILY     = 4;
   constexpr std::uint8_t IPV6_FAMILY     = 6;
   constexpr std::uint8_t LOOPBACK_FIRST  = 127;
   constexpr std::size_t  IPV4_LAST_OCTET = 3;
   constexpr std::size_t  IPV6_LAST_OCTET = 15;

   PeerKey ipv4{};
   ipv4.family_                      = IPV4_FAMILY;
   ipv4.address_.at(0)               = LOOPBACK_FIRST;
   ipv4.address_.at(IPV4_LAST_OCTET) = 1;
   REQUIRE(FormatPeerAddress(ipv4) == "127.0.0.1");

   PeerKey ipv6{};
   ipv6.family_                      = IPV6_FAMILY;
   ipv6.address_.at(IPV6_LAST_OCTET) = 1;
   REQUIRE(FormatPeerAddress(ipv6) == "::1");

   REQUIRE(FormatPeerAddress(PeerKey{}).empty());

   REQUIRE(RedactTarget("/ws?token=abc123") == "/ws?token=[redacted]");
   REQUIRE(RedactTarget("/ws?a=1&token=secret&b=2") == "/ws?a=1&token=[redacted]&b=2");
   REQUIRE(RedactTarget("/ws?tok%65n=secret") == "/ws?tok%65n=[redacted]");
   REQUIRE(RedactTarget("/ws?token") == "/ws?token");
   REQUIRE(RedactTarget("/ws?a=1&b=2") == "/ws?a=1&b=2");
   REQUIRE(RedactTarget("/index.html") == "/index.html");
}

TEST_CASE("Exposure profiles and hardened presets are published", "[security]") {
   REQUIRE(std::string{ExposureName(Exposure::LOCAL)} == "local");
   REQUIRE(std::string{ExposureName(Exposure::LAN)} == "lan");
   REQUIRE(std::string{ExposureName(Exposure::REVERSE_PROXY)} == "proxy");
   REQUIRE(std::string{ExposureName(Exposure::DIRECT)} == "direct");

   REQUIRE(ParseExposure("local") == Exposure::LOCAL);
   REQUIRE(ParseExposure("") == Exposure::LOCAL);
   REQUIRE(ParseExposure("lan") == Exposure::LAN);
   REQUIRE(ParseExposure(" Local-Network ") == Exposure::LAN);
   REQUIRE(ParseExposure("proxy") == Exposure::REVERSE_PROXY);
   REQUIRE(ParseExposure("Reverse-Proxy") == Exposure::REVERSE_PROXY);
   REQUIRE(ParseExposure("DIRECT") == Exposure::DIRECT);
   REQUIRE_FALSE(ParseExposure("public").has_value());

   auto const limits = HardenedLimits();
   REQUIRE(limits.header_bytes_ == std::size_t{8} * 1024);
   REQUIRE(limits.body_bytes_ == std::size_t{64} * 1024);
   REQUIRE(limits.body_bytes_ < Limits::Default().body_bytes_);
   REQUIRE(limits.ws_message_bytes_ == std::size_t{1024} * 1024);
   REQUIRE(limits.ws_message_bytes_ < Limits::Default().ws_message_bytes_);
   REQUIRE(limits.ws_output_bytes_ == std::size_t{1024} * 1024);
   REQUIRE(limits.trailer_bytes_ == std::size_t{4} * 1024);

   auto const timeouts = HardenedTimeouts();
   REQUIRE(timeouts.header_ == Duration{5'000});
   REQUIRE(timeouts.body_ == Duration{10'000});
   REQUIRE(timeouts.write_stall_ == Duration{10'000});
   REQUIRE(timeouts.idle_ == Duration{30'000});
   REQUIRE(timeouts.request_ == Duration{60'000});

   auto const policy = HardenedPolicy();
   REQUIRE(policy.max_connections_ == 256);
   REQUIRE(policy.max_per_peer_ == 64);
   REQUIRE(policy.shed_with_503_);
   REQUIRE(policy.max_pending_refusals_ == 64);
}

TEST_CASE("The Local profile binds loopback and derives its origins", "[security]") {
   constexpr std::uint16_t LOCAL_PORT = 48578;
   SecurityOptions         options{};
   options.port_ = LOCAL_PORT;

   SecurityPolicy policy{options};

   REQUIRE(policy.GetExposure() == Exposure::LOCAL);
   REQUIRE_FALSE(policy.RequiresSecret());
   REQUIRE_FALSE(policy.IsTls());
   REQUIRE(policy.Options().bind_address_ == "127.0.0.1");
   REQUIRE(policy.Options().allowed_hosts_ == std::vector<std::string>{"localhost", "127.0.0.1"});
   REQUIRE(policy.LocalToken().size() == 64);
   REQUIRE(policy.CheckSecret(policy.LocalToken()));
   REQUIRE_FALSE(policy.CheckSecret(""));
   REQUIRE(
     policy.AllowedOrigins()
     == std::vector<std::string>{"http://localhost:48578", "http://127.0.0.1:48578"}
   );

   SecurityPolicy other{options};
   REQUIRE(std::string{policy.LocalToken()} != std::string{other.LocalToken()});

   SecurityOptions public_bind{};
   public_bind.bind_address_ = "0.0.0.0";
   REQUIRE_THROWS_AS(SecurityPolicy{public_bind}, std::invalid_argument);

   SecurityOptions bad_header{};
   bad_header.secret_header_ = "Bad Header";
   REQUIRE_THROWS_AS(SecurityPolicy{bad_header}, std::invalid_argument);

   SecurityOptions bad_cookie{};
   bad_cookie.session_cookie_name_ = "bad;cookie";
   REQUIRE_THROWS_AS(SecurityPolicy{bad_cookie}, std::invalid_argument);
}

TEST_CASE("The ReverseProxy profile requires a secret and loopback bind", "[security]") {
   SecurityOptions options = ProxyOptions();
   SecurityPolicy  policy{options};

   REQUIRE(policy.GetExposure() == Exposure::REVERSE_PROXY);
   REQUIRE(policy.RequiresSecret());
   REQUIRE_FALSE(policy.IsTls());
   REQUIRE(policy.Options().bind_address_ == "127.0.0.1");
   REQUIRE(policy.Options().trusted_proxies_ == std::vector<std::string>{"127.0.0.1", "::1"});
   REQUIRE(
     policy.AllowedOrigins()
     == std::vector<std::string>{"https://vfrnav.example.com", "http://vfrnav.example.com"}
   );
   REQUIRE(policy.CheckSecret(ProxySecret()));
   REQUIRE_FALSE(policy.CheckSecret("0123456789abcdef-wrong"));
   REQUIRE_FALSE(policy.CheckSecret(policy.LocalToken()));

   SecurityOptions missing_secret{};
   missing_secret.exposure_      = Exposure::REVERSE_PROXY;
   missing_secret.allowed_hosts_ = {"vfrnav.example.com"};
   REQUIRE_THROWS_AS(SecurityPolicy{missing_secret}, std::invalid_argument);

   SecurityOptions short_secret = missing_secret;
   short_secret.shared_secret_  = "too-short";
   REQUIRE_THROWS_AS(SecurityPolicy{short_secret}, std::invalid_argument);

   SecurityOptions missing_hosts{};
   missing_hosts.exposure_      = Exposure::REVERSE_PROXY;
   missing_hosts.shared_secret_ = ProxySecret();
   REQUIRE_THROWS_AS(SecurityPolicy{missing_hosts}, std::invalid_argument);

   SecurityOptions public_bind = ProxyOptions();
   public_bind.bind_address_   = "0.0.0.0";
   REQUIRE_THROWS_AS(SecurityPolicy{public_bind}, std::invalid_argument);
}

TEST_CASE("The Direct profile requires TLS and marks responses Secure", "[security]") {
   SecurityOptions options{};
   options.exposure_      = Exposure::DIRECT;
   options.allowed_hosts_ = {"vfrnav.example.com"};
   options.shared_secret_ = ProxySecret();
   options.port_          = TLS_PORT;
   options.tls_           = std::make_shared<StubTlsEngine>();

   SecurityPolicy policy{options};
   REQUIRE(policy.GetExposure() == Exposure::DIRECT);
   REQUIRE(policy.IsTls());
   REQUIRE(policy.Options().bind_address_ == "0.0.0.0");
   REQUIRE(policy.Options().trusted_proxies_.empty());
   REQUIRE(policy.AllowedOrigins() == std::vector<std::string>{"https://vfrnav.example.com:8443"});

   auto response = HttpResponse::Text(Status::OK, "ok");
   policy.Harden(response, "req-1");
   REQUIRE(
     HeaderValue(response, "Strict-Transport-Security") == "max-age=31536000; includeSubDomains"
   );
   REQUIRE(HeaderValue(response, "X-Content-Type-Options") == "nosniff");

   auto const cookie = policy.SessionCookie("abc");
   REQUIRE(cookie.find("; Secure") != std::string::npos);
   REQUIRE(cookie.find("; HttpOnly") != std::string::npos);
   REQUIRE(cookie.find("; SameSite=Strict") != std::string::npos);

   SecurityOptions no_tls = options;
   no_tls.tls_.reset();
   REQUIRE_THROWS_AS(SecurityPolicy{no_tls}, std::invalid_argument);
}

TEST_CASE("Sessions are opaque, slide, expire and can be revoked", "[security]") {
   SecurityPolicy policy{SecurityOptions{}};

   auto const session = policy.IssueSession();
   REQUIRE(session.size() == 64);
   REQUIRE(policy.ValidateSession(session));
   REQUIRE_FALSE(policy.ValidateSession("not-a-session"));
   REQUIRE_FALSE(policy.ValidateSession(std::string(64, '0')));

   auto const start = SecurityPolicy::Clock::now();
   REQUIRE(policy.ValidateSession(session, start));
   REQUIRE(policy.ValidateSession(session, start + std::chrono::hours{11}));

   auto const expiring = policy.IssueSession();
   REQUIRE(policy.ValidateSession(expiring, start));
   REQUIRE_FALSE(policy.ValidateSession(expiring, start + std::chrono::hours{13}));

   auto const other = policy.IssueSession();
   REQUIRE(other != session);
   auto const before = policy.SessionCount();
   REQUIRE(before >= 1);

   policy.RevokeSession(other);
   REQUIRE_FALSE(policy.ValidateSession(other));
   REQUIRE(policy.ValidateSession(session));

   policy.RevokeAllSessions();
   REQUIRE(policy.SessionCount() == 0);
   REQUIRE_FALSE(policy.ValidateSession(session));
}

TEST_CASE("Authorization enforces credentials and origin policy", "[security]") {
   SECTION("Local profile") {
      SecurityPolicy policy{SecurityOptions{}};

      REQUIRE(policy.Authorize(MakeRequest(Method::GET, "/"), "127.0.0.1", false).allowed_);
      REQUIRE(policy.Authorize(MakeRequest(Method::GET, "/"), "127.0.0.1", true).allowed_);

      auto const token = std::string{policy.LocalToken()};
      auto const good =
        policy.Authorize(MakeRequest(Method::GET, "/?token=" + token), "127.0.0.1", true);
      REQUIRE(good.allowed_);
      REQUIRE(good.credential_presented_);
      REQUIRE_FALSE(good.cookie_valid_);

      auto const bad =
        policy.Authorize(MakeRequest(Method::GET, "/?token=wrong"), "127.0.0.1", true);
      REQUIRE_FALSE(bad.allowed_);
      REQUIRE(bad.status_ == Status::UNAUTHORIZED);

      auto const foreign = policy.Authorize(
        MakeRequest(Method::GET, "/", {{"Origin", "https://evil.example"}}), "127.0.0.1", true
      );
      REQUIRE_FALSE(foreign.allowed_);
      REQUIRE(foreign.status_ == Status::FORBIDDEN);

      // A bare browser origin on an upgrade needs a session first.
      auto const no_session = policy.Authorize(
        MakeRequest(Method::GET, "/", {{"Origin", "http://localhost:4003"}}), "127.0.0.1", true
      );
      REQUIRE_FALSE(no_session.allowed_);
      REQUIRE(no_session.status_ == Status::UNAUTHORIZED);

      auto const session     = policy.IssueSession();
      auto const with_cookie = policy.Authorize(
        MakeRequest(
          Method::GET,
          "/",
          {{"Origin", "http://localhost:4003"}, {"Cookie", "jspronet_session=" + session}}
        ),
        "127.0.0.1",
        true
      );
      REQUIRE(with_cookie.allowed_);
      REQUIRE(with_cookie.cookie_valid_);
   }

   SECTION("ReverseProxy profile") {
      SecurityPolicy policy{ProxyOptions()};

      auto const missing = policy.Authorize(MakeRequest(Method::GET, "/"), "127.0.0.1", false);
      REQUIRE_FALSE(missing.allowed_);
      REQUIRE(missing.status_ == Status::UNAUTHORIZED);

      auto const header = policy.Authorize(
        MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", ProxySecret()}}), "127.0.0.1", false
      );
      REQUIRE(header.allowed_);
      REQUIRE(header.credential_presented_);

      auto const bearer = policy.Authorize(
        MakeRequest(Method::GET, "/", {{"Authorization", "bearer " + ProxySecret()}}),
        "127.0.0.1",
        false
      );
      REQUIRE(bearer.allowed_);

      auto const bad_bearer = policy.Authorize(
        MakeRequest(Method::GET, "/", {{"Authorization", "Bearer nope"}}), "127.0.0.1", false
      );
      REQUIRE_FALSE(bad_bearer.allowed_);

      auto const query =
        policy.Authorize(MakeRequest(Method::GET, "/?token=" + ProxySecret()), "127.0.0.1", false);
      REQUIRE(query.allowed_);

      auto const foreign = policy.Authorize(
        MakeRequest(
          Method::GET, "/", {{"X-JSProNet-Auth", ProxySecret()}, {"Origin", "https://evil.example"}}
        ),
        "127.0.0.1",
        true
      );
      REQUIRE_FALSE(foreign.allowed_);
      REQUIRE(foreign.status_ == Status::FORBIDDEN);

      auto const allowed_origin = policy.Authorize(
        MakeRequest(
          Method::GET,
          "/",
          {{"X-JSProNet-Auth", ProxySecret()}, {"Origin", "https://vfrnav.example.com"}}
        ),
        "127.0.0.1",
        true
      );
      REQUIRE(allowed_origin.allowed_);
   }

   SECTION("Origin policy can require an Origin header") {
      SecurityOptions options{};
      options.allow_originless_upgrades_ = false;
      SecurityPolicy policy{options};

      auto const originless = policy.Authorize(MakeRequest(Method::GET, "/"), "127.0.0.1", true);
      REQUIRE_FALSE(originless.allowed_);
      REQUIRE(originless.status_ == Status::FORBIDDEN);
   }
}

TEST_CASE("The rate limiter is a bounded per-key token bucket", "[security]") {
   SecurityOptions options{};
   options.request_burst_          = 2;
   options.requests_per_second_    = 2;
   options.max_rate_limit_clients_ = 2;

   SecurityPolicy policy{options};
   auto const     start = SecurityPolicy::Clock::now();

   REQUIRE(policy.CheckRate("client-a", start).allowed_);
   REQUIRE(policy.CheckRate("client-a", start).allowed_);

   auto const limited = policy.CheckRate("client-a", start);
   REQUIRE_FALSE(limited.allowed_);
   REQUIRE(limited.retry_after_s_ == 1);

   REQUIRE(policy.CheckRate("client-a", start + std::chrono::milliseconds{500}).allowed_);
   REQUIRE_FALSE(policy.CheckRate("client-a", start + std::chrono::milliseconds{500}).allowed_);

   auto const later = start + std::chrono::milliseconds{1500};
   REQUIRE(policy.CheckRate("client-a", later).allowed_);
   REQUIRE(policy.CheckRate("client-a", later).allowed_);
   REQUIRE_FALSE(policy.CheckRate("client-a", later).allowed_);

   REQUIRE(policy.CheckRate("client-b", later).allowed_);

   // Touch client-b a little later so client-a is unambiguously the least recently updated key:
   // eviction must never depend on the unordered_map iteration order when timestamps tie.
   auto const touched_b = later + std::chrono::milliseconds{10};
   REQUIRE(policy.CheckRate("client-b", touched_b).allowed_);

   auto const added_c = later + std::chrono::milliseconds{20};
   REQUIRE(policy.CheckRate("client-c", added_c).allowed_);

   // client-a was evicted when the third key arrived, so it starts with a full bucket again.
   REQUIRE(policy.CheckRate("client-a", added_c).allowed_);
}

TEST_CASE("Client identity honours X-Forwarded-For only from trusted proxies", "[security]") {
   SecurityPolicy proxy{ProxyOptions()};

   // A single trusted proxy appends the client address on the right; a client-supplied prefix
   // on the left is ignored (right-most hop selected).
   auto const forwarded = proxy.ClientKey(
     MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7, 198.51.100.1"}}), "127.0.0.1"
   );
   REQUIRE(forwarded == "198.51.100.1");

   // Spoofed prefix: attacker sets "1.2.3.4" client-side; the proxy appends the real address.
   REQUIRE(
     proxy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "1.2.3.4, 203.0.113.9"}}), "127.0.0.1"
     )
     == "203.0.113.9"
   );

   // A peer that is not the configured proxy cannot choose its identity.
   REQUIRE(
     proxy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7"}}), "203.0.113.9"
     )
     == "203.0.113.9"
   );

   // Non-IP entries are rejected in favour of the peer.
   REQUIRE(
     proxy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "bad value; drop"}}), "127.0.0.1"
     )
     == "127.0.0.1"
   );
   REQUIRE(
     proxy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7"}}), "127.0.0.1"
     )
     == "203.0.113.7"
   );

   // IPv6 clients are aggregated to their /64 so one host cannot rotate addresses to evade limits.
   REQUIRE(
     proxy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "2001:db8:abcd:1::1"}}), "127.0.0.1"
     )
     == "2001:db8:abcd:1::/64"
   );
   REQUIRE(
     proxy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "2001:db8:abcd:1:ffff:1:2:3"}}),
       "127.0.0.1"
     )
     == "2001:db8:abcd:1::/64"
   );
   // IPv4-mapped IPv6 is reported as the IPv4 address.
   REQUIRE(
     proxy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "::ffff:203.0.113.7"}}), "127.0.0.1"
     )
     == "203.0.113.7"
   );

   // Two chained trusted proxies: select the hop each appended.
   SecurityOptions chained_options     = ProxyOptions();
   chained_options.trusted_proxy_hops_ = 2;
   SecurityPolicy chained{chained_options};
   REQUIRE(
     chained.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "10.0.0.5, 203.0.113.7, 198.51.100.1"}}),
       "127.0.0.1"
     )
     == "203.0.113.7"
   );
   // Not enough entries for the configured hop count: fall back to the peer.
   REQUIRE(
     chained.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7"}}), "127.0.0.1"
     )
     == "127.0.0.1"
   );

   SecurityPolicy local{SecurityOptions{}};
   REQUIRE(
     local.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7"}}), "127.0.0.1"
     )
     == "127.0.0.1"
   );

   SecurityOptions direct{};
   direct.exposure_      = Exposure::DIRECT;
   direct.allowed_hosts_ = {"vfrnav.example.com"};
   direct.shared_secret_ = ProxySecret();
   direct.port_          = TLS_PORT;
   direct.tls_           = std::make_shared<StubTlsEngine>();
   SecurityPolicy direct_policy{direct};
   REQUIRE(
     direct_policy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7"}}), "198.51.100.4"
     )
     == "198.51.100.4"
   );
}

TEST_CASE("Response hardening adds headers, request ids and cookies", "[security]") {
   SecurityPolicy policy{ProxyOptions()};

   auto response = HttpResponse::Text(Status::OK, "ok");
   policy.Harden(response, "req-1");
   REQUIRE(HeaderValue(response, "X-Content-Type-Options") == "nosniff");
   REQUIRE(HeaderValue(response, "X-Frame-Options") == "DENY");
   REQUIRE(HeaderValue(response, "Referrer-Policy") == "no-referrer");
   REQUIRE(HeaderValue(response, "Cache-Control") == "no-store");
   REQUIRE(HeaderValue(response, "X-Request-Id") == "req-1");
   REQUIRE(
     HeaderValue(response, "Content-Security-Policy")
     == std::string{SecurityPolicy::ContentSecurityPolicy()}
   );
   REQUIRE(
     HeaderValue(response, "Permissions-Policy") == std::string{SecurityPolicy::PermissionsPolicy()}
   );
   REQUIRE(HeaderValue(response, "Cross-Origin-Opener-Policy") == "same-origin");
   REQUIRE(HeaderValue(response, "Cross-Origin-Resource-Policy") == "same-origin");
   REQUIRE_FALSE(HeaderValue(response, "Strict-Transport-Security").has_value());

   auto no_store = HttpResponse::Text(Status::OK, "ok");
   policy.Harden(no_store, "", false);
   REQUIRE_FALSE(HeaderValue(no_store, "Cache-Control").has_value());
   REQUIRE_FALSE(HeaderValue(no_store, "X-Request-Id").has_value());

   REQUIRE(policy.RequestId(MakeRequest(Method::GET, "/")).size() == 32);
   REQUIRE(
     policy.RequestId(MakeRequest(Method::GET, "/", {{"X-Request-Id", "edge-42.abc_1"}}))
     == "edge-42.abc_1"
   );
   REQUIRE(
     policy.RequestId(MakeRequest(Method::GET, "/", {{"X-Request-Id", "bad id <script>"}})).size()
     == 32
   );

   // Filter mints a session when the request proved knowledge of the secret.
   auto authenticated = HttpResponse::Text(Status::OK, "ok");
   policy.Filter(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", ProxySecret()}}), authenticated, "127.0.0.1"
   );
   auto const cookie = HeaderValue(authenticated, "Set-Cookie");
   REQUIRE(cookie.has_value());
   auto const& cookie_value = cookie.value_or(std::string{});
   REQUIRE(cookie_value.starts_with("jspronet_session="));
   REQUIRE(cookie_value.find("; HttpOnly") != std::string::npos);
   REQUIRE(cookie_value.find("; SameSite=Strict") != std::string::npos);
   REQUIRE(cookie_value.find("; Secure") == std::string::npos);

   // An anonymous refusal never mints a session.
   auto refused = HttpResponse::Text(Status::UNAUTHORIZED, "Unauthorized");
   policy.Filter(MakeRequest(Method::GET, "/"), refused, "127.0.0.1");
   REQUIRE_FALSE(HeaderValue(refused, "Set-Cookie").has_value());

   // Presenting the cookie avoids reissuing it.
   auto const session_id = CookieIdFrom(cookie_value);
   REQUIRE(policy.ValidateSession(session_id));
   auto with_cookie = HttpResponse::Text(Status::OK, "ok");
   policy.Filter(
     MakeRequest(Method::GET, "/", {{"Cookie", "jspronet_session=" + session_id}}),
     with_cookie,
     "127.0.0.1"
   );
   REQUIRE_FALSE(HeaderValue(with_cookie, "Set-Cookie").has_value());
}

TEST_CASE("Access logging is structured and never leaks credentials", "[security]") {
   constexpr std::size_t    LOGGED_BODY_BYTES = 123;
   SecurityPolicy           policy{ProxyOptions()};
   std::vector<std::string> lines{};
   policy.SetAccessLogSink([&lines](std::string_view line) {
      lines.emplace_back(line);
   });

   auto const request = MakeRequest(
     Method::GET,
     "/ws?token=SUPER-SECRET-TOKEN&x=1",
     {{"Authorization", "Bearer SUPER-SECRET-TOKEN"}, {"Cookie", "jspronet_session=abc"}}
   );

   policy.LogAccess(
     ExchangeResult{
       .status_     = Status::OK,
       .bytes_      = LOGGED_BODY_BYTES,
       .keep_alive_ = true,
       .peer_       = "127.0.0.1",
     },
     request,
     "127.0.0.1"
   );

   REQUIRE(lines.size() == 1);
   auto const& entry = lines.at(0);
   REQUIRE(entry.find("\"event\":\"http_access\"") != std::string::npos);
   REQUIRE(entry.find("\"method\":\"GET\"") != std::string::npos);
   REQUIRE(entry.find("\"target\":\"/ws?token=[redacted]&x=1\"") != std::string::npos);
   REQUIRE(entry.find("\"status\":200") != std::string::npos);
   REQUIRE(entry.find("\"bytes\":123") != std::string::npos);
   REQUIRE(entry.find("\"keep_alive\":true") != std::string::npos);
   REQUIRE(entry.find("\"client\":\"127.0.0.1\"") != std::string::npos);
   REQUIRE(entry.find("SUPER-SECRET-TOKEN") == std::string::npos);
   REQUIRE(entry.find("Bearer") == std::string::npos);
   REQUIRE(entry.find("abc") == std::string::npos);

   SecurityOptions quiet_options{};
   quiet_options.log_access_ = false;
   SecurityPolicy quiet{quiet_options};
   std::size_t    quiet_lines = 0;
   quiet.SetAccessLogSink([&quiet_lines](std::string_view) {
      ++quiet_lines;
   });
   quiet.LogAccess(ExchangeResult{}, request, "127.0.0.1");
   REQUIRE(quiet_lines == 0);
}

TEST_CASE("The guard produces hardened refusal statuses and quotas", "[security]") {
   SecurityOptions options{};
   options.exposure_            = Exposure::REVERSE_PROXY;
   options.allowed_hosts_       = {"vfrnav.example.com"};
   options.shared_secret_       = ProxySecret();
   options.port_                = PROXY_PORT;
   options.request_burst_       = 2;
   options.requests_per_second_ = 1;
   SecurityPolicy policy{options};

   auto const anonymous = policy.Guard(MakeRequest(Method::GET, "/"), "127.0.0.1", false);
   REQUIRE(anonymous.has_value());
   auto const& anonymous_response = anonymous.value_or(HttpResponse{});
   REQUIRE(anonymous_response.status_ == Status::UNAUTHORIZED);
   REQUIRE(HeaderValue(anonymous_response, "WWW-Authenticate") == R"(Bearer realm="jspronet")");

   auto const allowed = policy.Guard(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", ProxySecret()}}), "127.0.0.1", false
   );
   REQUIRE_FALSE(allowed.has_value());

   // Burst of two exhausted: the third call is rate limited before authorization is checked.
   auto const limited = policy.Guard(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", ProxySecret()}}), "127.0.0.1", false
   );
   REQUIRE(limited.has_value());
   auto const& limited_response = limited.value_or(HttpResponse{});
   REQUIRE(limited_response.status_ == Status::TOO_MANY_REQUESTS);
   REQUIRE(HeaderValue(limited_response, "Retry-After") == "1");

   // Another client still has its own bucket.
   auto const other_unauthorized =
     policy.Guard(MakeRequest(Method::GET, "/"), "198.51.100.9", false);
   REQUIRE(other_unauthorized.has_value());
   REQUIRE(other_unauthorized.value_or(HttpResponse{}).status_ == Status::UNAUTHORIZED);
}

TEST_CASE("A shared session store lets several policies accept the same session", "[security]") {
   auto const store = std::make_shared<InMemorySessionStore>(16);

   SecurityPolicy node_a{SecurityOptions{}, store};
   SecurityPolicy node_b{SecurityOptions{}, store};
   REQUIRE(node_a.Sessions() == store);
   REQUIRE(node_b.Sessions() == store);

   // Session issued on node A is accepted by node B (shared store), and sliding renewal is
   // persisted back to the store.
   auto const id = node_a.IssueSession();
   REQUIRE(store->Count() == 1);
   REQUIRE(node_b.ValidateSession(id));
   auto const record = store->Find(id);
   REQUIRE(record.has_value());
   auto const& record_value = record.value_or(SessionRecord{});
   REQUIRE(record_value.expires_ms_ > record_value.created_ms_);

   // Revoking on node B removes it for node A as well.
   node_b.RevokeSession(id);
   REQUIRE_FALSE(node_a.ValidateSession(id));
   REQUIRE(store->Count() == 0);

   // Two policies with no explicit store do not share sessions.
   SecurityPolicy isolated{SecurityOptions{}};
   REQUIRE(isolated.Sessions() != store);
   auto const private_id = isolated.IssueSession();
   REQUIRE_FALSE(node_a.ValidateSession(private_id));
}

TEST_CASE("InMemorySessionStore purges expired records and caps capacity", "[security]") {
   constexpr std::int64_t UPDATED_EXPIRY_MS = 250;
   constexpr std::int64_t PURGE_AT_MS       = 100;
   InMemorySessionStore   store{3};
   REQUIRE(store.MaxEntries() == 3);

   REQUIRE(store.Insert("a", SessionRecord{.created_ms_ = 0, .expires_ms_ = 100}));
   REQUIRE_FALSE(store.Insert("a", SessionRecord{.created_ms_ = 0, .expires_ms_ = 100}));
   REQUIRE(store.Insert("b", SessionRecord{.created_ms_ = 0, .expires_ms_ = 200}));
   REQUIRE(store.Insert("c", SessionRecord{.created_ms_ = 0, .expires_ms_ = 300}));
   REQUIRE(store.Count() == 3);

   // Existing entries are updated in place.
   store.Update("b", SessionRecord{.created_ms_ = 0, .expires_ms_ = UPDATED_EXPIRY_MS});
   auto const updated = store.Find("b");
   REQUIRE(updated.has_value());
   REQUIRE(updated.value_or(SessionRecord{}).expires_ms_ == UPDATED_EXPIRY_MS);

   // Purging at t=100 removes "a"; lowering the ceiling below the current count evicts the
   // soonest to expire ("b") first.
   store.PurgeExpired(PURGE_AT_MS, 3);
   REQUIRE_FALSE(store.Find("a").has_value());
   REQUIRE(store.Insert("d", SessionRecord{.created_ms_ = 100, .expires_ms_ = 400}));
   store.PurgeExpired(PURGE_AT_MS, 2);
   REQUIRE(store.Count() == 2);
   REQUIRE_FALSE(store.Find("b").has_value());
   REQUIRE(store.Find("c").has_value());
   REQUIRE(store.Find("d").has_value());

   store.Erase("c");
   REQUIRE(store.Count() == 1);
   store.Clear();
   REQUIRE(store.Count() == 0);
}

TEST_CASE("Secrets can be rotated without dropping the previous one", "[security]") {
   SecurityPolicy policy{ProxyOptions()};
   REQUIRE(policy.ActiveSecretCount() == 1);
   REQUIRE(policy.CheckSecret(ProxySecret()));

   auto const new_secret = std::string{"fedcba9876543210-new-secret"};
   policy.RotateSecret(new_secret);
   REQUIRE(policy.ActiveSecretCount() == 2);
   REQUIRE(policy.CheckSecret(new_secret));
   REQUIRE(policy.CheckSecret(ProxySecret()));
   REQUIRE(policy.GetStats().secrets_rotated_ == 1);

   // A second rotation drops the first previous secret.
   auto const third = std::string{"0123456789abcdef-third-secret"};
   policy.RotateSecret(third);
   REQUIRE(policy.ActiveSecretCount() == 2);
   REQUIRE(policy.CheckSecret(third));
   REQUIRE(policy.CheckSecret(new_secret));
   REQUIRE_FALSE(policy.CheckSecret(ProxySecret()));

   // Rotated secrets are accepted on both header and bearer paths.
   REQUIRE(policy.HasValidSecret(MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", third}})));
   REQUIRE(policy.HasValidSecret(
     MakeRequest(Method::GET, "/", {{"Authorization", "Bearer " + new_secret}})
   ));
   REQUIRE_FALSE(
     policy.HasValidSecret(MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", ProxySecret()}}))
   );

   // Too-short secrets are refused and leave the state untouched.
   REQUIRE_THROWS_AS(policy.RotateSecret("short"), std::invalid_argument);
   REQUIRE(policy.ActiveSecretCount() == 2);
   REQUIRE(policy.CheckSecret(third));
}

TEST_CASE("Bans and automatic banning block clients with 403", "[security]") {
   constexpr std::uint32_t        BAN_TEST_RATE = 100;
   constexpr std::chrono::seconds AUTO_BAN_PERIOD{60};
   constexpr std::chrono::seconds MANUAL_BAN_SHORT{30};
   constexpr std::chrono::seconds MANUAL_BAN_TINY{5};
   constexpr std::chrono::seconds MANUAL_BAN_EXPIRED{10};
   SecurityOptions                options{};
   options.exposure_            = Exposure::REVERSE_PROXY;
   options.allowed_hosts_       = {"vfrnav.example.com"};
   options.shared_secret_       = ProxySecret();
   options.port_                = PROXY_PORT;
   options.request_burst_       = BAN_TEST_RATE;
   options.requests_per_second_ = BAN_TEST_RATE;
   options.auto_ban_threshold_  = 3;
   options.auto_ban_duration_   = AUTO_BAN_PERIOD;
   options.auto_ban_window_     = AUTO_BAN_PERIOD;
   SecurityPolicy policy{options};

   // Manual ban/unban.
   policy.Ban("198.51.100.5", MANUAL_BAN_SHORT);
   REQUIRE(policy.IsBanned("198.51.100.5"));
   REQUIRE(policy.BannedCount() == 1);

   auto const banned = policy.Guard(MakeRequest(Method::GET, "/"), "198.51.100.5", false);
   REQUIRE(banned.has_value());
   REQUIRE(banned.value_or(HttpResponse{}).status_ == Status::FORBIDDEN);
   REQUIRE(policy.GetStats().banned_refusals_ == 1);

   policy.Unban("198.51.100.5");
   REQUIRE_FALSE(policy.IsBanned("198.51.100.5"));
   auto const after_unban = policy.Guard(MakeRequest(Method::GET, "/"), "198.51.100.5", false);
   REQUIRE(after_unban.has_value());
   REQUIRE(after_unban.value_or(HttpResponse{}).status_ == Status::UNAUTHORIZED);

   // Automatic ban after repeated authentication failures from one client.
   for (int i = 0; i < 3; ++i) {
      auto const refused = policy.Guard(MakeRequest(Method::GET, "/"), "203.0.113.20", false);
      REQUIRE(refused.has_value());
      REQUIRE(refused.value_or(HttpResponse{}).status_ == Status::UNAUTHORIZED);
   }

   REQUIRE(policy.IsBanned("203.0.113.20"));
   auto const auto_banned = policy.Guard(MakeRequest(Method::GET, "/"), "203.0.113.20", false);
   REQUIRE(auto_banned.has_value());
   REQUIRE(auto_banned.value_or(HttpResponse{}).status_ == Status::FORBIDDEN);

   // A different client is unaffected.
   auto const other = policy.Guard(MakeRequest(Method::GET, "/"), "203.0.113.21", false);
   REQUIRE(other.has_value());
   REQUIRE(other.value_or(HttpResponse{}).status_ == Status::UNAUTHORIZED);

   // Stats reflect the decisions.
   auto const stats = policy.GetStats();
   REQUIRE(stats.auth_failures_ >= 4);
   REQUIRE(stats.banned_refusals_ >= 2);

   // Bans expire on the clock.
   auto const start = SecurityPolicy::Clock::now();
   policy.Ban("192.0.2.1", MANUAL_BAN_TINY);
   REQUIRE(policy.IsBanned("192.0.2.1", start));
   REQUIRE_FALSE(policy.IsBanned("192.0.2.1", start + MANUAL_BAN_EXPIRED));
}

TEST_CASE("Security options customise headers and session caps", "[security]") {
   constexpr std::chrono::seconds ABSOLUTE_TTL{60};
   constexpr std::chrono::seconds SLIDING_TTL{50};
   SecurityOptions                options{};
   options.exposure_                = Exposure::REVERSE_PROXY;
   options.allowed_hosts_           = {"vfrnav.example.com"};
   options.shared_secret_           = ProxySecret();
   options.port_                    = PROXY_PORT;
   options.content_security_policy_ = "default-src 'none'";
   options.session_absolute_ttl_    = ABSOLUTE_TTL;
   options.session_ttl_             = SLIDING_TTL;
   SecurityPolicy policy{options};

   auto response = HttpResponse::Text(Status::OK, "ok");
   policy.Harden(response, "req-1");
   REQUIRE(HeaderValue(response, "Content-Security-Policy") == "default-src 'none'");

   // Absolute lifetime caps sliding renewal.
   auto const session = policy.IssueSession();
   auto const start   = SecurityPolicy::Clock::now();
   REQUIRE(policy.ValidateSession(session, start));
   REQUIRE(policy.ValidateSession(session, start + std::chrono::seconds{40}));
   REQUIRE_FALSE(policy.ValidateSession(session, start + std::chrono::seconds{61}));

   // HSTS is configurable for DIRECT.
   SecurityOptions direct{};
   direct.exposure_                  = Exposure::DIRECT;
   direct.allowed_hosts_             = {"vfrnav.example.com"};
   direct.shared_secret_             = ProxySecret();
   direct.port_                      = TLS_PORT;
   direct.tls_                       = std::make_shared<StubTlsEngine>();
   direct.strict_transport_security_ = "max-age=63072000; includeSubDomains; preload";
   SecurityPolicy direct_policy{direct};
   auto           direct_response = HttpResponse::Text(Status::OK, "ok");
   direct_policy.Harden(direct_response, "req-2");
   REQUIRE(
     HeaderValue(direct_response, "Strict-Transport-Security")
     == "max-age=63072000; includeSubDomains; preload"
   );
}

TEST_CASE("Proxy-injected header is only trusted from a trusted proxy", "[security]") {
   SecurityOptions options = ProxyOptions();
   SecurityPolicy  policy{options};

   // From the loopback proxy: accepted.
   REQUIRE(
     policy
       .Authorize(
         MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", ProxySecret()}}), "127.0.0.1", false
       )
       .allowed_
   );

   // From a direct peer (backend port exposed by misconfiguration): ignored even if it matches,
   // so a direct client cannot bypass bearer/query requirements with the proxy header.
   auto const direct_header = policy.Authorize(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", ProxySecret()}}), "203.0.113.50", false
   );
   REQUIRE_FALSE(direct_header.allowed_);
   REQUIRE(direct_header.status_ == Status::UNAUTHORIZED);

   // Bearer/query tokens still work from any peer (they are explicit client credentials).
   REQUIRE(policy
             .Authorize(
               MakeRequest(Method::GET, "/", {{"Authorization", "Bearer " + ProxySecret()}}),
               "203.0.113.50",
               false
             )
             .allowed_);
}

TEST_CASE("Secure configures a hardened listener", "[security]") {
   ServerConfig config{};

   auto const policy = Secure(config, ProxyOptions());
   REQUIRE(config.port_ == 8080);
   REQUIRE(config.listen_address_ == "127.0.0.1");
   REQUIRE(config.allowed_hosts_ == std::vector<std::string>{"vfrnav.example.com"});
   REQUIRE(config.allowed_origins_ == policy->AllowedOrigins());
   REQUIRE(config.require_same_origin_ == false);
#if JSPRONET_HAS_HTTP2
   REQUIRE_FALSE(config.http2_);
#endif
   REQUIRE(config.limits_.body_bytes_ == HardenedLimits().body_bytes_);
   REQUIRE(config.timeouts_.header_ == HardenedTimeouts().header_);
   REQUIRE(config.policy_.max_connections_ == HardenedPolicy().max_connections_);
   REQUIRE(static_cast<bool>(config.request_guard_));
   REQUIRE(static_cast<bool>(config.response_filter_));
   REQUIRE(static_cast<bool>(config.access_log_));
   REQUIRE_FALSE(config.tls_->Secured());

   // Direct without a secured engine is refused.
   ServerConfig    direct_config{};
   SecurityOptions direct{};
   direct.exposure_      = Exposure::DIRECT;
   direct.allowed_hosts_ = {"vfrnav.example.com"};
   direct.shared_secret_ = ProxySecret();
   direct.port_          = TLS_PORT;
   REQUIRE_THROWS_AS(Secure(direct_config, direct), std::invalid_argument);

   // With a secured engine the same call succeeds and installs it.
   direct.tls_              = std::make_shared<StubTlsEngine>();
   auto const direct_policy = Secure(direct_config, direct);
   REQUIRE(direct_config.tls_->Secured());
   REQUIRE(direct_config.listen_address_ == "0.0.0.0");
   REQUIRE(direct_policy->IsTls());

   // Origin requirement can be delegated to the transport as defence in depth.
   ServerConfig    strict_config{};
   SecurityOptions strict            = ProxyOptions();
   strict.allow_originless_upgrades_ = false;
   static_cast<void>(Secure(strict_config, strict));
   REQUIRE(strict_config.require_same_origin_);
}

TEST_CASE(
  "Secure listener enforces the reverse-proxy pipeline over loopback",
  "[security][integration]"
) {
   constexpr std::uint32_t PIPELINE_RATE = 50;
   SecurityOptions         options{};
   options.exposure_            = Exposure::REVERSE_PROXY;
   options.allowed_hosts_       = {"localhost"};
   options.shared_secret_       = ProxySecret();
   options.port_                = 0;
   options.request_burst_       = PIPELINE_RATE;
   options.requests_per_second_ = PIPELINE_RATE;

   ServerConfig config{};
   auto const   policy = Secure(config, options);

   std::vector<std::string> access_lines{};
   policy->SetAccessLogSink([&access_lines](std::string_view line) {
      access_lines.emplace_back(line);
   });

   std::string observed_peer{};
   auto const  server_owner = Server::Create(config);
   Server&     server       = *server_owner;
   server.OnRequest([&observed_peer](Server::Request const& request) {
      observed_peer = std::string{request.Peer()};
      return HttpResponse::Text(Status::OK, "hello " + std::string{request.Target()});
   });
   server.OnUpgrade(
     [&observed_peer](Server::Request const& request, std::shared_ptr<AsyncSocket> socket) {
        observed_peer = std::string{request.Peer()};
        return ReplyAccepted(std::move(socket));
     }
   );

   auto const        running = server.Run();
   ServerGuard const guard{server, running};
   auto const        port = server.Port();
   REQUIRE(port != 0);

   auto const post = [port](std::string const& request) {
      RawConnection connection{port};
      return connection.Request(request);
   };

   // 1. Anonymous request: 401 with challenge, security headers and a request id.
   auto const anonymous =
     post("GET /?alive HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(anonymous) == 401);
   REQUIRE(HeaderFromWire(anonymous, "WWW-Authenticate") == R"(Bearer realm="jspronet")");
   REQUIRE(HeaderFromWire(anonymous, "X-Content-Type-Options") == "nosniff");
   REQUIRE(HeaderFromWire(anonymous, "X-Frame-Options") == "DENY");
   REQUIRE(HeaderFromWire(anonymous, "Cache-Control") == "no-store");
   REQUIRE(HeaderFromWire(anonymous, "X-Request-Id").has_value());
   REQUIRE_FALSE(HeaderFromWire(anonymous, "Set-Cookie").has_value());

   // 2. Proxy-injected secret authorizes the request and bootstraps a session cookie.
   auto const authorized = post(
     "GET /?alive HTTP/1.1\r\nHost: localhost\r\nX-JSProNet-Auth: " + ProxySecret()
     + "\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(authorized) == 200);
   REQUIRE(BodyOf(authorized) == "hello /?alive");
   REQUIRE(HeaderFromWire(authorized, "X-Content-Type-Options") == "nosniff");
   auto const set_cookie = HeaderFromWire(authorized, "Set-Cookie");
   REQUIRE(set_cookie.has_value());
   auto const session_id = CookieIdFrom(set_cookie.value_or(std::string{}));
   REQUIRE(policy->ValidateSession(session_id));
   REQUIRE(observed_peer == "127.0.0.1");

   // 3. The cookie alone suffices on the next request and is not reissued.
   auto const with_cookie = post(
     "GET /?alive HTTP/1.1\r\nHost: localhost\r\nCookie: jspronet_session=" + session_id
     + "\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(with_cookie) == 200);
   REQUIRE_FALSE(HeaderFromWire(with_cookie, "Set-Cookie").has_value());

   // 4. Wrong Host is refused by the listener before the handler (DNS rebinding).
   auto const wrong_host = post(
     "GET /?alive HTTP/1.1\r\nHost: evil.example\r\nX-JSProNet-Auth: " + ProxySecret()
     + "\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(wrong_host) != 200);
   REQUIRE(BodyOf(wrong_host) != "hello /?alive");

   // 5. WebSocket upgrade with a foreign origin is refused before the handshake, secret or not.
   auto const hijack = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: https://evil.example\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
     "Sec-WebSocket-Version: 13\r\nX-JSProNet-Auth: "
     + ProxySecret() + "\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(hijack) == 403);
   REQUIRE(HeaderFromWire(hijack, "X-Content-Type-Options") == "nosniff");
   REQUIRE(HeaderFromWire(hijack, "X-Request-Id").has_value());

   // 6. Upgrade without any credential is refused too.
   auto const anonymous_upgrade = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: https://localhost\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
     "Sec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(anonymous_upgrade) == 401);

   // 7. Authorized upgrade with an allowed origin reaches the upgrade handler.
   auto const upgrade = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: https://localhost\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
     "Sec-WebSocket-Version: 13\r\nX-JSProNet-Auth: "
     + ProxySecret() + "\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(upgrade) == 200);
   REQUIRE(BodyOf(upgrade) == "ACCEPTED");

   // 8. Token bootstrap over HTTP is accepted and redacted from the access log.
   auto const bootstrap = post(
     "GET /?alive&token=" + ProxySecret()
     + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(bootstrap) == 200);
   REQUIRE(HeaderFromWire(bootstrap, "Set-Cookie").has_value());

   REQUIRE(access_lines.size() >= 4);
   bool saw_unauthorized = false;
   bool saw_forbidden    = false;
   for (auto const& line : access_lines) {
      INFO(line);
      REQUIRE(line.find(ProxySecret()) == std::string::npos);
      REQUIRE(line.find("Bearer") == std::string::npos);
      saw_unauthorized = saw_unauthorized || line.find("\"status\":401") != std::string::npos;
      saw_forbidden    = saw_forbidden || line.find("\"status\":403") != std::string::npos;
   }
   REQUIRE(saw_unauthorized);
   REQUIRE(saw_forbidden);
}

TEST_CASE(
  "Local profile service bootstraps browser sessions and refuses foreign origins",
  "[security][integration]"
) {
   SecurityOptions options{};
   options.port_ = 0;

   ServerConfig config{};
   auto const   policy = Secure(config, options);

   auto const server_owner = Server::Create(config);
   Server&    server       = *server_owner;
   server.OnRequest([](Server::Request const& request) {
      if (request.Target() == "/ws") {
         return HttpResponse::Text(Status::OK, "page");
      }
      return HttpResponse::Text(Status::OK, "local");
   });
   server.OnUpgrade([](Server::Request const& /*request*/, std::shared_ptr<AsyncSocket> socket) {
      return ReplyAccepted(std::move(socket));
   });

   auto const        running = server.Run();
   ServerGuard const guard{server, running};
   auto const        port = server.Port();

   auto const post = [port](std::string const& request) {
      RawConnection connection{port};
      return connection.Request(request);
   };

   // The page is public on loopback; fetching it mints an HttpOnly SameSite=Strict cookie.
   auto const page = post("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(page) == 200);
   REQUIRE(BodyOf(page) == "local");
   auto const set_cookie = HeaderFromWire(page, "Set-Cookie");
   REQUIRE(set_cookie.has_value());
   auto const& set_cookie_value = set_cookie.value_or(std::string_view{});
   REQUIRE(set_cookie_value.find("; HttpOnly") != std::string_view::npos);
   REQUIRE(set_cookie_value.find("; SameSite=Strict") != std::string_view::npos);
   auto const session_id = CookieIdFrom(set_cookie_value);
   REQUIRE(policy->ValidateSession(session_id));

   // Browser upgrade with the cookie and a loopback origin is admitted.
   auto const browser_upgrade = post(
     "GET / HTTP/1.1\r\nHost: localhost:4003\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: http://localhost:4003\r\nCookie: jspronet_session="
     + session_id
     + "\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(browser_upgrade) == 200);
   REQUIRE(BodyOf(browser_upgrade) == "ACCEPTED");

   // Cross-site WebSocket hijacking: foreign origin is refused even with the cookie.
   auto const hijack = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: https://evil.example\r\nCookie: jspronet_session="
     + session_id
     + "\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(hijack) == 403);

   // Originless non-browser client (simulator panel, native tool) is admitted.
   auto const panel = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(panel) == 200);
   REQUIRE(BodyOf(panel) == "ACCEPTED");

   // A browser origin without a session must fetch the page first.
   auto const no_session = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: http://127.0.0.1:4003\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
     "Sec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(no_session) == 401);
}

namespace {

/** @brief Build one masked client text frame (client-to-server frames must be masked). */
std::string
MaskedTextFrame(std::string_view payload) {
   constexpr std::uint8_t  FIN_TEXT_FRAME     = 0x81;
   constexpr std::size_t   SHORT_PAYLOAD_MAX  = 125;
   constexpr std::uint8_t  MASK_FLAG          = 0x80u;
   constexpr std::uint8_t  MEDIUM_LENGTH_CODE = 126u;
   constexpr std::uint8_t  LONG_LENGTH_CODE   = 127u;
   constexpr std::size_t   MEDIUM_PAYLOAD_MAX = 0xffff;
   constexpr unsigned      BYTE_BITS          = 8;
   constexpr std::uint64_t BYTE_MASK          = 0xff;
   constexpr int           LONG_SHIFT_START   = 56;
   constexpr std::size_t   MASK_BYTES         = 4;

   static constexpr std::array<std::uint8_t, MASK_BYTES> MASK{0x11, 0x22, 0x33, 0x44};
   std::string                                           frame{};
   frame.push_back(static_cast<char>(FIN_TEXT_FRAME));
   auto const size = payload.size();
   if (size <= SHORT_PAYLOAD_MAX) {
      frame.push_back(static_cast<char>(MASK_FLAG | size));
   } else if (size <= MEDIUM_PAYLOAD_MAX) {
      frame.push_back(static_cast<char>(MASK_FLAG | MEDIUM_LENGTH_CODE));
      frame.push_back(static_cast<char>((size >> BYTE_BITS) & BYTE_MASK));
      frame.push_back(static_cast<char>(size & BYTE_MASK));
   } else {
      frame.push_back(static_cast<char>(MASK_FLAG | LONG_LENGTH_CODE));
      for (int shift = LONG_SHIFT_START; shift >= 0; shift -= static_cast<int>(BYTE_BITS)) {
         frame.push_back(
           static_cast<char>((static_cast<std::uint64_t>(size) >> shift) & BYTE_MASK)
         );
      }
   }

   for (auto const byte : MASK) {
      frame.push_back(static_cast<char>(byte));
   }
   for (std::size_t i = 0; i < size; ++i) {
      frame.push_back(
        static_cast<char>(static_cast<unsigned char>(payload.at(i)) ^ MASK.at(i % MASK_BYTES))
      );
   }

   return frame;
}

}  // namespace

TEST_CASE("WebSocketProtocol enforces a configured maximum message size", "[security]") {
   using Role = WebSocketProtocol::Role;

   constexpr std::size_t MESSAGE_LIMIT        = 64;
   constexpr std::size_t CLOSE_FIN_TEXT       = 0x88;
   constexpr std::size_t CLOSE_STATUS_HIGH    = 0x03;
   constexpr std::size_t CLOSE_STATUS_LOW     = 0xf1;
   constexpr std::size_t CLOSE_FRAME_MIN_SIZE = 4;

   // Exactly at the limit: accepted.
   WebSocketProtocol accepting{Role::SERVER, MESSAGE_LIMIT};
   auto const        exact    = MaskedTextFrame(std::string(MESSAGE_LIMIT, 'a'));
   auto const        messages = accepting.Feed(std::span<char const>{exact});
   REQUIRE(messages.size() == 1);
   REQUIRE(messages.at(0) == std::string(MESSAGE_LIMIT, 'a'));

   // One byte over the limit: the peer is told 1009 (message too big) and input stops.
   WebSocketProtocol rejecting{Role::SERVER, MESSAGE_LIMIT};
   auto const        over = MaskedTextFrame(std::string(MESSAGE_LIMIT + 1, 'a'));
   REQUIRE(rejecting.Feed(std::span<char const>{over}).empty());
   REQUIRE_FALSE(rejecting.WantsInput());
   auto const close = rejecting.TakeOutput();
   REQUIRE(close.size() >= CLOSE_FRAME_MIN_SIZE);
   REQUIRE(static_cast<unsigned char>(close.at(0)) == CLOSE_FIN_TEXT);
   REQUIRE(static_cast<unsigned char>(close.at(2)) == CLOSE_STATUS_HIGH);
   REQUIRE(static_cast<unsigned char>(close.at(3)) == CLOSE_STATUS_LOW);

   // Zero falls back to the default 16 MiB ceiling rather than disabling the limit.
   WebSocketProtocol fallback{Role::SERVER, 0};
   REQUIRE(fallback.Feed(std::span<char const>{exact}).size() == 1);
}

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
TEST_CASE("permessage-deflate inflation is bounded by the message limit", "[security][deflate]") {
   using Role = WebSocketProtocol::Role;

   constexpr std::size_t SMALL_LIMIT_BYTES = 256;
   constexpr std::size_t OVERSIZED_PAYLOAD = 4096;
   constexpr std::size_t WITHIN_LIMIT_FILL = 200;

   WebSocketDeflate const config{
     .enabled_                    = true,
     .client_no_context_takeover_ = true,
     .server_no_context_takeover_ = true,
   };

   // A small compressed frame that inflates far beyond the server's 256-byte ceiling.
   WebSocketProtocol client{Role::CLIENT};
   WebSocketProtocol server{Role::SERVER, SMALL_LIMIT_BYTES};
   client.EnableDeflate(config);
   server.EnableDeflate(config);

   auto const payload = std::string(OVERSIZED_PAYLOAD, 'a');
   client.QueueText(payload);
   auto const wire = client.TakeOutput();
   REQUIRE(
     wire.size() < SMALL_LIMIT_BYTES
   );  // below the wire limit: only the inflated size trips it

   REQUIRE_THROWS_AS(server.Feed(std::span<char const>{wire}), std::runtime_error);

   // A payload within the limit still round-trips.
   WebSocketProtocol small_client{Role::CLIENT};
   WebSocketProtocol small_server{Role::SERVER, SMALL_LIMIT_BYTES};
   small_client.EnableDeflate(config);
   small_server.EnableDeflate(config);
   small_client.QueueText(std::string(WITHIN_LIMIT_FILL, 'b'));
   auto const received = small_server.Feed(std::span<char const>{small_client.TakeOutput()});
   REQUIRE(received.size() == 1);
   REQUIRE(received.at(0) == std::string(WITHIN_LIMIT_FILL, 'b'));
}
#endif

TEST_CASE(
  "A hardened listener's WebSocket stream enforces message and output limits",
  "[security][integration]"
) {
   SecurityOptions options{};
   options.port_ = 0;

   ServerConfig config{};
   auto const   policy = Secure(config, options);
   REQUIRE(config.limits_.ws_message_bytes_ == HardenedLimits().ws_message_bytes_);

   auto const server_owner = Server::Create(config);
   Server&    server       = *server_owner;
   server.OnRequest([](Server::Request const&) {
      return HttpResponse::Text(Status::OK, "alive");
   });
   server.OnUpgrade([](Server::Request const& request, std::shared_ptr<AsyncSocket> socket) {
      return ServeLimitedWebSocket(std::move(socket), request);
   });

   auto const        running = server.Run();
   ServerGuard const guard{server, running};
   auto const        port = server.Port();
   REQUIRE(port != 0);

   RawConnection ws{port};
   ws.Send(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   auto const handshake = ws.ReadUntil("\r\n\r\n");
   REQUIRE(handshake.starts_with("HTTP/1.1 101"));

   // First frame: the server reports its oversized write was rejected.
   constexpr std::size_t UNMASKED_TEXT_FRAME = 0x81;
   constexpr std::size_t MASK_HEADER_BYTES   = 2;
   auto const            control             = ws.ReadBytes(MASK_HEADER_BYTES);
   REQUIRE(control.size() == MASK_HEADER_BYTES);
   REQUIRE(static_cast<unsigned char>(control.at(0)) == UNMASKED_TEXT_FRAME);
   auto const control_length = static_cast<unsigned char>(control.at(1));
   REQUIRE(control_length == std::string_view{"OUT-REJECTED"}.size());
   auto const control_payload = ws.ReadBytes(control_length);
   REQUIRE(control_payload == "OUT-REJECTED");

   // A message inside the limit is echoed.
   ws.Send(MaskedTextFrame("ping"));
   auto const echo_head = ws.ReadBytes(MASK_HEADER_BYTES);
   REQUIRE(echo_head.size() == MASK_HEADER_BYTES);
   REQUIRE(static_cast<unsigned char>(echo_head.at(0)) == UNMASKED_TEXT_FRAME);
   REQUIRE(static_cast<unsigned char>(echo_head.at(1)) == 4);
   REQUIRE(ws.ReadBytes(4) == "ping");

   // One byte over the listener's ws_message_bytes_ closes the connection without an echo. The
   // server may reset the connection while this write is still in flight (the frame header alone
   // exceeds the limit, so it does not wait for the remaining megabyte), hence TrySend.
   auto const oversized = MaskedTextFrame(std::string(HardenedLimits().ws_message_bytes_ + 1, 'y'));
   static_cast<void>(ws.TrySend(oversized));
   auto const remainder = ws.ReadUntilClosed();
   REQUIRE(remainder.find("yyyy") == std::string::npos);
   // No payload byte is ever echoed: the only thing that may follow is a close frame (1009).
   REQUIRE(remainder.find("\x81") == std::string::npos);

   // The listener survives the hostile peer.
   RawConnection probe{port};
   auto const    alive =
     probe.Request("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(alive) == 200);
   REQUIRE(BodyOf(alive) == "alive");
}

namespace {

/** @brief Unique temporary directory removed when the guard goes out of scope. */
struct TempDirectory {
   std::filesystem::path path_{};
   explicit TempDirectory(std::string_view prefix) {
      auto const token = RandomTokenHex(8);
      path_ = std::filesystem::temp_directory_path() / (std::string{prefix} + "-" + token);
      std::filesystem::create_directories(path_);
   }
   TempDirectory(TempDirectory const&)            = delete;
   TempDirectory& operator=(TempDirectory const&) = delete;
   TempDirectory(TempDirectory&&)                 = delete;
   TempDirectory& operator=(TempDirectory&&)      = delete;
   ~TempDirectory() noexcept {
      std::error_code error{};
      try {
         std::filesystem::remove_all(path_, error);
      } catch (...) {
         static_cast<void>(0);  // Best effort cleanup: the test result must not depend on it.
      }
   }
};

std::string
ReadFile(std::string const& path) {
   std::ifstream file{path, std::ios::binary};
   return std::string{std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{}};
}

}  // namespace

TEST_CASE("RotatingLogSink rotates files and bounds their count", "[security]") {
   constexpr std::size_t LOG_MAX_BYTES    = 120;
   constexpr std::size_t LOG_MAX_FILES    = 2;
   constexpr int         LOG_LINE_COUNT   = 12;
   constexpr std::size_t LOG_LINE_PADDING = 30;
   TempDirectory const   directory{"vfrnav-log"};
   auto const            log_path = (directory.path_ / "access.log").string();

   RotatingLogSink sink{log_path, LOG_MAX_BYTES, LOG_MAX_FILES};
   REQUIRE(sink.Healthy());
   REQUIRE(sink.Path() == log_path);

   for (int i = 0; i < LOG_LINE_COUNT; ++i) {
      sink.Write("line-" + std::to_string(i) + "-" + std::string(LOG_LINE_PADDING, 'x'));
   }

   REQUIRE(sink.Healthy());
   REQUIRE(sink.Rotations() >= 1);
   REQUIRE(std::filesystem::exists(log_path));
   REQUIRE(std::filesystem::exists(log_path + ".1"));
   REQUIRE(std::filesystem::exists(log_path + ".2"));
   // At most `max_files_` rotated files are kept.
   REQUIRE_FALSE(std::filesystem::exists(log_path + ".3"));

   // The active file contains the most recent line.
   auto const active = ReadFile(log_path);
   REQUIRE(active.find("line-11-") != std::string::npos);
   REQUIRE(active.size() <= LOG_MAX_BYTES);

   // Rotation never splits a line: the oldest kept rotation holds earlier lines, while the oldest
   // lines were discarded once `max_files_` rotations piled up.
   auto const rotated = ReadFile(log_path + ".1") + ReadFile(log_path + ".2");
   REQUIRE(rotated.find("line-3-") != std::string::npos);
   REQUIRE(rotated.find("line-11-") == std::string::npos);
   REQUIRE(rotated.find("line-0-") == std::string::npos);
}

TEST_CASE("The policy writes access records to a rotating log file", "[security]") {
   constexpr std::size_t LOG_MAX_BYTES   = 256;
   constexpr std::size_t LOG_MAX_FILES   = 3;
   constexpr int         LOG_ENTRY_COUNT = 10;
   constexpr std::size_t LOG_ENTRY_BYTES = 100;
   TempDirectory const   directory{"vfrnav-access"};
   auto const            log_path = (directory.path_ / "logs" / "access.log").string();

   SecurityOptions options = ProxyOptions();
   options.log_file_       = log_path;
   options.log_max_bytes_  = LOG_MAX_BYTES;
   options.log_max_files_  = LOG_MAX_FILES;
   SecurityPolicy policy{options};

   auto const request = MakeRequest(
     Method::GET, "/ws?token=" + ProxySecret() + "&x=1", {{"X-JSProNet-Auth", ProxySecret()}}
   );

   for (int i = 0; i < LOG_ENTRY_COUNT; ++i) {
      policy.LogAccess(
        ExchangeResult{
          .status_     = Status::OK,
          .bytes_      = LOG_ENTRY_BYTES,
          .keep_alive_ = true,
          .peer_       = "127.0.0.1"
        },
        request,
        "127.0.0.1"
      );
   }

   auto const active = ReadFile(log_path);
   REQUIRE(active.find("\"event\":\"http_access\"") != std::string::npos);
   REQUIRE(active.find("\"target\":\"/ws?token=[redacted]&x=1\"") != std::string::npos);
   REQUIRE(active.find(ProxySecret()) == std::string::npos);
   REQUIRE(std::filesystem::exists(log_path + ".1"));
}

TEST_CASE("TLS reload and version policy", "[security]") {
   SECTION("ReloadTls delegates to the configured engine") {
      SecurityOptions options{};
      options.exposure_      = Exposure::DIRECT;
      options.allowed_hosts_ = {"vfrnav.example.com"};
      options.shared_secret_ = ProxySecret();
      options.port_          = TLS_PORT;
      auto const stub        = std::make_shared<StubTlsEngine>();
      options.tls_           = stub;

      SecurityPolicy policy{options};
      REQUIRE(policy.ReloadTls());
      REQUIRE(stub->Reloaded());

      // A local policy has no TLS engine to reload.
      SecurityPolicy local{SecurityOptions{}};
      REQUIRE_FALSE(local.ReloadTls());
   }

   SECTION("Schannel rejects an unsupported TLS version range") {
#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL
      SchannelServerConfig config{};
      config.pfx_file_     = "unused-in-this-test.pfx";
      config.min_protocol_ = "1.0";
      config.max_protocol_ = "1.2";
      REQUIRE_THROWS_AS(MakeSchannelTlsEngine(config), TransportError);

      config.min_protocol_ = "1.3";
      config.max_protocol_ = "1.2";
      REQUIRE_THROWS_AS(MakeSchannelTlsEngine(config), TransportError);
#endif
   }
}

TEST_CASE(
  "The in-flight concurrency budget answers 503 when saturated",
  "[security][integration]"
) {
   constexpr std::uint32_t IN_FLIGHT_RATE       = 50;
   constexpr int           SLOT_OCCUPY_WAIT_MS  = 80;
   constexpr int           SLOT_RELEASE_WAIT_MS = 50;
   SecurityOptions         options{};
   options.port_                = 0;
   options.request_burst_       = IN_FLIGHT_RATE;
   options.requests_per_second_ = IN_FLIGHT_RATE;

   ServerConfig config{};
   static_cast<void>(Secure(config, options));
   config.max_in_flight_requests_ = 1;

   auto const server_owner = Server::Create(config);
   Server&    server       = *server_owner;
   server.OnRequest([](Server::Request const&) {
      constexpr int HANDLER_DELAY_MS = 300;
      std::this_thread::sleep_for(std::chrono::milliseconds{HANDLER_DELAY_MS});
      return HttpResponse::Text(Status::OK, "slow");
   });

   auto const        running = server.Run();
   ServerGuard const guard{server, running};
   auto const        port = server.Port();
   REQUIRE(port != 0);

   // First request occupies the single in-flight slot while its handler sleeps.
   RawConnection first{port};
   first.Send("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   std::this_thread::sleep_for(std::chrono::milliseconds{SLOT_OCCUPY_WAIT_MS});

   // Second concurrent request is shed with 503 + Retry-After.
   RawConnection second{port};
   auto const    busy =
     second.Request("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(busy) == 503);
   REQUIRE(HeaderFromWire(busy, "Retry-After") == "1");

   // The first request still completes normally, proving the slot was not leaked.
   auto const slow = first.ReadResponse();
   REQUIRE(StatusCodeOf(slow) == 200);
   REQUIRE(BodyOf(slow) == "slow");

   // Once the handler returned, a new request is admitted again.
   std::this_thread::sleep_for(std::chrono::milliseconds{SLOT_RELEASE_WAIT_MS});
   RawConnection after{port};
   auto const ok = after.Request("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(ok) == 200);
   REQUIRE(BodyOf(ok) == "slow");
}

TEST_CASE("PROXY protocol v1 supplies the client address", "[security][integration]") {
   constexpr std::uint32_t PROXY_TEST_RATE = 100;
   SecurityOptions         options{};
   options.port_                = 0;
   options.request_burst_       = PROXY_TEST_RATE;
   options.requests_per_second_ = PROXY_TEST_RATE;

   ServerConfig config{};
   static_cast<void>(Secure(config, options));
   config.proxy_protocol_ = true;

   auto const server_owner = Server::Create(config);
   Server&    server       = *server_owner;
   server.OnRequest([](Server::Request const& request) {
      return HttpResponse::Text(Status::OK, std::string{request.Peer()});
   });

   auto const        running = server.Run();
   ServerGuard const guard{server, running};
   auto const        port = server.Port();
   REQUIRE(port != 0);

   RawConnection proxied{port};
   auto const    response = proxied.Request(
     "PROXY TCP4 203.0.113.7 127.0.0.1 12345 48578\r\n"
     "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(response) == 200);
   REQUIRE(BodyOf(response) == "203.0.113.7");

   // IPv6 source as well.
   RawConnection proxied_v6{port};
   auto const    response_v6 = proxied_v6.Request(
     "PROXY TCP6 2001:db8::1 ::1 12345 48578\r\n"
     "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(response_v6) == 200);
   REQUIRE(BodyOf(response_v6) == "2001:db8::1");

   // A connection that does not start with a valid PROXY header is refused.
   RawConnection invalid{port};
   auto const    refused =
     invalid.Request("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(refused) == 400);

   RawConnection invalid_port{port};
   auto const    refused_port = invalid_port.Request(
     "PROXY TCP4 203.0.113.7 127.0.0.1 notaport 48578\r\n"
     "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(refused_port) == 400);
}

TEST_CASE(
  "Throwing guard and response filter are contained on upgrades",
  "[security][integration]"
) {
   ServerConfig config{};
   config.port_                = 0;
   config.require_same_origin_ = false;
   config.allowed_hosts_       = {"localhost"};
   config.request_guard_ =
     [](HttpRequest const&, std::string_view, bool) -> std::optional<HttpResponse> {
      throw std::runtime_error{"guard boom"};
   };
   config.response_filter_ = [](HttpRequest const&, HttpResponse&, std::string_view) {
      throw std::runtime_error{"filter boom"};
   };

   auto server         = Server::Create(config);
   bool upgrade_called = false;
   server->OnUpgrade(
     [&upgrade_called](Server::Request const&, std::shared_ptr<AsyncSocket> socket) {
        upgrade_called = true;
        (void)socket;
        return Promise<void>{[]() -> Promise<void> {
           co_return;
        }};
     }
   );
   server->OnRequest([](Server::Request const&) {
      return HttpResponse::Text(Status::OK, "ok");
   });

   auto const        running = server->Run();
   ServerGuard const guard{*server, running};

   RawConnection connection{server->Port()};
   auto const    response = connection.Request(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: http://localhost\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
     "Sec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(response) == 500);
   REQUIRE_FALSE(upgrade_called);
}

namespace {

constexpr std::uint16_t LAN_PORT = 8081;
constexpr std::uint32_t LAN_RATE = 100;

SecurityOptions
LanOptions() {
   SecurityOptions options{};
   options.exposure_            = Exposure::LAN;
   options.allowed_hosts_       = {"192.168.1.42", "localhost", "[::1]"};
   options.port_                = LAN_PORT;
   options.log_access_          = false;
   options.requests_per_second_ = LAN_RATE;
   options.request_burst_       = LAN_RATE;
   return options;
}

}  // namespace

TEST_CASE(
  "The LAN profile discovers local hosts and keeps regular transport budgets",
  "[security]"
) {
   auto const hosts = LocalAllowedHosts();
   REQUIRE(std::ranges::find(hosts, "localhost") != hosts.end());
   REQUIRE(std::ranges::find(hosts, "127.0.0.1") != hosts.end());
   REQUIRE(std::ranges::find(hosts, "[::1]") != hosts.end());
   REQUIRE(std::ranges::is_sorted(hosts));
   REQUIRE(std::ranges::adjacent_find(hosts) == hosts.end());

   auto const addresses = LocalHostAddresses();
   REQUIRE(std::ranges::is_sorted(addresses));
   REQUIRE(std::ranges::adjacent_find(addresses) == addresses.end());
   for (auto const& address : addresses) {
      REQUIRE(std::ranges::all_of(address, [](char character) {
         return (character >= '0' && character <= '9') || character == '.';
      }));
      REQUIRE_FALSE(address.starts_with("127."));
      REQUIRE_FALSE(address.starts_with("169.254."));
      REQUIRE(std::ranges::find(hosts, address) != hosts.end());
   }

   auto const names = LocalHostNames();
   REQUIRE(std::ranges::is_sorted(names));
   REQUIRE(std::ranges::adjacent_find(names) == names.end());
   for (auto const& name : names) {
      REQUIRE_FALSE(name.empty());
      REQUIRE(name.front() != '.');
      REQUIRE_FALSE(name.ends_with('.'));
      REQUIRE(std::ranges::all_of(name, [](char character) {
         return (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9')
                || character == '-' || character == '.';
      }));
      REQUIRE(std::ranges::find(hosts, name) != hosts.end());
   }

   auto default_lan = LanOptions();
   default_lan.allowed_hosts_.clear();
   SecurityPolicy policy{default_lan};
   REQUIRE(policy.GetExposure() == Exposure::LAN);
   REQUIRE_FALSE(policy.RequiresSecret());
   REQUIRE_FALSE(policy.IsTls());
   REQUIRE(policy.Options().bind_address_ == "0.0.0.0");
   REQUIRE(policy.Options().allowed_hosts_ == hosts);
   REQUIRE(policy.AllowedOrigins().empty());

   SecurityPolicy explicit_policy{LanOptions()};
   REQUIRE(
     explicit_policy.Options().allowed_hosts_
     == std::vector<std::string>{"192.168.1.42", "localhost", "[::1]"}
   );

   auto custom             = LanOptions();
   custom.allowed_hosts_   = {"localhost", "192.0.2.10"};
   custom.allowed_origins_ = {"custom://client", "https://allowed.example"};
   custom.trusted_proxies_ = {"127.0.0.1"};
   custom.bind_address_    = "192.0.2.10";
   SecurityPolicy custom_policy{custom};
   REQUIRE(
     custom_policy.Options().allowed_hosts_ == std::vector<std::string>{"localhost", "192.0.2.10"}
   );
   REQUIRE(custom_policy.Options().bind_address_ == "192.0.2.10");
   REQUIRE(custom_policy.Options().trusted_proxies_.empty());
   REQUIRE(
     custom_policy.AllowedOrigins()
     == std::vector<std::string>{"custom://client", "https://allowed.example"}
   );

   auto loopback_v4          = LanOptions();
   loopback_v4.bind_address_ = "127.0.0.1";
   REQUIRE_THROWS_AS(SecurityPolicy{loopback_v4}, std::invalid_argument);
   auto loopback_v6          = LanOptions();
   loopback_v6.bind_address_ = "::1";
   REQUIRE_THROWS_AS(SecurityPolicy{loopback_v6}, std::invalid_argument);

   ServerConfig config{};
   auto const   secured = Secure(config, LanOptions());
   REQUIRE(config.port_ == LAN_PORT);
   REQUIRE(config.listen_address_ == "0.0.0.0");
   REQUIRE(config.allowed_hosts_ == explicit_policy.Options().allowed_hosts_);
   REQUIRE(config.allowed_origins_.empty());
   REQUIRE_FALSE(config.require_same_origin_);
#if JSPRONET_HAS_HTTP2
   REQUIRE_FALSE(config.http2_);
#endif
   REQUIRE(config.limits_.body_bytes_ == Limits::Default().body_bytes_);
   REQUIRE(config.timeouts_.header_ == Timeouts::Default().header_);
   REQUIRE(config.policy_.max_connections_ == ConnectionPolicy::Default().max_connections_);
   REQUIRE(static_cast<bool>(config.request_guard_));
   REQUIRE(static_cast<bool>(config.response_filter_));
   REQUIRE(static_cast<bool>(config.access_log_));
   REQUIRE(secured->GetExposure() == Exposure::LAN);

   ServerConfig strict_config{};
   auto         strict_lan               = LanOptions();
   strict_lan.allow_originless_upgrades_ = false;
   auto const strict_policy              = Secure(strict_config, strict_lan);
   REQUIRE_FALSE(strict_config.require_same_origin_);
   REQUIRE_FALSE(strict_policy->Options().allow_originless_upgrades_);
}

TEST_CASE("LAN profile allows same-origin browsers and restricts other upgrades", "[security]") {
   auto const     options = LanOptions();
   SecurityPolicy policy{options};
   auto const     port            = std::to_string(LAN_PORT);
   auto const     lan_host        = "192.168.1.42:" + port;
   auto const     local_host      = "localhost:" + port;
   auto const     remote          = std::string{"192.168.1.77"};
   auto const     loopback_origin = "http://localhost:3000";

   REQUIRE(policy.Authorize(MakeRequest(Method::GET, "/"), remote, false).allowed_);
   REQUIRE(policy.Authorize(MakeRequest(Method::GET, "/"), "127.0.0.1", false).allowed_);

   auto const same_origin =
     MakeRequest(Method::GET, "/", {{"Host", lan_host}, {"Origin", "http://" + lan_host}});
   auto const authorized = policy.Authorize(same_origin, remote, true);
   REQUIRE(authorized.allowed_);
   REQUIRE_FALSE(authorized.credential_presented_);

   for (auto const& [host, origin] : std::vector<std::pair<std::string, std::string>>{
          {"192.168.1.42", "http://192.168.1.42:80"},
          {"192.168.1.42:80", "http://192.168.1.42"},
          {"LOCALHOST:" + port, "http://LocalHost:" + port},
          {"[::1]:" + port, "http://[0:0:0:0:0:0:0:1]:" + port},
        }) {
      INFO(host << " / " << origin);
      REQUIRE(policy
                .Authorize(
                  MakeRequest(Method::GET, "/", {{"Host", host}, {"Origin", origin}}), remote, true
                )
                .allowed_);
   }

   std::vector<std::string> const refused_origins{
     "https://192.168.1.42:" + port,
     "http://192.168.1.42:9999",
     "http://192.168.1.43:" + port,
     "http://localhost:" + port,
     "http://127.0.0.1:" + port,
     "http://192.168.1.42.evil.example:" + port,
     "http://evil.example@192.168.1.42:" + port,
     "http://192.168.1.42:" + port + "/path",
     "custom://client",
     "null",
     "not-an-origin",
   };
   for (auto const& origin : refused_origins) {
      INFO(origin);
      auto const refused = policy.Authorize(
        MakeRequest(Method::GET, "/", {{"Host", lan_host}, {"Origin", origin}}), remote, true
      );
      REQUIRE_FALSE(refused.allowed_);
      REQUIRE(refused.status_ == Status::FORBIDDEN);
   }

   auto const remote_originless =
     policy.Authorize(MakeRequest(Method::GET, "/", {{"Host", lan_host}}), remote, true);
   REQUIRE_FALSE(remote_originless.allowed_);
   REQUIRE(remote_originless.status_ == Status::FORBIDDEN);

   auto const loopback_originless =
     policy.Authorize(MakeRequest(Method::GET, "/", {{"Host", local_host}}), "127.0.0.1", true);
   REQUIRE(loopback_originless.allowed_);

   for (auto const& loopback : {"127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"}) {
      INFO(loopback);
      REQUIRE(
        policy
          .Authorize(
            MakeRequest(Method::GET, "/", {{"Host", local_host}, {"Origin", loopback_origin}}),
            loopback,
            true
          )
          .allowed_
      );
   }

   auto const bad_credential = policy.Authorize(
     MakeRequest(Method::GET, "/", {{"Authorization", "Bearer wrong"}}), "127.0.0.1", true
   );
   REQUIRE_FALSE(bad_credential.allowed_);
   REQUIRE(bad_credential.status_ == Status::UNAUTHORIZED);

   // An accepted browser origin does not turn an invalid credential into an anonymous request.
   auto const bad_browser_credential = policy.Authorize(
     MakeRequest(
       Method::GET,
       "/",
       {{"Host", lan_host}, {"Origin", "http://" + lan_host}, {"Authorization", "Bearer wrong"}}
     ),
     remote,
     true
   );
   REQUIRE_FALSE(bad_browser_credential.allowed_);
   REQUIRE(bad_browser_credential.status_ == Status::UNAUTHORIZED);

   REQUIRE_FALSE(policy.OriginAllowed(MakeRequest(Method::GET, "/")));
   REQUIRE(policy.OriginAllowed(same_origin));
   REQUIRE_FALSE(policy.OriginAllowed(
     MakeRequest(Method::GET, "/", {{"Host", lan_host}, {"Origin", "https://evil.example"}})
   ));

   HttpResponse anonymous = HttpResponse::Text(Status::OK, "page");
   policy.Filter(MakeRequest(Method::GET, "/", {{"Host", lan_host}}), anonymous, remote);
   REQUIRE_FALSE(HeaderValue(anonymous, "Set-Cookie").has_value());
   REQUIRE(HeaderValue(anonymous, "X-Content-Type-Options") == "nosniff");

   // Explicit origins add to the LAN profile's same-origin rule; disabling that rule leaves only
   // the explicit list.
   auto custom             = options;
   custom.allowed_origins_ = {"custom://client"};
   SecurityPolicy custom_policy{custom};
   REQUIRE(custom_policy
             .Authorize(
               MakeRequest(Method::GET, "/", {{"Host", lan_host}, {"Origin", "custom://client"}}),
               "127.0.0.1",
               true
             )
             .allowed_);
   REQUIRE(custom_policy
             .Authorize(
               MakeRequest(Method::GET, "/", {{"Host", lan_host}, {"Origin", "custom://client"}}),
               remote,
               true
             )
             .allowed_);
   REQUIRE(custom_policy.Authorize(same_origin, remote, true).allowed_);

   // Loopback-only origins admit a local application's scheme without opening it to remote peers.
   auto local_origin               = options;
   local_origin.loopback_origins_  = {"local-app://client"};
   local_origin.allow_lan_origins_ = false;
   SecurityPolicy local_origin_policy{local_origin};
   auto const local_app_request = MakeRequest(Method::GET, "/", {{"Origin", "local-app://client"}});
   REQUIRE(local_origin_policy.Authorize(local_app_request, "127.0.0.1", true).allowed_);
   auto const remote_local_app = local_origin_policy.Authorize(local_app_request, remote, true);
   REQUIRE_FALSE(remote_local_app.allowed_);
   REQUIRE(remote_local_app.status_ == Status::FORBIDDEN);

   auto strict_origins               = custom;
   strict_origins.allow_lan_origins_ = false;
   SecurityPolicy strict_policy{strict_origins};
   REQUIRE(strict_policy
             .Authorize(
               MakeRequest(Method::GET, "/", {{"Host", lan_host}, {"Origin", "custom://client"}}),
               "127.0.0.1",
               true
             )
             .allowed_);
   REQUIRE_FALSE(strict_policy.Authorize(same_origin, remote, true).allowed_);
   REQUIRE_FALSE(
     strict_policy
       .Authorize(
         MakeRequest(Method::GET, "/", {{"Host", local_host}, {"Origin", loopback_origin}}),
         "127.0.0.1",
         true
       )
       .allowed_
   );

   auto no_originless                       = options;
   no_originless.allow_originless_upgrades_ = false;
   SecurityPolicy no_originless_policy{no_originless};
   REQUIRE_FALSE(
     no_originless_policy
       .Authorize(MakeRequest(Method::GET, "/", {{"Host", local_host}}), "127.0.0.1", true)
       .allowed_
   );
   REQUIRE(no_originless_policy.Authorize(same_origin, remote, true).allowed_);
}

TEST_CASE("Secure LAN listener serves browsers and loopback clients", "[security][integration]") {
   auto options             = LanOptions();
   options.port_            = 0;
   options.allowed_hosts_   = {"localhost", "127.0.0.1", "192.168.1.42"};
   options.allowed_origins_ = {"custom://client"};

   ServerConfig config{};
   auto const   policy = Secure(config, options);
   REQUIRE(config.listen_address_ == "0.0.0.0");
   REQUIRE_FALSE(config.require_same_origin_);

   auto const server_owner = Server::Create(config);
   Server&    server       = *server_owner;
   server.OnRequest([](Server::Request const&) {
      return HttpResponse::Text(Status::OK, "lan");
   });
   server.OnUpgrade([](Server::Request const&, std::shared_ptr<AsyncSocket> socket) {
      return ReplyAccepted(std::move(socket));
   });

   auto const        running = server.Run();
   ServerGuard const guard{server, running};
   auto const        port = server.Port();
   REQUIRE(port != 0);
   auto const host = "192.168.1.42:" + std::to_string(port);

   auto const post = [port](std::string const& request) {
      RawConnection connection{port};
      return connection.Request(request);
   };

   auto const page = post("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(page) == 200);
   REQUIRE(BodyOf(page) == "lan");
   REQUIRE_FALSE(HeaderFromWire(page, "Set-Cookie").has_value());
   REQUIRE(HeaderFromWire(page, "X-Content-Type-Options") == "nosniff");

   auto const wrong_host =
     post("GET / HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(wrong_host) != 200);
   REQUIRE(BodyOf(wrong_host) != "lan");

   auto const browser_upgrade = post(
     "GET / HTTP/1.1\r\nHost: " + host
     + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://" + host
     + "\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(browser_upgrade) == 200);
   REQUIRE(BodyOf(browser_upgrade) == "ACCEPTED");

   auto const hijack = post(
     "GET / HTTP/1.1\r\nHost: " + host
     + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: https://evil.example"
       "\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(hijack) == 403);
   REQUIRE(HeaderFromWire(hijack, "X-Content-Type-Options") == "nosniff");

   auto const app_upgrade = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: custom://client\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
     "Sec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(app_upgrade) == 200);
   REQUIRE(BodyOf(app_upgrade) == "ACCEPTED");

   auto const native_upgrade = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(native_upgrade) == 200);
   REQUIRE(BodyOf(native_upgrade) == "ACCEPTED");

   REQUIRE(policy->GetExposure() == Exposure::LAN);
   REQUIRE(policy->AllowedOrigins() == std::vector<std::string>{"custom://client"});
}
