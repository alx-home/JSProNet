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

std::string const PROXY_SECRET = "0123456789abcdef-proxy-secret";

SecurityOptions
ProxyOptions() {
   SecurityOptions options{
     .exposure_      = Exposure::REVERSE_PROXY,
     .allowed_hosts_ = {"vfrnav.example.com"},
     .shared_secret_ = PROXY_SECRET,
     .port_          = 8080,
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
        std::tolower(static_cast<unsigned char>(left[i]))
        != std::tolower(static_cast<unsigned char>(right[i]))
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

   return std::atoi(std::string{response.substr(space + 1, 3)}.c_str());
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
     socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<char const*>(&timeout), sizeof(timeout)
   );
#else
   timeval timeout{};
   timeout.tv_sec  = milliseconds / 1000;
   timeout.tv_usec = (milliseconds % 1000) * 1000;
   setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif
}

/** @brief Minimal blocking HTTP client for the loopback integration cases. */
class RawConnection {
public:
   explicit RawConnection(std::uint16_t port) {
      socket_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
      REQUIRE(SocketPlatform::Valid(socket_));
      SetSocketTimeout(socket_, 5000);

      sockaddr_in address{};
      address.sin_family      = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(port);

      REQUIRE(connect(socket_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
   }

   ~RawConnection() {
      if (SocketPlatform::Valid(socket_)) {
         SocketPlatform::Close(socket_);
      }
   }

   RawConnection(RawConnection const&)            = delete;
   RawConnection& operator=(RawConnection const&) = delete;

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

         std::array<char, 4096> chunk{};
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
      std::array<char, 4096> chunk{};
      auto const             count = recv(socket_, chunk.data(), static_cast<int>(chunk.size()), 0);
      if (count <= 0) {
         return false;
      }

      buffer_.append(chunk.data(), static_cast<std::size_t>(count));
      return true;
   }

   NativeSocket socket_{SocketPlatform::INVALID};
   std::string  buffer_{};
};

struct ServerGuard {
   Server&              server_;
   Promise<void> const& running_;
   ~ServerGuard() {
      server_.Stop();
      running_.WaitDone();
   }
};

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

   PeerKey ipv4{};
   ipv4.family_     = 4;
   ipv4.address_[0] = 127;
   ipv4.address_[3] = 1;
   REQUIRE(FormatPeerAddress(ipv4) == "127.0.0.1");

   PeerKey ipv6{};
   ipv6.family_      = 6;
   ipv6.address_[15] = 1;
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
   REQUIRE(std::string{ExposureName(Exposure::REVERSE_PROXY)} == "proxy");
   REQUIRE(std::string{ExposureName(Exposure::DIRECT)} == "direct");

   REQUIRE(ParseExposure("local") == Exposure::LOCAL);
   REQUIRE(ParseExposure("") == Exposure::LOCAL);
   REQUIRE(ParseExposure("proxy") == Exposure::REVERSE_PROXY);
   REQUIRE(ParseExposure("Reverse-Proxy") == Exposure::REVERSE_PROXY);
   REQUIRE(ParseExposure("DIRECT") == Exposure::DIRECT);
   REQUIRE_FALSE(ParseExposure("public").has_value());

   auto const limits = HardenedLimits();
   REQUIRE(limits.header_bytes_ == 8 * 1024);
   REQUIRE(limits.body_bytes_ == 64 * 1024);
   REQUIRE(limits.body_bytes_ < Limits::Default().body_bytes_);
   REQUIRE(limits.ws_message_bytes_ == 1024 * 1024);
   REQUIRE(limits.ws_message_bytes_ < Limits::Default().ws_message_bytes_);
   REQUIRE(limits.ws_output_bytes_ == 1024 * 1024);
   REQUIRE(limits.trailer_bytes_ == 4 * 1024);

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
   SecurityOptions options{};
   options.port_ = 48578;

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
   REQUIRE(policy.CheckSecret(PROXY_SECRET));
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
   missing_hosts.shared_secret_ = PROXY_SECRET;
   REQUIRE_THROWS_AS(SecurityPolicy{missing_hosts}, std::invalid_argument);

   SecurityOptions public_bind = ProxyOptions();
   public_bind.bind_address_   = "0.0.0.0";
   REQUIRE_THROWS_AS(SecurityPolicy{public_bind}, std::invalid_argument);
}

TEST_CASE("The Direct profile requires TLS and marks responses Secure", "[security]") {
   SecurityOptions options{};
   options.exposure_      = Exposure::DIRECT;
   options.allowed_hosts_ = {"vfrnav.example.com"};
   options.shared_secret_ = PROXY_SECRET;
   options.port_          = 8443;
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
        MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", PROXY_SECRET}}), "127.0.0.1", false
      );
      REQUIRE(header.allowed_);
      REQUIRE(header.credential_presented_);

      auto const bearer = policy.Authorize(
        MakeRequest(Method::GET, "/", {{"Authorization", "bearer " + PROXY_SECRET}}),
        "127.0.0.1",
        false
      );
      REQUIRE(bearer.allowed_);

      auto const bad_bearer = policy.Authorize(
        MakeRequest(Method::GET, "/", {{"Authorization", "Bearer nope"}}), "127.0.0.1", false
      );
      REQUIRE_FALSE(bad_bearer.allowed_);

      auto const query =
        policy.Authorize(MakeRequest(Method::GET, "/?token=" + PROXY_SECRET), "127.0.0.1", false);
      REQUIRE(query.allowed_);

      auto const foreign = policy.Authorize(
        MakeRequest(
          Method::GET, "/", {{"X-JSProNet-Auth", PROXY_SECRET}, {"Origin", "https://evil.example"}}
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
          {{"X-JSProNet-Auth", PROXY_SECRET}, {"Origin", "https://vfrnav.example.com"}}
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
   direct.shared_secret_ = PROXY_SECRET;
   direct.port_          = 8443;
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
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", PROXY_SECRET}}), authenticated, "127.0.0.1"
   );
   auto const cookie = HeaderValue(authenticated, "Set-Cookie");
   REQUIRE(cookie.has_value());
   REQUIRE(cookie->starts_with("jspronet_session="));
   REQUIRE(cookie->find("; HttpOnly") != std::string::npos);
   REQUIRE(cookie->find("; SameSite=Strict") != std::string::npos);
   REQUIRE(cookie->find("; Secure") == std::string::npos);

   // An anonymous refusal never mints a session.
   auto refused = HttpResponse::Text(Status::UNAUTHORIZED, "Unauthorized");
   policy.Filter(MakeRequest(Method::GET, "/"), refused, "127.0.0.1");
   REQUIRE_FALSE(HeaderValue(refused, "Set-Cookie").has_value());

   // Presenting the cookie avoids reissuing it.
   auto const session_id = CookieIdFrom(*cookie);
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
       .bytes_      = 123,
       .keep_alive_ = true,
       .peer_       = "127.0.0.1",
     },
     request,
     "127.0.0.1"
   );

   REQUIRE(lines.size() == 1);
   REQUIRE(lines[0].find("\"event\":\"http_access\"") != std::string::npos);
   REQUIRE(lines[0].find("\"method\":\"GET\"") != std::string::npos);
   REQUIRE(lines[0].find("\"target\":\"/ws?token=[redacted]&x=1\"") != std::string::npos);
   REQUIRE(lines[0].find("\"status\":200") != std::string::npos);
   REQUIRE(lines[0].find("\"bytes\":123") != std::string::npos);
   REQUIRE(lines[0].find("\"keep_alive\":true") != std::string::npos);
   REQUIRE(lines[0].find("\"client\":\"127.0.0.1\"") != std::string::npos);
   REQUIRE(lines[0].find("SUPER-SECRET-TOKEN") == std::string::npos);
   REQUIRE(lines[0].find("Bearer") == std::string::npos);
   REQUIRE(lines[0].find("abc") == std::string::npos);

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
   options.shared_secret_       = PROXY_SECRET;
   options.port_                = 8080;
   options.request_burst_       = 2;
   options.requests_per_second_ = 1;
   SecurityPolicy policy{options};

   auto const anonymous = policy.Guard(MakeRequest(Method::GET, "/"), "127.0.0.1", false);
   REQUIRE(anonymous.has_value());
   REQUIRE(anonymous->status_ == Status::UNAUTHORIZED);
   REQUIRE(HeaderValue(*anonymous, "WWW-Authenticate") == R"(Bearer realm="jspronet")");

   auto const allowed = policy.Guard(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", PROXY_SECRET}}), "127.0.0.1", false
   );
   REQUIRE_FALSE(allowed.has_value());

   // Burst of two exhausted: the third call is rate limited before authorization is checked.
   auto const limited = policy.Guard(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", PROXY_SECRET}}), "127.0.0.1", false
   );
   REQUIRE(limited.has_value());
   REQUIRE(limited->status_ == Status::TOO_MANY_REQUESTS);
   REQUIRE(HeaderValue(*limited, "Retry-After") == "1");

   // Another client still has its own bucket.
   auto const other_unauthorized =
     policy.Guard(MakeRequest(Method::GET, "/"), "198.51.100.9", false);
   REQUIRE(other_unauthorized.has_value());
   REQUIRE(other_unauthorized->status_ == Status::UNAUTHORIZED);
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
   REQUIRE(record->expires_ms_ > record->created_ms_);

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
   InMemorySessionStore store{3};
   REQUIRE(store.MaxEntries() == 3);

   REQUIRE(store.Insert("a", SessionRecord{.created_ms_ = 0, .expires_ms_ = 100}));
   REQUIRE_FALSE(store.Insert("a", SessionRecord{.created_ms_ = 0, .expires_ms_ = 100}));
   REQUIRE(store.Insert("b", SessionRecord{.created_ms_ = 0, .expires_ms_ = 200}));
   REQUIRE(store.Insert("c", SessionRecord{.created_ms_ = 0, .expires_ms_ = 300}));
   REQUIRE(store.Count() == 3);

   // Existing entries are updated in place.
   store.Update("b", SessionRecord{.created_ms_ = 0, .expires_ms_ = 250});
   REQUIRE(store.Find("b")->expires_ms_ == 250);

   // Purging at t=100 removes "a"; lowering the ceiling below the current count evicts the
   // soonest to expire ("b") first.
   store.PurgeExpired(100, 3);
   REQUIRE_FALSE(store.Find("a").has_value());
   REQUIRE(store.Insert("d", SessionRecord{.created_ms_ = 100, .expires_ms_ = 400}));
   store.PurgeExpired(100, 2);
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
   REQUIRE(policy.CheckSecret(PROXY_SECRET));

   auto const new_secret = std::string{"fedcba9876543210-new-secret"};
   policy.RotateSecret(new_secret);
   REQUIRE(policy.ActiveSecretCount() == 2);
   REQUIRE(policy.CheckSecret(new_secret));
   REQUIRE(policy.CheckSecret(PROXY_SECRET));
   REQUIRE(policy.GetStats().secrets_rotated_ == 1);

   // A second rotation drops the first previous secret.
   auto const third = std::string{"0123456789abcdef-third-secret"};
   policy.RotateSecret(third);
   REQUIRE(policy.ActiveSecretCount() == 2);
   REQUIRE(policy.CheckSecret(third));
   REQUIRE(policy.CheckSecret(new_secret));
   REQUIRE_FALSE(policy.CheckSecret(PROXY_SECRET));

   // Rotated secrets are accepted on both header and bearer paths.
   REQUIRE(policy.HasValidSecret(MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", third}})));
   REQUIRE(policy.HasValidSecret(
     MakeRequest(Method::GET, "/", {{"Authorization", "Bearer " + new_secret}})
   ));
   REQUIRE_FALSE(
     policy.HasValidSecret(MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", PROXY_SECRET}}))
   );

   // Too-short secrets are refused and leave the state untouched.
   REQUIRE_THROWS_AS(policy.RotateSecret("short"), std::invalid_argument);
   REQUIRE(policy.ActiveSecretCount() == 2);
   REQUIRE(policy.CheckSecret(third));
}

TEST_CASE("Bans and automatic banning block clients with 403", "[security]") {
   SecurityOptions options{};
   options.exposure_            = Exposure::REVERSE_PROXY;
   options.allowed_hosts_       = {"vfrnav.example.com"};
   options.shared_secret_       = PROXY_SECRET;
   options.port_                = 8080;
   options.request_burst_       = 100;
   options.requests_per_second_ = 100;
   options.auto_ban_threshold_  = 3;
   options.auto_ban_duration_   = std::chrono::seconds{60};
   options.auto_ban_window_     = std::chrono::seconds{60};
   SecurityPolicy policy{options};

   // Manual ban/unban.
   policy.Ban("198.51.100.5", std::chrono::seconds{30});
   REQUIRE(policy.IsBanned("198.51.100.5"));
   REQUIRE(policy.BannedCount() == 1);

   auto const banned = policy.Guard(MakeRequest(Method::GET, "/"), "198.51.100.5", false);
   REQUIRE(banned.has_value());
   REQUIRE(banned->status_ == Status::FORBIDDEN);
   REQUIRE(policy.GetStats().banned_refusals_ == 1);

   policy.Unban("198.51.100.5");
   REQUIRE_FALSE(policy.IsBanned("198.51.100.5"));
   auto const after_unban = policy.Guard(MakeRequest(Method::GET, "/"), "198.51.100.5", false);
   REQUIRE(after_unban.has_value());
   REQUIRE(after_unban->status_ == Status::UNAUTHORIZED);

   // Automatic ban after repeated authentication failures from one client.
   for (int i = 0; i < 3; ++i) {
      auto const refused = policy.Guard(MakeRequest(Method::GET, "/"), "203.0.113.20", false);
      REQUIRE(refused.has_value());
      REQUIRE(refused->status_ == Status::UNAUTHORIZED);
   }

   REQUIRE(policy.IsBanned("203.0.113.20"));
   auto const auto_banned = policy.Guard(MakeRequest(Method::GET, "/"), "203.0.113.20", false);
   REQUIRE(auto_banned.has_value());
   REQUIRE(auto_banned->status_ == Status::FORBIDDEN);

   // A different client is unaffected.
   auto const other = policy.Guard(MakeRequest(Method::GET, "/"), "203.0.113.21", false);
   REQUIRE(other.has_value());
   REQUIRE(other->status_ == Status::UNAUTHORIZED);

   // Stats reflect the decisions.
   auto const stats = policy.GetStats();
   REQUIRE(stats.auth_failures_ >= 4);
   REQUIRE(stats.banned_refusals_ >= 2);

   // Bans expire on the clock.
   auto const start = SecurityPolicy::Clock::now();
   policy.Ban("192.0.2.1", std::chrono::seconds{5});
   REQUIRE(policy.IsBanned("192.0.2.1", start));
   REQUIRE_FALSE(policy.IsBanned("192.0.2.1", start + std::chrono::seconds{10}));
}

TEST_CASE("Security options customise headers and session caps", "[security]") {
   SecurityOptions options{};
   options.exposure_                = Exposure::REVERSE_PROXY;
   options.allowed_hosts_           = {"vfrnav.example.com"};
   options.shared_secret_           = PROXY_SECRET;
   options.port_                    = 8080;
   options.content_security_policy_ = "default-src 'none'";
   options.session_absolute_ttl_    = std::chrono::seconds{60};
   options.session_ttl_             = std::chrono::seconds{50};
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
   direct.shared_secret_             = PROXY_SECRET;
   direct.port_                      = 8443;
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
         MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", PROXY_SECRET}}), "127.0.0.1", false
       )
       .allowed_
   );

   // From a direct peer (backend port exposed by misconfiguration): ignored even if it matches,
   // so a direct client cannot bypass bearer/query requirements with the proxy header.
   auto const direct_header = policy.Authorize(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", PROXY_SECRET}}), "203.0.113.50", false
   );
   REQUIRE_FALSE(direct_header.allowed_);
   REQUIRE(direct_header.status_ == Status::UNAUTHORIZED);

   // Bearer/query tokens still work from any peer (they are explicit client credentials).
   REQUIRE(policy
             .Authorize(
               MakeRequest(Method::GET, "/", {{"Authorization", "Bearer " + PROXY_SECRET}}),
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
   direct.shared_secret_ = PROXY_SECRET;
   direct.port_          = 8443;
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
   SecurityOptions options{};
   options.exposure_            = Exposure::REVERSE_PROXY;
   options.allowed_hosts_       = {"localhost"};
   options.shared_secret_       = PROXY_SECRET;
   options.port_                = 0;
   options.request_burst_       = 50;
   options.requests_per_second_ = 50;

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
   server.OnUpgrade([&observed_peer](
                      Server::Request const& request, std::shared_ptr<AsyncSocket> socket
                    ) {
      observed_peer = std::string{request.Peer()};
      auto body     = [socket]() -> Promise<void> {
         co_await socket->Write(
           std::string{"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nACCEPTED"}
         );
      };
      return Promise<void>{std::move(body)};
   });

   auto const        running = server.Run();
   ServerGuard const guard{.server_ = server, .running_ = running};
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
     "GET /?alive HTTP/1.1\r\nHost: localhost\r\nX-JSProNet-Auth: " + PROXY_SECRET
     + "\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(authorized) == 200);
   REQUIRE(BodyOf(authorized) == "hello /?alive");
   REQUIRE(HeaderFromWire(authorized, "X-Content-Type-Options") == "nosniff");
   auto const set_cookie = HeaderFromWire(authorized, "Set-Cookie");
   REQUIRE(set_cookie.has_value());
   auto const session_id = CookieIdFrom(*set_cookie);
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
     "GET /?alive HTTP/1.1\r\nHost: evil.example\r\nX-JSProNet-Auth: " + PROXY_SECRET
     + "\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(wrong_host) != 200);
   REQUIRE(BodyOf(wrong_host) != "hello /?alive");

   // 5. WebSocket upgrade with a foreign origin is refused before the handshake, secret or not.
   auto const hijack = post(
     "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Origin: https://evil.example\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
     "Sec-WebSocket-Version: 13\r\nX-JSProNet-Auth: "
     + PROXY_SECRET + "\r\n\r\n"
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
     + PROXY_SECRET + "\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(upgrade) == 200);
   REQUIRE(BodyOf(upgrade) == "ACCEPTED");

   // 8. Token bootstrap over HTTP is accepted and redacted from the access log.
   auto const bootstrap = post(
     "GET /?alive&token=" + PROXY_SECRET
     + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(bootstrap) == 200);
   REQUIRE(HeaderFromWire(bootstrap, "Set-Cookie").has_value());

   REQUIRE(access_lines.size() >= 4);
   bool saw_unauthorized = false;
   bool saw_forbidden    = false;
   for (auto const& line : access_lines) {
      INFO(line);
      REQUIRE(line.find(PROXY_SECRET) == std::string::npos);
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
      auto body = [socket]() -> Promise<void> {
         co_await socket->Write(
           std::string{"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nACCEPTED"}
         );
      };
      return Promise<void>{std::move(body)};
   });

   auto const        running = server.Run();
   ServerGuard const guard{.server_ = server, .running_ = running};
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
   REQUIRE(set_cookie->find("; HttpOnly") != std::string_view::npos);
   REQUIRE(set_cookie->find("; SameSite=Strict") != std::string_view::npos);
   auto const session_id = CookieIdFrom(*set_cookie);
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
   static constexpr std::array<std::uint8_t, 4> MASK{0x11, 0x22, 0x33, 0x44};
   std::string                                  frame{};
   frame.push_back(static_cast<char>(0x81));
   auto const size = payload.size();
   if (size <= 125) {
      frame.push_back(static_cast<char>(0x80u | size));
   } else if (size <= 0xffff) {
      frame.push_back(static_cast<char>(0x80u | 126u));
      frame.push_back(static_cast<char>((size >> 8) & 0xff));
      frame.push_back(static_cast<char>(size & 0xff));
   } else {
      frame.push_back(static_cast<char>(0x80u | 127u));
      for (int shift = 56; shift >= 0; shift -= 8) {
         frame.push_back(static_cast<char>((static_cast<std::uint64_t>(size) >> shift) & 0xff));
      }
   }

   frame.append(reinterpret_cast<char const*>(MASK.data()), MASK.size());
   for (std::size_t i = 0; i < size; ++i) {
      frame.push_back(static_cast<char>(static_cast<unsigned char>(payload[i]) ^ MASK[i % 4]));
   }

   return frame;
}

}  // namespace

TEST_CASE("WebSocketProtocol enforces a configured maximum message size", "[security]") {
   using Role = WebSocketProtocol::Role;

   // Exactly at the limit: accepted.
   WebSocketProtocol accepting{Role::SERVER, 64};
   auto const        exact    = MaskedTextFrame(std::string(64, 'a'));
   auto const        messages = accepting.Feed(std::span<char const>{exact});
   REQUIRE(messages.size() == 1);
   REQUIRE(messages[0] == std::string(64, 'a'));

   // One byte over the limit: the peer is told 1009 (message too big) and input stops.
   WebSocketProtocol rejecting{Role::SERVER, 64};
   auto const        over = MaskedTextFrame(std::string(65, 'a'));
   REQUIRE(rejecting.Feed(std::span<char const>{over}).empty());
   REQUIRE_FALSE(rejecting.WantsInput());
   auto const close = rejecting.TakeOutput();
   REQUIRE(close.size() >= 4);
   REQUIRE(static_cast<unsigned char>(close[0]) == 0x88);
   REQUIRE(static_cast<unsigned char>(close[2]) == 0x03);
   REQUIRE(static_cast<unsigned char>(close[3]) == 0xf1);

   // Zero falls back to the default 16 MiB ceiling rather than disabling the limit.
   WebSocketProtocol fallback{Role::SERVER, 0};
   REQUIRE(fallback.Feed(std::span<char const>{exact}).size() == 1);
}

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
TEST_CASE("permessage-deflate inflation is bounded by the message limit", "[security][deflate]") {
   using Role = WebSocketProtocol::Role;

   WebSocketDeflate const config{
     .enabled_                    = true,
     .client_no_context_takeover_ = true,
     .server_no_context_takeover_ = true,
   };

   // A small compressed frame that inflates far beyond the server's 256-byte ceiling.
   WebSocketProtocol client{Role::CLIENT};
   WebSocketProtocol server{Role::SERVER, 256};
   client.EnableDeflate(config);
   server.EnableDeflate(config);

   auto const payload = std::string(4096, 'a');
   client.QueueText(payload);
   auto const wire = client.TakeOutput();
   REQUIRE(wire.size() < 256);  // below the wire limit: only the inflated size trips it

   REQUIRE_THROWS_AS(server.Feed(std::span<char const>{wire}), std::runtime_error);

   // A payload within the limit still round-trips.
   WebSocketProtocol small_client{Role::CLIENT};
   WebSocketProtocol small_server{Role::SERVER, 256};
   small_client.EnableDeflate(config);
   small_server.EnableDeflate(config);
   small_client.QueueText(std::string(200, 'b'));
   auto const received = small_server.Feed(std::span<char const>{small_client.TakeOutput()});
   REQUIRE(received.size() == 1);
   REQUIRE(received[0] == std::string(200, 'b'));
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
      auto body = [request, socket]() -> Promise<void> {
         auto stream =
           co_await WebSocketStream::Accept(socket, request.Raw(), request.ConfiguredLimits());

         // Outgoing message above the listener limit is rejected, not queued.
         bool oversized_rejected = false;
         try {
            co_await stream->WriteText(
              std::string(request.ConfiguredLimits().ws_message_bytes_ + 1, 'x')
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
         }
      };
      return Promise<void>{std::move(body)};
   });

   auto const        running = server.Run();
   ServerGuard const guard{.server_ = server, .running_ = running};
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
   auto const control = ws.ReadBytes(2);
   REQUIRE(control.size() == 2);
   REQUIRE(static_cast<unsigned char>(control[0]) == 0x81);
   auto const control_length = static_cast<unsigned char>(control[1]);
   REQUIRE(control_length == std::string_view{"OUT-REJECTED"}.size());
   auto const control_payload = ws.ReadBytes(control_length);
   REQUIRE(control_payload == "OUT-REJECTED");

   // A message inside the limit is echoed.
   ws.Send(MaskedTextFrame("ping"));
   auto const echo_head = ws.ReadBytes(2);
   REQUIRE(echo_head.size() == 2);
   REQUIRE(static_cast<unsigned char>(echo_head[0]) == 0x81);
   REQUIRE(static_cast<unsigned char>(echo_head[1]) == 4);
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
   ~TempDirectory() {
      std::error_code error{};
      std::filesystem::remove_all(path_, error);
   }
};

std::string
ReadFile(std::string const& path) {
   std::ifstream file{path, std::ios::binary};
   return std::string{std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{}};
}

}  // namespace

TEST_CASE("RotatingLogSink rotates files and bounds their count", "[security]") {
   TempDirectory const directory{"vfrnav-log"};
   auto const          log_path = (directory.path_ / "access.log").string();

   RotatingLogSink sink{log_path, 120, 2};
   REQUIRE(sink.Healthy());
   REQUIRE(sink.Path() == log_path);

   for (int i = 0; i < 12; ++i) {
      sink.Write("line-" + std::to_string(i) + "-" + std::string(30, 'x'));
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
   REQUIRE(active.size() <= 120);

   // Rotation never splits a line: the oldest kept rotation holds earlier lines, while the oldest
   // lines were discarded once `max_files_` rotations piled up.
   auto const rotated = ReadFile(log_path + ".1") + ReadFile(log_path + ".2");
   REQUIRE(rotated.find("line-3-") != std::string::npos);
   REQUIRE(rotated.find("line-11-") == std::string::npos);
   REQUIRE(rotated.find("line-0-") == std::string::npos);
}

TEST_CASE("The policy writes access records to a rotating log file", "[security]") {
   TempDirectory const directory{"vfrnav-access"};
   auto const          log_path = (directory.path_ / "logs" / "access.log").string();

   SecurityOptions options = ProxyOptions();
   options.log_file_       = log_path;
   options.log_max_bytes_  = 256;
   options.log_max_files_  = 3;
   SecurityPolicy policy{options};

   auto const request = MakeRequest(
     Method::GET, "/ws?token=" + PROXY_SECRET + "&x=1", {{"X-JSProNet-Auth", PROXY_SECRET}}
   );

   for (int i = 0; i < 10; ++i) {
      policy.LogAccess(
        ExchangeResult{
          .status_ = Status::OK, .bytes_ = 100, .keep_alive_ = true, .peer_ = "127.0.0.1"
        },
        request,
        "127.0.0.1"
      );
   }

   auto const active = ReadFile(log_path);
   REQUIRE(active.find("\"event\":\"http_access\"") != std::string::npos);
   REQUIRE(active.find("\"target\":\"/ws?token=[redacted]&x=1\"") != std::string::npos);
   REQUIRE(active.find(PROXY_SECRET) == std::string::npos);
   REQUIRE(std::filesystem::exists(log_path + ".1"));
}

TEST_CASE("TLS reload and version policy", "[security]") {
   SECTION("ReloadTls delegates to the configured engine") {
      SecurityOptions options{};
      options.exposure_      = Exposure::DIRECT;
      options.allowed_hosts_ = {"vfrnav.example.com"};
      options.shared_secret_ = PROXY_SECRET;
      options.port_          = 8443;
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
   SecurityOptions options{};
   options.port_                = 0;
   options.request_burst_       = 50;
   options.requests_per_second_ = 50;

   ServerConfig config{};
   static_cast<void>(Secure(config, options));
   config.max_in_flight_requests_ = 1;

   auto const server_owner = Server::Create(config);
   Server&    server       = *server_owner;
   server.OnRequest([](Server::Request const&) {
      std::this_thread::sleep_for(std::chrono::milliseconds{300});
      return HttpResponse::Text(Status::OK, "slow");
   });

   auto const        running = server.Run();
   ServerGuard const guard{.server_ = server, .running_ = running};
   auto const        port = server.Port();
   REQUIRE(port != 0);

   // First request occupies the single in-flight slot while its handler sleeps.
   RawConnection first{port};
   first.Send("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   std::this_thread::sleep_for(std::chrono::milliseconds{80});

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
   std::this_thread::sleep_for(std::chrono::milliseconds{50});
   RawConnection after{port};
   auto const ok = after.Request("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(ok) == 200);
   REQUIRE(BodyOf(ok) == "slow");
}

TEST_CASE("PROXY protocol v1 supplies the client address", "[security][integration]") {
   SecurityOptions options{};
   options.port_                = 0;
   options.request_burst_       = 100;
   options.requests_per_second_ = 100;

   ServerConfig config{};
   static_cast<void>(Secure(config, options));
   config.proxy_protocol_ = true;

   auto const server_owner = Server::Create(config);
   Server&    server       = *server_owner;
   server.OnRequest([](Server::Request const& request) {
      return HttpResponse::Text(Status::OK, std::string{request.Peer()});
   });

   auto const        running = server.Run();
   ServerGuard const guard{.server_ = server, .running_ = running};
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
