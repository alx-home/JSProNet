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
 * @file SecurityCoverageTest.cpp
 * @brief Edge-case coverage for the security helpers, policy and supporting parsers.
 */

#include "../src/server/SecurityDetail.h"
#include "../src/server/ServerInternal.h"

#include <promise/Pool.h>

#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/server/Security.h>
#include <jspronet/server/Server.h>

#include <catch2/catch_test_macros.hpp>

#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace transport;
using namespace std::chrono_literals;

/** @brief Shared secret used by the coverage scenarios. */
std::string const&
CoverageSecret() {
   static std::string const SECRET = "0123456789abcdef-coverage-secret";
   return SECRET;
}

constexpr std::uint16_t        COVERAGE_PORT    = 8080;
constexpr std::uint8_t         IPV4_FAMILY      = 4;
constexpr std::uint8_t         IPV6_FAMILY      = 6;
constexpr std::uint8_t         UNKNOWN_FAMILY   = 9;
constexpr std::uint8_t         LOOPBACK_FIRST   = 127;
constexpr std::size_t          IPV6_LAST_OCTET  = 15;
constexpr std::uint32_t        SCOPED_ID        = 7;
constexpr std::int64_t         FAR_FUTURE_MS    = 4'000'000'000'000LL;
constexpr std::uint32_t        SMALL_RATE_LIMIT = 10;
constexpr std::chrono::seconds MINUTE_BAN{60};
constexpr int                  UNKNOWN_EXPOSURE = 99;
constexpr std::size_t          TOKEN_BYTES      = 8;

/** @brief Temporary directory removed on destruction. */
struct TempDirectory {
   std::filesystem::path path_{};
   explicit TempDirectory(std::string_view prefix) {
      path_ = std::filesystem::temp_directory_path()
              / (std::string{prefix} + "-" + RandomTokenHex(TOKEN_BYTES));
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

SecurityOptions
ProxyOptions() {
   SecurityOptions options{};
   options.exposure_      = Exposure::REVERSE_PROXY;
   options.allowed_hosts_ = {"vfrnav.example.com"};
   options.shared_secret_ = CoverageSecret();
   options.port_          = COVERAGE_PORT;
   return options;
}

std::optional<std::string>
HeaderValue(HttpResponse const& response, std::string_view name) {
   for (auto const& [field, value] : response.headers_) {
      if (field.size() == name.size()) {
         bool same = true;
         for (std::size_t i = 0; i < field.size(); ++i) {
            auto const lower = [](char c) {
               return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            };
            same = same && lower(field.at(i)) == lower(name.at(i));
         }

         if (same) {
            return value;
         }
      }
   }

   return std::nullopt;
}

/** @brief TLS engine reporting whether it is secured; never wraps a socket here. */
class FlagTlsEngine final : public ITlsEngine {
public:
   explicit FlagTlsEngine(bool secured)
      : secured_{secured} {}

   Promise<std::shared_ptr<ITransport>> Wrap(
     SocketReadiness& /*readiness*/,
     NativeSocket /*socket*/,
     Limits /*limits*/,
     Timeouts /*timeouts*/
   ) noexcept(false) override {
      return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
        ErrorCode::UNSUPPORTED, "FlagTlsEngine cannot wrap"
      );
   }

   [[nodiscard]] bool Secured() const noexcept override { return secured_; }
   bool               Reload() noexcept(false) override { return false; }

private:
   bool secured_{false};
};

/** @brief Session store whose methods can throw or refuse on demand. */
class ScriptedSessionStore final : public ISessionStore {
public:
   bool                         throw_insert_{false};
   bool                         throw_find_{false};
   bool                         throw_update_{false};
   bool                         throw_erase_{false};
   bool                         throw_clear_{false};
   bool                         throw_count_{false};
   bool                         throw_purge_{false};
   bool                         insert_result_{true};
   std::optional<SessionRecord> record_{std::nullopt};
   std::size_t                  count_{0};

   bool Insert(std::string_view /*id*/, SessionRecord const& /*record*/) override {
      if (throw_insert_) {
         throw std::runtime_error{"insert failed"};
      }
      return insert_result_;
   }

   [[nodiscard]] std::optional<SessionRecord> Find(std::string_view /*id*/) const override {
      if (throw_find_) {
         throw std::runtime_error{"find failed"};
      }
      return record_;
   }

   void Update(std::string_view /*id*/, SessionRecord const& record) override {
      if (throw_update_) {
         throw std::runtime_error{"update failed"};
      }
      record_ = record;
   }

   void Erase(std::string_view /*id*/) override {
      if (throw_erase_) {
         throw std::runtime_error{"erase failed"};
      }
      record_.reset();
   }

   void Clear() override {
      if (throw_clear_) {
         throw std::runtime_error{"clear failed"};
      }
      record_.reset();
   }

   [[nodiscard]] std::size_t Count() const override {
      if (throw_count_) {
         throw std::runtime_error{"count failed"};
      }
      return count_;
   }

   void PurgeExpired(std::int64_t /*now_ms*/, std::size_t /*max_entries*/) override {
      if (throw_purge_) {
         throw std::runtime_error{"purge failed"};
      }
   }
};

}  // namespace

TEST_CASE("Security text helpers cover malformed and edge inputs", "[security][coverage]") {
   using namespace transport::detail;

   REQUIRE(AsciiIEquals("Token", "tOKEN"));
   REQUIRE_FALSE(AsciiIEquals("Token", "tokens"));
   REQUIRE_FALSE(AsciiIEquals("Token", "tokeX"));

   REQUIRE(std::string{Trim("  value \t\r\n")} == "value");
   REQUIRE(Trim("").empty());
   REQUIRE(std::string{Trim("trailing   ")} == "trailing");

   REQUIRE(PercentDecoded("%41%61%30") == std::optional<std::string>{"Aa0"});
   REQUIRE(PercentDecoded("a+b%zz%4") == std::optional<std::string>{"a b%zz%4"});

   REQUIRE(QueryValue("/path?token=abc#frag", "token") == std::optional<std::string>{"abc"});
   REQUIRE(
     QueryValue("/path?other=1&%74oken=abc&x=2", "token") == std::optional<std::string>{"abc"}
   );
   REQUIRE(QueryValue("/path?token", "token") == std::optional<std::string>{""});
   REQUIRE_FALSE(QueryValue("/path", "token").has_value());
   REQUIRE_FALSE(QueryValue("/path?other=1&more=2", "token").has_value());

   {
      auto const request = MakeRequest(
        Method::GET,
        "/",
        {{"Cookie", "first=1 ; jspronet_session= xyz ; last=2"}, {"X-Other", "ignored"}}
      );
      REQUIRE(CookieValue(request, "jspronet_session") == std::optional<std::string>{"xyz"});
      REQUIRE(CookieValue(request, "last") == std::optional<std::string>{"2"});
      REQUIRE_FALSE(CookieValue(request, "missing").has_value());
      REQUIRE_FALSE(CookieValue(MakeRequest(Method::GET, "/"), "anything").has_value());
   }
   {
      auto const request = MakeRequest(Method::GET, "/", {{"Cookie", "novalue; foo=bar"}});
      REQUIRE_FALSE(CookieValue(request, "novalue").has_value());
      REQUIRE(CookieValue(request, "foo") == std::optional<std::string>{"bar"});
   }

   REQUIRE_FALSE(BearerToken(MakeRequest(Method::GET, "/")).has_value());
   REQUIRE_FALSE(
     BearerToken(MakeRequest(Method::GET, "/", {{"Authorization", "Basic abc"}})).has_value()
   );
   REQUIRE_FALSE(
     BearerToken(MakeRequest(Method::GET, "/", {{"Authorization", "Bearer"}})).has_value()
   );
   REQUIRE(BearerToken(MakeRequest(Method::GET, "/", {{"Authorization", "bearer   secret  "}}))
             .has_value());
   REQUIRE(
     std::string{
       BearerToken(MakeRequest(Method::GET, "/", {{"Authorization", "bearer   secret  "}}))
         .value_or(std::string_view{})
     }
     == "secret"
   );

   REQUIRE(IsLoopbackBind("127.0.0.1"));
   REQUIRE(IsLoopbackBind("::1"));
   REQUIRE_FALSE(IsLoopbackBind("0.0.0.0"));

   REQUIRE(IsLoopbackOrigin("http://localhost"));
   REQUIRE(IsLoopbackOrigin("https://127.0.0.1:8443"));
   REQUIRE(IsLoopbackOrigin("http://[::1]:3000/path"));
   REQUIRE_FALSE(IsLoopbackOrigin("http://[::1"));
   REQUIRE_FALSE(IsLoopbackOrigin("http://[::2]:80"));
   REQUIRE_FALSE(IsLoopbackOrigin("ftp://localhost"));
   REQUIRE_FALSE(IsLoopbackOrigin("localhost"));
   REQUIRE_FALSE(IsLoopbackOrigin("http://"));
   REQUIRE_FALSE(IsLoopbackOrigin("http://example.com"));
   REQUIRE_FALSE(IsLoopbackOrigin("http://localhost.evil.example/x"));

   REQUIRE(IsIpLiteral("1.2.3.4"));
   REQUIRE(IsIpLiteral("2001:db8::1"));
   REQUIRE_FALSE(IsIpLiteral(""));
   REQUIRE_FALSE(IsIpLiteral(std::string(65, '1')));
   REQUIRE_FALSE(IsIpLiteral("not-an-address"));
   REQUIRE_FALSE(IsIpLiteral("1.2.3.4:80"));

   REQUIRE(NormalizeClientAddress("1.2.3.4") == "1.2.3.4");
   REQUIRE(NormalizeClientAddress("::ffff:1.2.3.4") == "1.2.3.4");
   REQUIRE(NormalizeClientAddress("2001:db8::1") == "2001:db8::/64");
   REQUIRE(NormalizeClientAddress("not:an:address") == "not:an:address");

   REQUIRE(JsonEscape("line\n\"quoted\"\\\r\t\x01") == "line\\n\\\"quoted\\\"\\\\\\r\\t\\u0001");

   {
      auto const origins = DeriveOrigins({"", "example.com", "::1", "[2001:db8::1]"}, 8443, true);
      REQUIRE(origins.size() == 3);
      REQUIRE(origins.at(0) == "https://example.com:8443");
      REQUIRE(origins.at(1) == "https://[::1]:8443");
      REQUIRE(origins.at(2) == "https://[2001:db8::1]:8443");
      REQUIRE(DeriveOrigins({"example.com"}, 0, false).at(0) == "http://example.com");
   }

   REQUIRE(ValidHeaderName("X-Good_Name1"));
   REQUIRE_FALSE(ValidHeaderName(""));
   REQUIRE_FALSE(ValidHeaderName("bad name"));
   REQUIRE_FALSE(ValidHeaderName("bad:name"));
   REQUIRE(ValidTokenName("good.name_1"));
   REQUIRE_FALSE(ValidTokenName(""));
   REQUIRE_FALSE(ValidTokenName(std::string(65, 'a')));
   REQUIRE_FALSE(ValidTokenName("bad/name"));

   // ServerSupport helpers that are otherwise only reached through live sockets.
   REQUIRE(transport::detail::PeerGone(ErrorCode::TIMEOUT));
   REQUIRE(transport::detail::PeerGone(ErrorCode::CANCELLED));
   REQUIRE(transport::detail::PeerGone(ErrorCode::STOPPED));
   REQUIRE(transport::detail::PeerGone(ErrorCode::END_OF_STREAM));
   REQUIRE_FALSE(transport::detail::PeerGone(ErrorCode::INVALID_HANDLE));
   REQUIRE(transport::detail::HostOf(MakeRequest(Method::GET, "/")).empty());
   REQUIRE(
     std::string{
       transport::detail::HostOf(MakeRequest(Method::GET, "/", {{"Host", "example.com"}}))
     }
     == "example.com"
   );

   std::string source{};
   REQUIRE(transport::detail::ParseProxyProtocolV1("PROXY UNKNOWN", source));
   REQUIRE(source.empty());
   REQUIRE_FALSE(transport::detail::ParseProxyProtocolV1("GET / HTTP/1.1", source));
   REQUIRE_FALSE(
     transport::detail::ParseProxyProtocolV1("PROXY HTTP4 1.2.3.4 5.6.7.8 1 2", source)
   );
   REQUIRE_FALSE(transport::detail::ParseProxyProtocolV1("PROXY TCP4 1.2.3.4 5.6.7.8 1", source));
   REQUIRE_FALSE(
     transport::detail::ParseProxyProtocolV1("PROXY TCP4 1.2.3.4 5.6.7.8 1 abc", source)
   );
   REQUIRE_FALSE(
     transport::detail::ParseProxyProtocolV1("PROXY TCP4 1.2.3.4 5.6.7.8 123456 2", source)
   );
   REQUIRE_FALSE(transport::detail::ParseProxyProtocolV1("PROXY TCP4 bad 5.6.7.8 1 2", source));
   REQUIRE_FALSE(transport::detail::ParseProxyProtocolV1("PROXY TCP4 ::1 5.6.7.8 1 2", source));
   REQUIRE_FALSE(transport::detail::ParseProxyProtocolV1("PROXY TCP6 bad 2001:db8::2 1 2", source));
   REQUIRE(
     transport::detail::ParseProxyProtocolV1("PROXY TCP4 192.0.2.10 198.51.100.1 4242 443", source)
   );
   REQUIRE(source == "192.0.2.10");
   REQUIRE(transport::detail::ParseProxyProtocolV1("PROXY TCP6 2001:db8::1 ::1 4242 443", source));
   REQUIRE(source == "2001:db8::1");
}

TEST_CASE("Public security utilities handle degenerate inputs", "[security][coverage]") {
   REQUIRE(RandomTokenHex(0).empty());
   REQUIRE(ConstantTimeEquals("abc", "abc"));
   REQUIRE_FALSE(ConstantTimeEquals("abc", "abcd"));
   REQUIRE_FALSE(ConstantTimeEquals("abc", "abd"));

   PeerKey v4{};
   v4.family_  = IPV4_FAMILY;
   v4.address_ = {LOOPBACK_FIRST, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
   REQUIRE(FormatPeerAddress(v4) == "127.0.0.1");
   PeerKey scoped{};
   scoped.family_                      = IPV6_FAMILY;
   scoped.address_.at(IPV6_LAST_OCTET) = 1;
   scoped.scope_id_                    = SCOPED_ID;
   REQUIRE(FormatPeerAddress(scoped) == "::1%7");
   REQUIRE(FormatPeerAddress(PeerKey{}).empty());
   PeerKey unknown{};
   unknown.family_ = UNKNOWN_FAMILY;
   REQUIRE(FormatPeerAddress(unknown).empty());

   REQUIRE(std::string{ExposureName(Exposure::LOCAL)} == "local");
   REQUIRE(std::string{ExposureName(Exposure::REVERSE_PROXY)} == "proxy");
   REQUIRE(std::string{ExposureName(Exposure::DIRECT)} == "direct");
   // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): testing the unknown-value path.
   REQUIRE(std::string{ExposureName(static_cast<Exposure>(UNKNOWN_EXPOSURE))} == "local");

   REQUIRE(ParseExposure("  local ") == std::optional<Exposure>{Exposure::LOCAL});
   REQUIRE(ParseExposure("") == std::optional<Exposure>{Exposure::LOCAL});
   REQUIRE(ParseExposure("proxy") == std::optional<Exposure>{Exposure::REVERSE_PROXY});
   REQUIRE(ParseExposure("reverse-proxy") == std::optional<Exposure>{Exposure::REVERSE_PROXY});
   REQUIRE(ParseExposure("reverseproxy") == std::optional<Exposure>{Exposure::REVERSE_PROXY});
   REQUIRE(ParseExposure("direct") == std::optional<Exposure>{Exposure::DIRECT});
   REQUIRE_FALSE(ParseExposure("unknown").has_value());

   REQUIRE(RedactTarget("/plain").size() > 0);
   REQUIRE(RedactTarget("/plain") == "/plain");
   REQUIRE(RedactTarget("/x?%74oken=secret&other=1") == "/x?%74oken=[redacted]&other=1");
   REQUIRE(RedactTarget("/x?flag&empty=") == "/x?flag&empty=");
   REQUIRE(RedactTarget("/x?a=1&TOKEN=secret") == "/x?a=1&TOKEN=[redacted]");
}

TEST_CASE("SecurityOptions validation rejects misconfiguration", "[security][coverage]") {
   SecurityOptions local{};
   local.bind_address_ = "0.0.0.0";
   REQUIRE_THROWS_AS(SecurityPolicy{local}, std::invalid_argument);

   SecurityOptions bad_header{};
   bad_header.secret_header_ = "";
   REQUIRE_THROWS_AS(SecurityPolicy{bad_header}, std::invalid_argument);
   SecurityOptions bad_query{};
   bad_query.token_query_param_ = "bad query";
   REQUIRE_THROWS_AS(SecurityPolicy{bad_query}, std::invalid_argument);
   SecurityOptions bad_cookie{};
   bad_cookie.session_cookie_name_ = "";
   REQUIRE_THROWS_AS(SecurityPolicy{bad_cookie}, std::invalid_argument);

   SecurityOptions proxy_short = ProxyOptions();
   proxy_short.shared_secret_  = "short";
   REQUIRE_THROWS_AS(SecurityPolicy{proxy_short}, std::invalid_argument);
   SecurityOptions proxy_bind = ProxyOptions();
   proxy_bind.bind_address_   = "192.0.2.1";
   REQUIRE_THROWS_AS(SecurityPolicy{proxy_bind}, std::invalid_argument);
   SecurityOptions proxy_hosts = ProxyOptions();
   proxy_hosts.allowed_hosts_.clear();
   REQUIRE_THROWS_AS(SecurityPolicy{proxy_hosts}, std::invalid_argument);

   SecurityOptions direct_short{};
   direct_short.exposure_      = Exposure::DIRECT;
   direct_short.allowed_hosts_ = {"example.com"};
   direct_short.shared_secret_ = "short";
   direct_short.tls_           = std::make_shared<FlagTlsEngine>(true);
   REQUIRE_THROWS_AS(SecurityPolicy{direct_short}, std::invalid_argument);

   SecurityOptions direct_hosts{};
   direct_hosts.exposure_      = Exposure::DIRECT;
   direct_hosts.shared_secret_ = CoverageSecret();
   direct_hosts.tls_           = std::make_shared<FlagTlsEngine>(true);
   REQUIRE_THROWS_AS(SecurityPolicy{direct_hosts}, std::invalid_argument);

   SecurityOptions direct_tls{};
   direct_tls.exposure_        = Exposure::DIRECT;
   direct_tls.allowed_hosts_   = {"example.com"};
   direct_tls.shared_secret_   = CoverageSecret();
   direct_tls.trusted_proxies_ = {"127.0.0.1"};
   REQUIRE_THROWS_AS(SecurityPolicy{direct_tls}, std::invalid_argument);
   direct_tls.tls_ = std::make_shared<FlagTlsEngine>(false);
   REQUIRE_THROWS_AS(SecurityPolicy{direct_tls}, std::invalid_argument);

   direct_tls.tls_ = std::make_shared<FlagTlsEngine>(true);
   SecurityPolicy direct{direct_tls};
   REQUIRE(direct.Options().bind_address_ == "0.0.0.0");
   REQUIRE(direct.Options().trusted_proxies_.empty());
   REQUIRE(direct.IsTls());
   REQUIRE_FALSE(direct.ReloadTls());

   SecurityOptions proxy_local = ProxyOptions();
   proxy_local.bind_address_   = "::1";
   proxy_local.trusted_proxies_.clear();
   SecurityPolicy loopback_proxy{proxy_local};
   REQUIRE(loopback_proxy.Options().bind_address_ == "::1");
   REQUIRE(loopback_proxy.Options().trusted_proxies_.size() == 2);

   SecurityOptions local_defaults{};
   SecurityPolicy  local_policy{local_defaults};
   REQUIRE(local_policy.Options().bind_address_ == "127.0.0.1");
   REQUIRE(local_policy.Options().allowed_hosts_.size() == 2);

   // Numeric options are clamped to usable values.
   SecurityOptions clamped{};
   clamped.request_burst_          = 0;
   clamped.max_rate_limit_clients_ = 0;
   clamped.session_ttl_            = std::chrono::seconds{0};
   clamped.trusted_proxy_hops_     = 0;
   clamped.max_banned_clients_     = 0;
   clamped.allowed_origins_        = {"https://explicit.example"};
   SecurityPolicy clamped_policy{clamped};
   REQUIRE(clamped_policy.Options().request_burst_ == 1);
   REQUIRE(clamped_policy.Options().max_rate_limit_clients_ == 1);
   REQUIRE(clamped_policy.Options().session_ttl_ == std::chrono::seconds{12 * 60 * 60});
   REQUIRE(clamped_policy.Options().trusted_proxy_hops_ == 1);
   REQUIRE(clamped_policy.Options().max_banned_clients_ == 1);
   REQUIRE(clamped_policy.AllowedOrigins() == std::vector<std::string>{"https://explicit.example"});

   // Derived origins skip empty hosts and bracket IPv6 literals.
   SecurityOptions derived = ProxyOptions();
   derived.allowed_hosts_  = {"", "vfrnav.example.com", "::1"};
   SecurityPolicy derived_policy{derived};
   auto const&    origins = derived_policy.AllowedOrigins();
   REQUIRE(origins.size() == 4);
   REQUIRE(origins.at(0) == "https://vfrnav.example.com");
   REQUIRE(origins.at(1) == "https://[::1]");
   REQUIRE(origins.at(2) == "http://vfrnav.example.com");
   REQUIRE(origins.at(3) == "http://[::1]");
}

TEST_CASE("RotatingLogSink rotates, flushes and survives failures", "[security][coverage]") {
   REQUIRE_THROWS_AS(RotatingLogSink{""}, std::invalid_argument);

   constexpr std::size_t LOG_MAX_BYTES  = 20;
   constexpr std::size_t LOG_KEEP_FILES = 2;
   constexpr std::size_t NO_KEEP_MAX    = 10;
   constexpr std::size_t LINE_BYTES     = 15;

   {
      TempDirectory const dir{"jspronet-log"};
      auto const          path = dir.path_ / "access.log";
      RotatingLogSink     sink{path.string(), LOG_MAX_BYTES, LOG_KEEP_FILES};
      REQUIRE(sink.Healthy());
      REQUIRE(sink.Path() == path.string());
      REQUIRE(sink.Rotations() == 0);
      sink.Write(std::string(LINE_BYTES, 'a'));
      sink.Write(std::string(LINE_BYTES, 'b'));
      sink.Write(std::string(LINE_BYTES, 'c'));
      sink.Write(std::string(LINE_BYTES, 'd'));
      sink.Write(std::string(LINE_BYTES, 'e'));
      REQUIRE(sink.Rotations() >= 2);
      REQUIRE(std::filesystem::exists(path));
      REQUIRE(std::filesystem::exists(path.string() + ".1"));
      sink.Flush();
      REQUIRE(sink.Healthy());
   }

   {
      TempDirectory const dir{"jspronet-log-nokeep"};
      auto const          path = dir.path_ / "access.log";
      RotatingLogSink     sink{path.string(), NO_KEEP_MAX, 0};
      sink.Write(std::string(LINE_BYTES, 'x'));
      sink.Write(std::string(LINE_BYTES, 'y'));
      REQUIRE(sink.Rotations() == 1);
      REQUIRE(sink.Healthy());
   }

#ifndef _WIN32
   {
      TempDirectory         dir{"jspronet-log-fail"};
      auto const            path            = dir.path_ / "access.log";
      constexpr std::size_t SMALL_LOG_BYTES = 10;
      constexpr std::size_t LARGE_LOG_BYTES = 15;
      RotatingLogSink       sink{path.string(), SMALL_LOG_BYTES, 1};
      sink.Write(std::string(LARGE_LOG_BYTES, 'z'));
      std::error_code error{};
      std::filesystem::remove_all(dir.path_, error);
      sink.Write(std::string(LARGE_LOG_BYTES, 'q'));
      REQUIRE_FALSE(sink.Healthy());
      sink.Write("ignored");
      sink.Flush();
   }
#endif
}

TEST_CASE("Session store failures are contained by the policy", "[security][coverage]") {
   auto const store = std::make_shared<ScriptedSessionStore>();

   SecurityOptions options{};
   options.log_access_ = false;
   SecurityPolicy policy{options, store};

   store->throw_purge_ = true;
   auto const id       = policy.IssueSession();
   REQUIRE(id.size() == 64);

   store->insert_result_ = false;
   REQUIRE_THROWS_AS(policy.IssueSession(), std::runtime_error);

   store->throw_find_ = true;
   REQUIRE_FALSE(policy.ValidateSession(std::string(64, 'a')));
   store->throw_find_ = false;

   store->record_      = SessionRecord{.created_ms_ = 0, .expires_ms_ = 0};
   store->throw_erase_ = true;
   REQUIRE_FALSE(policy.ValidateSession(std::string(64, 'a')));

   store->record_       = SessionRecord{.created_ms_ = FAR_FUTURE_MS, .expires_ms_ = FAR_FUTURE_MS};
   store->throw_erase_  = false;
   store->throw_update_ = true;
   REQUIRE_FALSE(policy.ValidateSession(std::string(64, 'a')));

   store->throw_update_ = false;
   policy.RevokeSession("missing");
   store->throw_erase_ = true;
   policy.RevokeSession("missing");
   store->throw_clear_ = true;
   policy.RevokeAllSessions();
   store->throw_count_ = true;
   REQUIRE(policy.SessionCount() == 0);

   // A failing store during the response hook falls back to hardening without a request id.
   store->throw_count_   = false;
   store->throw_erase_   = false;
   store->throw_insert_  = true;
   HttpResponse response = HttpResponse::Text(Status::OK, "ok");
   policy.Filter(MakeRequest(Method::GET, "/"), response, "127.0.0.1");
   REQUIRE(
     HeaderValue(response, "X-Content-Type-Options") == std::optional<std::string>{"nosniff"}
   );
   REQUIRE_FALSE(HeaderValue(response, "X-Request-Id").has_value());
}

TEST_CASE("Guard, bans and hooks cover refusal variants", "[security][coverage]") {
   constexpr std::chrono::seconds AUTO_BAN_DURATION{30};
   constexpr std::chrono::seconds EMPTY_BAN_DURATION{10};
   constexpr std::chrono::seconds LONG_BAN{300};
   constexpr std::chrono::seconds SHORTEST_BAN{100};
   constexpr std::chrono::seconds MID_BAN{200};
   constexpr int                  BAN_CLOCK_WAIT_MS = 1100;
   SecurityOptions                options           = ProxyOptions();
   options.request_burst_                           = 1;
   options.requests_per_second_                     = 1;
   options.max_banned_clients_                      = 2;
   options.auto_ban_threshold_                      = 2;
   options.auto_ban_window_                         = std::chrono::seconds{0};
   options.auto_ban_duration_                       = AUTO_BAN_DURATION;
   SecurityPolicy policy{options};

   REQUIRE(policy.OriginAllowed(MakeRequest(Method::GET, "/")));

   // Empty peer address is never a trusted proxy.
   auto const untrusted = policy.Authorize(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", CoverageSecret()}}), "", false
   );
   REQUIRE_FALSE(untrusted.allowed_);

   policy.Ban("", EMPTY_BAN_DURATION);
   policy.Ban("nobody", 0s);
   REQUIRE(policy.BannedCount() == 0);

   // Ban list is capped by evicting the entry that expires first.
   policy.Ban("a", LONG_BAN);
   policy.Ban("b", SHORTEST_BAN);
   policy.Ban("c", MID_BAN);
   REQUIRE(policy.BannedCount() == 2);
   REQUIRE(policy.IsBanned("a"));
   REQUIRE_FALSE(policy.IsBanned("b"));
   REQUIRE(policy.IsBanned("c"));

   // An expired failure window is purged by the next ban; an expired ban by the one after.
   auto const bad = MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", "wrong-secret-value"}});
   static_cast<void>(policy.Authorize(bad, "198.51.100.50", false));
   policy.Ban("short", std::chrono::seconds{1});
   std::this_thread::sleep_for(std::chrono::milliseconds{BAN_CLOCK_WAIT_MS});
   policy.Ban("fresh", MINUTE_BAN);
   REQUIRE(policy.BannedCount() == 2);
   REQUIRE_FALSE(policy.IsBanned("short"));

   // Banned upgrade carries Connection: close.
   policy.Ban("198.51.100.7", MINUTE_BAN);
   auto const banned = policy.Guard(MakeRequest(Method::GET, "/"), "198.51.100.7", true);
   REQUIRE(banned.has_value());
   REQUIRE(banned.value_or(HttpResponse{}).status_ == Status::FORBIDDEN);
   REQUIRE(
     HeaderValue(banned.value_or(HttpResponse{}), "Connection")
     == std::optional<std::string>{"close"}
   );

   // Upgrade calls have their own bucket: exhausting it refuses the next upgrade with 429.
   REQUIRE(policy.CheckRate("127.0.0.9|upgrade").allowed_);
   auto const limited = policy.Guard(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", CoverageSecret()}}), "127.0.0.9", true
   );
   REQUIRE(limited.has_value());
   REQUIRE(limited.value_or(HttpResponse{}).status_ == Status::TOO_MANY_REQUESTS);
   REQUIRE(
     HeaderValue(limited.value_or(HttpResponse{}), "Connection")
     == std::optional<std::string>{"close"}
   );
   REQUIRE(HeaderValue(limited.value_or(HttpResponse{}), "Retry-After").has_value());

   // Non-positive rate disables throttling rather than refusing everything.
   SecurityOptions unthrottled{};
   unthrottled.requests_per_second_ = 0;
   unthrottled.log_access_          = false;
   SecurityPolicy unlimited{unthrottled};
   REQUIRE(unlimited.CheckRate("client").allowed_);

   auto       guard   = policy.MakeRequestGuard();
   auto       filter  = policy.MakeResponseFilter();
   auto const refused = guard(MakeRequest(Method::GET, "/"), "127.0.0.1", false);
   REQUIRE(refused.has_value());
   REQUIRE(refused.value_or(HttpResponse{}).status_ == Status::UNAUTHORIZED);
   HttpResponse response = HttpResponse::Text(Status::OK, "ok");
   filter(MakeRequest(Method::GET, "/"), response, "127.0.0.1");
   REQUIRE(
     HeaderValue(response, "X-Content-Type-Options") == std::optional<std::string>{"nosniff"}
   );
}

TEST_CASE("Access logging escapes unusual method and target characters", "[security][coverage]") {
   SecurityOptions options{};
   options.log_access_ = true;
   SecurityPolicy           policy{options};
   std::vector<std::string> lines{};
   policy.SetAccessLogSink([&lines](std::string_view line) {
      lines.emplace_back(line);
   });

   HttpRequest request{};
   request.method_     = Method::UNKNOWN;
   request.method_raw_ = "X\"\\\n\r\t\x01";
   request.target_     = "/bad\"\\\x02?token=secret";
   policy.LogAccess(ExchangeResult{.peer_ = "127.0.0.1"}, request, "");
   REQUIRE(lines.size() == 1);
   auto const& entry = lines.at(0);
   REQUIRE(entry.find("\\\"") != std::string::npos);
   REQUIRE(entry.find("\\u0001") != std::string::npos);
   REQUIRE(entry.find("\\u0002") != std::string::npos);
   REQUIRE(entry.find("secret") == std::string::npos);
   REQUIRE(entry.find("\"client\":\"127.0.0.1\"") != std::string::npos);
}

TEST_CASE("Security branches cover boundary conditions", "[security][coverage]") {
   using namespace transport::detail;

   REQUIRE(PercentDecoded("%6a%4A") == std::optional<std::string>{"jJ"});
   REQUIRE(PercentDecoded("%66%46") == std::optional<std::string>{"fF"});
   REQUIRE(QueryValue("/p?a=1&", "token") == std::nullopt);
   REQUIRE_FALSE(
     CookieValue(MakeRequest(Method::GET, "/", {{"Cookie", "foo=bar;"}}), "missing").has_value()
   );

   PeerKey unspecified_v6{};
   unspecified_v6.family_ = IPV6_FAMILY;
   REQUIRE(FormatPeerAddress(unspecified_v6) == "::");

   // Non-empty operator trust list is kept as configured.
   SecurityOptions trusted = ProxyOptions();
   trusted.allowed_hosts_.clear();
   trusted.allowed_hosts_   = {"vfrnav.example.com"};
   trusted.trusted_proxies_ = {"127.0.0.1"};
   SecurityPolicy trusted_policy{trusted};
   REQUIRE(trusted_policy.Options().trusted_proxies_ == std::vector<std::string>{"127.0.0.1"});

   SecurityPolicy proxy{ProxyOptions()};
   REQUIRE_FALSE(proxy.CheckSecret(""));
   REQUIRE_FALSE(proxy.CheckSecret("wrong"));
   REQUIRE_FALSE(proxy.HasValidSecret(MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", ""}})));
   REQUIRE_FALSE(
     proxy.HasValidSecret(MakeRequest(Method::GET, "/", {{"Authorization", "Bearer "}}))
   );
   REQUIRE_FALSE(proxy.HasValidSecret(MakeRequest(Method::GET, "/?token=")));
   REQUIRE_FALSE(
     proxy.HasValidSecret(MakeRequest(Method::GET, "/", {{"Cookie", "jspronet_session=invalid"}}))
   );
   REQUIRE(proxy.HasValidSecret(MakeRequest(Method::GET, "/?token=" + CoverageSecret())));

   auto const forwarded =
     MakeRequest(Method::GET, "/", {{"X-Forwarded-For", " , , 203.0.113.7 , "}});
   REQUIRE(proxy.ClientKey(forwarded, "127.0.0.1") == "203.0.113.7");
   auto const trailing_forwarded =
     MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7,"}});
   REQUIRE(proxy.ClientKey(trailing_forwarded, "127.0.0.1") == "203.0.113.7");
   auto const empty_header_forwarded = MakeRequest(Method::GET, "/", {{"X-Forwarded-For", ""}});
   REQUIRE(proxy.ClientKey(empty_header_forwarded, "127.0.0.1") == "127.0.0.1");
   auto const empty_forwarded = MakeRequest(Method::GET, "/", {{"X-Forwarded-For", " , , "}});
   REQUIRE(proxy.ClientKey(empty_forwarded, "127.0.0.1") == "127.0.0.1");
   REQUIRE(proxy.ClientKey(MakeRequest(Method::GET, "/"), "") == "unknown");

   SecurityOptions limited_clients         = ProxyOptions();
   limited_clients.request_burst_          = SMALL_RATE_LIMIT;
   limited_clients.requests_per_second_    = SMALL_RATE_LIMIT;
   limited_clients.max_rate_limit_clients_ = 2;
   SecurityPolicy rate_policy{limited_clients};
   auto const     base = SecurityPolicy::Clock::now();
   REQUIRE(rate_policy.CheckRate("first", base).allowed_);
   REQUIRE(rate_policy.CheckRate("second", base + 1s).allowed_);
   REQUIRE(rate_policy.CheckRate("third", base + 2s).allowed_);
   REQUIRE(rate_policy.CheckRate("fourth", base + 3s).allowed_);

   // Cookie issuance variants.
   SecurityOptions no_cookie        = ProxyOptions();
   no_cookie.issue_session_cookies_ = false;
   SecurityPolicy no_cookie_policy{no_cookie};
   HttpResponse   ok_response = HttpResponse::Text(Status::OK, "ok");
   no_cookie_policy.Filter(MakeRequest(Method::GET, "/"), ok_response, "127.0.0.1");
   REQUIRE_FALSE(HeaderValue(ok_response, "Set-Cookie").has_value());

   SecurityPolicy cookie_policy{ProxyOptions()};
   auto const     session_id  = cookie_policy.IssueSession();
   HttpResponse   with_cookie = HttpResponse::Text(Status::OK, "ok");
   cookie_policy.Filter(
     MakeRequest(Method::GET, "/", {{"Cookie", "jspronet_session=" + session_id}}),
     with_cookie,
     "127.0.0.1"
   );
   REQUIRE_FALSE(HeaderValue(with_cookie, "Set-Cookie").has_value());

   HttpResponse refused = HttpResponse::Text(Status::BAD_REQUEST, "bad");
   cookie_policy.Filter(MakeRequest(Method::GET, "/"), refused, "127.0.0.1");
   REQUIRE_FALSE(HeaderValue(refused, "Set-Cookie").has_value());

   // Local profile authorizes bootstrap cookies, header, bearer and query credentials.
   SecurityOptions local_options{};
   local_options.log_access_ = false;
   SecurityPolicy local{local_options};
   auto const     local_token = std::string{local.LocalToken()};
   REQUIRE(local.Authorize(MakeRequest(Method::GET, "/"), "127.0.0.1", true).allowed_);
   REQUIRE_FALSE(
     local
       .Authorize(MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", "wrong"}}), "127.0.0.1", true)
       .allowed_
   );
   REQUIRE(local
             .Authorize(
               MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", local_token}}), "127.0.0.1", true
             )
             .allowed_);
   REQUIRE(local.Authorize(MakeRequest(Method::GET, "/?token=" + local_token), "127.0.0.1", false)
             .allowed_);
   REQUIRE(local
             .Authorize(
               MakeRequest(
                 Method::GET,
                 "/",
                 {{"Authorization", "Bearer " + local_token}, {"Origin", "http://localhost:9999"}}
               ),
               "127.0.0.1",
               true
             )
             .allowed_);
   REQUIRE_FALSE(local.ClientKey(MakeRequest(Method::GET, "/", {{"Origin", ""}}), "").empty());

   SecurityOptions strict_origin            = local_options;
   strict_origin.allow_originless_upgrades_ = false;
   SecurityPolicy strict_policy{strict_origin};
   REQUIRE_FALSE(
     strict_policy.Authorize(MakeRequest(Method::GET, "/"), "127.0.0.1", true).allowed_
   );
   REQUIRE(strict_policy.OriginAllowed(
     MakeRequest(Method::GET, "/", {{"Origin", "http://localhost:3000"}})
   ));

   SecurityOptions explicit_origin  = local_options;
   explicit_origin.allowed_origins_ = {"http://localhost:1234"};
   SecurityPolicy explicit_policy{explicit_origin};
   REQUIRE_FALSE(explicit_policy.OriginAllowed(
     MakeRequest(Method::GET, "/", {{"Origin", "http://localhost:9999"}})
   ));
   REQUIRE(explicit_policy.OriginAllowed(
     MakeRequest(Method::GET, "/", {{"Origin", "http://localhost:1234"}})
   ));

   // Request identifiers: empty and oversized inbound values are replaced.
   REQUIRE(proxy.RequestId(MakeRequest(Method::GET, "/", {{"X-Request-Id", ""}})).size() == 32);
   REQUIRE(
     proxy.RequestId(MakeRequest(Method::GET, "/", {{"X-Request-Id", std::string(65, 'a')}})).size()
     == 32
   );
   REQUIRE(
     proxy.RequestId(MakeRequest(Method::GET, "/", {{"X-Request-Id", "AZaz09-_."}})) == "AZaz09-_."
   );

   // Custom CSP and empty HSTS override.
   SecurityOptions direct_options{};
   direct_options.exposure_                = Exposure::DIRECT;
   direct_options.allowed_hosts_           = {"example.com"};
   direct_options.shared_secret_           = CoverageSecret();
   direct_options.tls_                     = std::make_shared<FlagTlsEngine>(true);
   direct_options.content_security_policy_ = "default-src 'none'";
   direct_options.log_access_              = false;
   SecurityPolicy direct{direct_options};
   HttpResponse   hardened = HttpResponse::Text(Status::OK, "ok");
   direct.Harden(hardened, "request-1", false);
   REQUIRE(
     HeaderValue(hardened, "Content-Security-Policy")
     == std::optional<std::string>{"default-src 'none'"}
   );
   REQUIRE(
     HeaderValue(hardened, "Strict-Transport-Security")
     == std::optional<std::string>{"max-age=31536000; includeSubDomains"}
   );
   REQUIRE_FALSE(HeaderValue(hardened, "Cache-Control").has_value());

   SecurityOptions no_hsts = direct_options;
   no_hsts.strict_transport_security_.clear();
   SecurityPolicy no_hsts_policy{no_hsts};
   HttpResponse   plain = HttpResponse::Text(Status::OK, "ok");
   no_hsts_policy.Harden(plain, "", true);
   REQUIRE_FALSE(HeaderValue(plain, "Strict-Transport-Security").has_value());
   REQUIRE_FALSE(HeaderValue(plain, "X-Request-Id").has_value());
   REQUIRE(HeaderValue(plain, "Cache-Control") == std::optional<std::string>{"no-store"});

   // In-memory session store capacity and eviction.
   InMemorySessionStore minimal{0};
   REQUIRE(minimal.MaxEntries() == 1);
   InMemorySessionStore store{4};
   REQUIRE(store.Insert("a", SessionRecord{.expires_ms_ = 400}));
   REQUIRE(store.Insert("b", SessionRecord{.expires_ms_ = 100}));
   REQUIRE(store.Insert("c", SessionRecord{.expires_ms_ = 300}));
   REQUIRE(store.Insert("d", SessionRecord{.expires_ms_ = 200}));
   REQUIRE_FALSE(store.Insert("a", SessionRecord{.expires_ms_ = 500}));
   store.PurgeExpired(0, 1);
   REQUIRE(store.Count() == 1);
   REQUIRE(store.Find("a").has_value());
   constexpr std::int64_t UPDATED_EXPIRY_MS = 50;
   store.Update("a", SessionRecord{.expires_ms_ = UPDATED_EXPIRY_MS});
   REQUIRE(store.Find("a").has_value());
   store.Erase("a");
   REQUIRE(store.Count() == 0);
   store.Clear();
}

TEST_CASE("Security helpers cover remaining short-circuit branches", "[security][coverage]") {
   using namespace transport::detail;

   // Hex decoder boundary characters exercise each short-circuit arm.
   REQUIRE(PercentDecoded("%G%g%:%@%Z%/") == std::optional<std::string>{"%G%g%:%@%Z%/"});
   REQUIRE(PercentDecoded("%4z%z4%4A%6a") == std::optional<std::string>{"%4z%z4Jj"});

   REQUIRE(QueryValue("/p?x=1&token=abc&", "token") == std::optional<std::string>{"abc"});
   REQUIRE(QueryValue("/p?&&token=abc", "token") == std::optional<std::string>{"abc"});
   REQUIRE(QueryValue("/p?%74oken=abc", "token") == std::optional<std::string>{"abc"});

   for (auto const* name : {"A", "0", "-", "_", ".", "aB9-_."}) {
      REQUIRE(ValidTokenName(name));
   }

   {
      std::string source{};
      REQUIRE(
        transport::detail::ParseProxyProtocolV1(
          "PROXY TCP4  192.0.2.10   198.51.100.1 1 2 ", source
        )
      );
      REQUIRE(source == "192.0.2.10");
      REQUIRE_FALSE(
        transport::detail::ParseProxyProtocolV1("PROXY TCP4 192.0.2.10 198.51.100.1 12a 2", source)
      );
      REQUIRE_FALSE(
        transport::detail::ParseProxyProtocolV1("PROXY TCP4 192.0.2.10 198.51.100.1 1a 2", source)
      );
      REQUIRE(
        transport::detail::ParseProxyProtocolV1("PROXY TCP4 192.0.2.10 198.51.100.1 1 2", source)
      );
   }

   // Host validation helpers.
   {
      std::vector<std::string> none{};
      HttpRequest old_request = MakeRequest(Method::GET, "/", {{"Host", "example.com"}});
      old_request.major_      = 1;
      old_request.minor_      = 0;
      REQUIRE_NOTHROW(transport::detail::ValidateHost(old_request, none));
      HttpRequest no_host = MakeRequest(Method::GET, "/");
      no_host.major_      = 1;
      no_host.minor_      = 1;
      REQUIRE_THROWS_AS(transport::detail::ValidateHost(no_host, none), TransportError);
      HttpRequest ipv6_host =
        MakeRequest(Method::GET, "/", {{"Host", "[::1]:8080"}, {"Other", "x"}});
      ipv6_host.major_ = 1;
      ipv6_host.minor_ = 1;
      REQUIRE(transport::detail::HostPart("[::1]:8080") == "[::1]");
      REQUIRE(transport::detail::HostPart("[::1") == "");
      REQUIRE(transport::detail::HostPart("[::1]:8080") == "[::1]");
      REQUIRE_NOTHROW(transport::detail::ValidateHost(ipv6_host, {"[::1]"}));
      REQUIRE(std::string{transport::detail::HostOf(ipv6_host)} == "[::1]:8080");
      REQUIRE(transport::detail::HostOf(MakeRequest(Method::GET, "/")).empty());
      HttpRequest count_hosts = MakeRequest(
        Method::GET, "/", {{"Host", "a"}, {"Host", ""}, {"Origin", "http://localhost"}}
      );
      REQUIRE(transport::detail::CountHostHeaders(count_hosts) == 2);
      HttpRequest http11 = MakeRequest(Method::GET, "/", {{"Host", "a"}});
      http11.major_      = 1;
      http11.minor_      = 1;
      REQUIRE_FALSE(transport::detail::PreHttp11(http11));
      http11.major_ = 2;
      REQUIRE_FALSE(transport::detail::PreHttp11(http11));
   }

   // Redaction and origin parsing edge cases.
   REQUIRE(RedactTarget("/x?token=secret&") == "/x?token=[redacted]");
   REQUIRE(RedactTarget("/x?") == "/x?");

   SecurityOptions explicit_bind{};
   explicit_bind.exposure_      = Exposure::DIRECT;
   explicit_bind.bind_address_  = "0.0.0.0";
   explicit_bind.allowed_hosts_ = {"example.com"};
   explicit_bind.shared_secret_ = CoverageSecret();
   explicit_bind.tls_           = std::make_shared<FlagTlsEngine>(true);
   explicit_bind.log_access_    = false;
   SecurityPolicy explicit_policy{explicit_bind};
   REQUIRE(explicit_policy.Options().bind_address_ == "0.0.0.0");

   // Secure installs hooks and honours an explicit session store.
   {
      auto const   store = std::make_shared<ScriptedSessionStore>();
      ServerConfig config{};
      auto         policy = Secure(config, ProxyOptions(), store);
      REQUIRE(policy->Sessions() == store);
      REQUIRE(config.request_guard_ != nullptr);
      REQUIRE(config.response_filter_ != nullptr);
      REQUIRE(config.access_log_ != nullptr);
      REQUIRE(config.port_ == 8080);
   }

   // Wrong credentials of each kind are rejected without throwing.
   SecurityPolicy proxy{ProxyOptions()};
   REQUIRE_FALSE(proxy.HasValidSecret(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", std::string(CoverageSecret().size(), 'x')}})
   ));
   REQUIRE_FALSE(proxy.HasValidSecret(MakeRequest(
     Method::GET, "/", {{"Authorization", "Bearer " + std::string(CoverageSecret().size(), 'x')}}
   )));
   REQUIRE_FALSE(proxy.HasValidSecret(MakeRequest(Method::GET, "/?token=wrong-token-value")));
   REQUIRE_FALSE(proxy.HasValidSecret(
     MakeRequest(Method::GET, "/", {{"Cookie", "jspronet_session=" + std::string(64, 'b')}})
   ));

   // Local upgrade with wrong credential of each kind is refused.
   SecurityOptions local_options{};
   local_options.log_access_ = false;
   SecurityPolicy local{local_options};
   auto const     bad_requests = std::vector<HttpRequest>{
     MakeRequest(Method::GET, "/", {{"Authorization", "Bearer wrong-token-value"}}),
     MakeRequest(Method::GET, "/?token=wrong-token-value"),
     MakeRequest(Method::GET, "/", {{"Cookie", "jspronet_session=wrong"}}),
   };
   for (auto const& request : bad_requests) {
      REQUIRE_FALSE(local.Authorize(request, "127.0.0.1", true).allowed_);
   }
   // An empty Origin header is equivalent to an originless native client.
   REQUIRE(
     local.Authorize(MakeRequest(Method::GET, "/", {{"Origin", ""}}), "127.0.0.1", true).allowed_
   );
   // A browser origin on a local upgrade still needs a credential.
   REQUIRE_FALSE(
     local
       .Authorize(
         MakeRequest(Method::GET, "/", {{"Origin", "http://localhost:9999"}}), "127.0.0.1", true
       )
       .allowed_
   );
   REQUIRE(local.OriginAllowed(MakeRequest(Method::GET, "/", {{"Origin", ""}})));
   REQUIRE(
     local.OriginAllowed(MakeRequest(Method::GET, "/", {{"Origin", "https://evil.example"}}))
     == false
   );

   // Rate limiter evicts the least recently updated bucket.
   for (int variant = 0; variant < 4; ++variant) {
      SecurityOptions rate_options         = ProxyOptions();
      rate_options.request_burst_          = SMALL_RATE_LIMIT;
      rate_options.requests_per_second_    = SMALL_RATE_LIMIT;
      rate_options.max_rate_limit_clients_ = 2;
      SecurityPolicy rate{rate_options};
      auto const     base = SecurityPolicy::Clock::now();
      auto const     key1 = "k" + std::to_string(variant) + "-a";
      auto const     key2 = "k" + std::to_string(variant) + "-b";
      auto const     key3 = "k" + std::to_string(variant) + "-c";
      REQUIRE(rate.CheckRate(key1, base + std::chrono::seconds{variant % 3}).allowed_);
      REQUIRE(rate.CheckRate(key2, base + std::chrono::seconds{(variant + 1) % 3}).allowed_);
      REQUIRE(rate.CheckRate(key3, base + std::chrono::seconds{(variant + 2) % 3 + 2}).allowed_);
      REQUIRE(rate.CheckRate(key1, base + 5s).allowed_);
   }

   // A wider bucket set exercises eviction with all timestamp orderings.
   for (int variant = 0; variant < 4; ++variant) {
      constexpr int   WIDE_BUCKET_COUNT    = 5;
      SecurityOptions rate_options         = ProxyOptions();
      rate_options.request_burst_          = SMALL_RATE_LIMIT;
      rate_options.requests_per_second_    = SMALL_RATE_LIMIT;
      rate_options.max_rate_limit_clients_ = 4;
      SecurityPolicy rate{rate_options};
      auto const     base = SecurityPolicy::Clock::now();
      for (int index = 0; index < WIDE_BUCKET_COUNT; ++index) {
         auto const key  = "wide-" + std::to_string(variant) + "-" + std::to_string(index);
         auto const secs = std::chrono::seconds{(index + variant) % WIDE_BUCKET_COUNT};
         REQUIRE(rate.CheckRate(key, base + secs).allowed_);
      }
   }

   // Cookie issuance with an invalid cookie and with a proxy-injected secret.
   SecurityPolicy proxy_cookies{ProxyOptions()};
   HttpResponse   invalid_cookie_response = HttpResponse::Text(Status::OK, "ok");
   proxy_cookies.Filter(
     MakeRequest(Method::GET, "/", {{"Cookie", "jspronet_session=invalid"}}),
     invalid_cookie_response,
     "127.0.0.1"
   );
   REQUIRE_FALSE(HeaderValue(invalid_cookie_response, "Set-Cookie").has_value());

   HttpResponse secret_response = HttpResponse::Text(Status::OK, "ok");
   proxy_cookies.Filter(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", CoverageSecret()}}),
     secret_response,
     "127.0.0.1"
   );
   REQUIRE(HeaderValue(secret_response, "Set-Cookie").has_value());

   HttpResponse anonymous_response = HttpResponse::Text(Status::OK, "ok");
   proxy_cookies.Filter(MakeRequest(Method::GET, "/"), anonymous_response, "127.0.0.1");
   REQUIRE_FALSE(HeaderValue(anonymous_response, "Set-Cookie").has_value());

   // Ban eviction exercises replacing the oldest entry.
   constexpr int SHORT_BAN_SECONDS = 10;
   constexpr int LONG_BAN_BASE_S   = 100;
   for (int min_index = 0; min_index < 4; ++min_index) {
      SecurityOptions ban_options     = ProxyOptions();
      ban_options.max_banned_clients_ = 4;
      ban_options.log_access_         = false;
      SecurityPolicy evict{ban_options};
      for (int index = 0; index < 4; ++index) {
         auto const name = std::string{"client-"} + std::to_string(index);
         evict.Ban(
           name,
           std::chrono::seconds{index == min_index ? SHORT_BAN_SECONDS : LONG_BAN_BASE_S + index}
         );
      }
      evict.Ban("client-0", MINUTE_BAN);
      evict.Ban("client-overflow", MINUTE_BAN);
      REQUIRE(evict.BannedCount() == 4);
   }

   // Explicit local authorities suppress the default host list.
   SecurityOptions local_hosts{};
   local_hosts.allowed_hosts_ = {"localhost"};
   local_hosts.bind_address_  = "127.0.0.1";
   local_hosts.log_access_    = false;
   SecurityPolicy local_hosts_policy{local_hosts};
   REQUIRE(local_hosts_policy.Options().allowed_hosts_ == std::vector<std::string>{"localhost"});

   // An unknown profile value falls through option preparation without derived origins.
   SecurityOptions unknown_profile{};
   // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): testing the unknown-value path.
   unknown_profile.exposure_   = static_cast<Exposure>(UNKNOWN_EXPOSURE);
   unknown_profile.log_access_ = false;
   SecurityPolicy unknown_profile_policy{unknown_profile};
   REQUIRE(unknown_profile_policy.AllowedOrigins().empty());
   REQUIRE(unknown_profile_policy.Options().bind_address_.empty());

   // Direct profile ignores forwarded headers and normalizes direct peers.
   SecurityOptions direct_key = explicit_bind;
   direct_key.log_access_     = false;
   SecurityPolicy direct_key_policy{direct_key};
   auto const     forwarded_header =
     MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7"}});
   REQUIRE(direct_key_policy.ClientKey(forwarded_header, "198.51.100.1") == "198.51.100.1");
   REQUIRE(direct_key_policy.ClientKey(forwarded_header, "") == "unknown");

   // Local profile with a configured trust list still ignores forwarded headers.
   SecurityOptions local_trusted  = local_options;
   local_trusted.trusted_proxies_ = {"127.0.0.1"};
   SecurityPolicy local_trusted_policy{local_trusted};
   REQUIRE(local_trusted_policy.ClientKey(forwarded_header, "127.0.0.1") == "127.0.0.1");

   // HostPart, PreHttp11 and WrittenSlice helpers cover degenerate inputs.
   REQUIRE(transport::detail::HostPart("") == "");
   REQUIRE(transport::detail::HostPart("example.com:80") == "example.com");
   REQUIRE(transport::detail::HostPart("Example.COM") == "example.com");
   REQUIRE(transport::detail::PreHttp11(MakeRequest(Method::GET, "/")));
   HttpRequest http11_request = MakeRequest(Method::GET, "/");
   http11_request.major_      = 1;
   http11_request.minor_      = 2;
   REQUIRE_FALSE(transport::detail::PreHttp11(http11_request));
   HttpRequest host_later =
     MakeRequest(Method::GET, "/", {{"Other", "x"}, {"Host", "example.com"}});
   REQUIRE(std::string{transport::detail::HostOf(host_later)} == "example.com");
   REQUIRE(std::string{transport::detail::WrittenSlice("no-separator", true)} == "no-separator");
   REQUIRE(
     std::string{transport::detail::WrittenSlice("HTTP/1.1 200 OK\r\n\r\nbody", true)}
     == "HTTP/1.1 200 OK\r\n\r\n"
   );
   REQUIRE(
     std::string{transport::detail::WrittenSlice("HTTP/1.1 200 OK\r\n\r\nbody", false)}
     == "HTTP/1.1 200 OK\r\n\r\nbody"
   );

   // Proxy client key normalizes IPv6 peers and trusts loopback forwarded chains.
   SecurityPolicy proxy_key_policy{ProxyOptions()};
   REQUIRE(
     proxy_key_policy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7"}}), "::1"
     )
     == "203.0.113.7"
   );
   REQUIRE(proxy_key_policy.ClientKey(MakeRequest(Method::GET, "/"), "::1") == "::1");
   REQUIRE(
     proxy_key_policy.ClientKey(
       MakeRequest(Method::GET, "/", {{"X-Forwarded-For", "203.0.113.7"}}), "203.0.113.9"
     )
     == "203.0.113.9"
   );

   // Session absolute and sliding expiry variants.
   {
      auto const      store = std::make_shared<ScriptedSessionStore>();
      SecurityOptions session_options{};
      session_options.log_access_ = false;
      SecurityPolicy session_policy{session_options, store};
      auto const     id = std::string(64, 'c');

      store->record_ = SessionRecord{.created_ms_ = 0, .expires_ms_ = FAR_FUTURE_MS};
      REQUIRE_FALSE(session_policy.ValidateSession(id, SecurityPolicy::Clock::now()));

      session_options.session_absolute_ttl_ = std::chrono::seconds{0};
      SecurityPolicy sliding_policy{session_options, store};
      store->record_ = SessionRecord{.created_ms_ = 0, .expires_ms_ = FAR_FUTURE_MS};
      REQUIRE(sliding_policy.ValidateSession(id, SecurityPolicy::Clock::now()));

      store->record_ = SessionRecord{.created_ms_ = FAR_FUTURE_MS, .expires_ms_ = FAR_FUTURE_MS};
      REQUIRE(sliding_policy.ValidateSession(id, SecurityPolicy::Clock::now()));
   }

   // Origin checks with absent, empty and explicit origins.
   SecurityOptions origin_options            = ProxyOptions();
   origin_options.allow_originless_upgrades_ = false;
   SecurityPolicy origin_policy{origin_options};
   REQUIRE_FALSE(origin_policy.OriginAllowed(MakeRequest(Method::GET, "/")));
   REQUIRE_FALSE(origin_policy.OriginAllowed(MakeRequest(Method::GET, "/", {{"Origin", ""}})));
   REQUIRE(origin_policy.OriginAllowed(
     MakeRequest(Method::GET, "/", {{"Origin", "https://vfrnav.example.com"}})
   ));
   REQUIRE_FALSE(origin_policy.OriginAllowed(
     MakeRequest(Method::GET, "/", {{"Origin", "https://other.example.com"}})
   ));
   SecurityOptions origin_open            = ProxyOptions();
   origin_open.allow_originless_upgrades_ = true;
   SecurityPolicy origin_open_policy{origin_open};
   REQUIRE(origin_open_policy.OriginAllowed(MakeRequest(Method::GET, "/")));

   // Filter minting decisions on the proxy profile.
   SecurityPolicy filter_policy{ProxyOptions()};
   HttpResponse   non_ok_response = HttpResponse::Text(Status::FORBIDDEN, "nope");
   filter_policy.Filter(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", CoverageSecret()}}),
     non_ok_response,
     "127.0.0.1"
   );
   REQUIRE_FALSE(HeaderValue(non_ok_response, "Set-Cookie").has_value());

   HttpResponse reissue = HttpResponse::Text(Status::OK, "ok");
   filter_policy.Filter(
     MakeRequest(
       Method::GET,
       "/",
       {{"X-JSProNet-Auth", CoverageSecret()}, {"Cookie", "jspronet_session=invalid"}}
     ),
     reissue,
     "127.0.0.1"
   );
   REQUIRE(HeaderValue(reissue, "Set-Cookie").has_value());

   // Direct profile also issues a cookie when the request carried the shared secret.
   SecurityOptions direct_filter = explicit_bind;
   direct_filter.log_access_     = false;
   SecurityPolicy direct_filter_policy{direct_filter};
   HttpResponse   direct_with_secret = HttpResponse::Text(Status::OK, "ok");
   direct_filter_policy.Filter(
     MakeRequest(Method::GET, "/", {{"X-JSProNet-Auth", CoverageSecret()}}),
     direct_with_secret,
     "198.51.100.1"
   );
   REQUIRE(HeaderValue(direct_with_secret, "Set-Cookie").has_value());
   HttpResponse direct_anonymous = HttpResponse::Text(Status::OK, "ok");
   direct_filter_policy.Filter(MakeRequest(Method::GET, "/"), direct_anonymous, "198.51.100.1");
   REQUIRE_FALSE(HeaderValue(direct_anonymous, "Set-Cookie").has_value());
}

TEST_CASE("LAN authority helpers handle malformed and normalized values", "[security][coverage]") {
   using namespace transport::detail;

   REQUIRE(IsLoopbackPeer("127.0.0.1"));
   REQUIRE(IsLoopbackPeer("127.255.255.254"));
   REQUIRE_FALSE(IsLoopbackPeer(""));
   REQUIRE_FALSE(IsLoopbackPeer("192.0.2.1"));
   REQUIRE_FALSE(IsLoopbackPeer("not-an-address"));
   REQUIRE_FALSE(IsLoopbackPeer(std::string(65, '1')));

   auto addresses = std::vector<std::string>{};
   AppendLanAddress(addresses, "192.168.1.42");
   AppendLanAddress(addresses, "10.0.0.5");
   AppendLanAddress(addresses, "172.16.0.1");
   AppendLanAddress(addresses, "not-an-address");
   AppendLanAddress(addresses, "2001:db8::1");
   AppendLanAddress(addresses, "169.254.10.20");
   AppendLanAddress(addresses, "127.0.0.1");
   AppendLanAddress(addresses, "0.0.0.0");
   AppendLanAddress(addresses, "224.0.0.1");
   REQUIRE(addresses == std::vector<std::string>{"192.168.1.42", "10.0.0.5", "172.16.0.1"});
   auto names = std::vector<std::string>{};
   AppendLanHostName(names, "Example.COM");
   AppendLanHostName(names, "bad/host");
   AppendLanHostName(names, "");
   REQUIRE(names == std::vector<std::string>{"example.com"});

   auto originless      = SecurityOptions{};
   originless.exposure_ = Exposure::LOCAL;
   REQUIRE(AllowsOriginlessUpgrade(originless, "127.0.0.1"));
   originless.allow_originless_upgrades_ = false;
   REQUIRE_FALSE(AllowsOriginlessUpgrade(originless, "127.0.0.1"));
   originless.exposure_                  = Exposure::LAN;
   originless.allow_originless_upgrades_ = true;
   REQUIRE(AllowsOriginlessUpgrade(originless, "127.0.0.1"));
   REQUIRE(AllowsOriginlessUpgrade(originless, "::1"));
   REQUIRE_FALSE(AllowsOriginlessUpgrade(originless, "198.51.100.1"));
   originless.allow_originless_upgrades_ = false;
   REQUIRE_FALSE(AllowsOriginlessUpgrade(originless, "127.0.0.1"));

   REQUIRE(IsLoopbackPeerText(" \t127.0.0.1 "));
   REQUIRE(IsLoopbackPeerText("::1"));
   REQUIRE(IsLoopbackPeerText("0:0:0:0:0:0:0:1"));
   REQUIRE(IsLoopbackPeerText("::1%7"));
   REQUIRE(IsLoopbackPeerText("::ffff:127.0.0.1"));
   REQUIRE(IsLoopbackPeerText("0:0:0:0:0:ffff:7f00:1"));
   REQUIRE_FALSE(IsLoopbackPeerText(""));
   REQUIRE_FALSE(IsLoopbackPeerText("   "));
   REQUIRE_FALSE(IsLoopbackPeerText("%7"));
   REQUIRE_FALSE(IsLoopbackPeerText(std::string(65, '1')));
   REQUIRE_FALSE(IsLoopbackPeerText("::ffff:192.0.2.1"));
   REQUIRE_FALSE(IsLoopbackPeerText("::ffff:0a00:0001"));
   REQUIRE_FALSE(IsLoopbackPeerText("2001:db8::1"));
   REQUIRE_FALSE(IsLoopbackPeerText("2001:db8:0:0:0:0:0:1"));
   REQUIRE_FALSE(IsLoopbackPeerText("not-an-address"));

   REQUIRE(NormalizeHostName("  Example.COM... ") == "example.com");
   REQUIRE(NormalizeHostName("...").empty());
   REQUIRE(NormalizeHostName("").empty());
   std::vector<std::string> const invalid_hosts{
     "bad host",
     "bad/host",
     "bad\\host",
     "bad@host",
     "bad?host",
     "bad#host",
     "bad[host]",
     "bad:host",
     std::string(1, '\x7f'),
   };
   for (auto const& invalid : invalid_hosts) {
      INFO(invalid);
      REQUIRE(NormalizeHostName(invalid).empty());
   }

   REQUIRE(NormalizeAddress(" 192.0.2.10 ") == "192.0.2.10");
   REQUIRE(NormalizeAddress("192.168.1.1") == "192.168.1.1");
   REQUIRE(NormalizeAddress("0:0:0:0:0:0:0:1") == "::1");
   REQUIRE(NormalizeAddress("2001:DB8:0:0::1") == "2001:db8::1");
   REQUIRE(NormalizeAddress("").empty());
   REQUIRE(NormalizeAddress("not-an-address").empty());
   REQUIRE(NormalizeAddress(std::string(65, '1')).empty());

   auto values = std::vector<std::string>{"b", "a", "b", "c", "a"};
   SortUnique(values);
   REQUIRE(values == std::vector<std::string>{"a", "b", "c"});
   std::vector<std::string> empty_values{};
   SortUnique(empty_values);
   REQUIRE(empty_values.empty());

   REQUIRE_FALSE(ParseAuthority("").has_value());
   REQUIRE_FALSE(ParseAuthority("  ").has_value());
   REQUIRE(
     ParseAuthority("Example.COM.:8080")
     == std::make_pair(std::string{"example.com"}, std::optional<std::string>{"8080"})
   );
   REQUIRE(
     ParseAuthority("192.0.2.7")
     == std::make_pair(std::string{"192.0.2.7"}, std::optional<std::string>{})
   );
   REQUIRE(
     ParseAuthority("[2001:db8::1]")
     == std::make_pair(std::string{"[2001:db8::1]"}, std::optional<std::string>{})
   );
   REQUIRE(
     ParseAuthority("[::1]:00080")
     == std::make_pair(std::string{"[::1]"}, std::optional<std::string>{"80"})
   );
   for (auto const* invalid :
        {"example.com:",
         "example.com:0",
         "example.com:00000",
         "example.com:65536",
         "example.com:abc",
         "example.com:-1",
         "example.com:999999999999",
         ":8080",
         "[::1",
         "[]",
         "[::1]x",
         "[::1]:",
         "[::1]:0",
         "[::1]:99999",
         "[192.0.2.1]",
         "[::1]x:80",
         "[::1][::1]",
         "[::1][",
         "[[::1]]",
         "[[::1]",
         "bad host",
         "bad/host",
         "::1",
         "bad]host",
         "bad[host",
         "[::1]]",
         "[192.168.1.1]:8080"}) {
      INFO(invalid);
      REQUIRE_FALSE(ParseAuthority(invalid).has_value());
   }
   REQUIRE(ParseAuthority("[::1") == std::nullopt);
   REQUIRE(ParseAuthority("[.]") == std::nullopt);
   REQUIRE(ParseAuthority("[::1]]") == std::nullopt);
   REQUIRE(ParseAuthority("[fe80::1%eth0]") == std::nullopt);

   REQUIRE_FALSE(ParseOriginAuthority("").has_value());
   REQUIRE_FALSE(ParseOriginAuthority("example.com").has_value());
   REQUIRE_FALSE(ParseOriginAuthority("ftp://example.com").has_value());
   REQUIRE_FALSE(ParseOriginAuthority("http://example.com/path").has_value());
   REQUIRE_FALSE(ParseOriginAuthority("http://example.com?query").has_value());
   REQUIRE_FALSE(ParseOriginAuthority("http://example.com#fragment").has_value());
   REQUIRE(ParseOriginAuthority("http://Example.COM:80").has_value());
   REQUIRE(
     ParseOriginAuthority("HTTPS://192.0.2.7:443")
     == std::make_pair(std::string{"192.0.2.7"}, std::optional<std::string>{"443"})
   );

   auto const allowed =
     std::vector<std::string>{"192.0.2.10", "Example.COM", "[2001:db8::1]", "bad/host"};
   auto const matches = [&allowed](std::string origin, std::string host) {
      return OriginMatchesHost(
        MakeRequest(Method::GET, "/", {{"Origin", std::move(origin)}, {"Host", std::move(host)}}),
        allowed
      );
   };
   REQUIRE_FALSE(OriginMatchesHost(MakeRequest(Method::GET, "/"), allowed));
   REQUIRE_FALSE(
     OriginMatchesHost(MakeRequest(Method::GET, "/", {{"Origin", "http://example.com"}}), allowed)
   );
   REQUIRE_FALSE(
     OriginMatchesHost(MakeRequest(Method::GET, "/", {{"Host", "example.com"}}), allowed)
   );
   REQUIRE_FALSE(OriginMatchesHost(
     MakeRequest(Method::GET, "/", {{"Origin", ""}, {"Host", "example.com"}}), allowed
   ));
   REQUIRE_FALSE(OriginMatchesHost(
     MakeRequest(Method::GET, "/", {{"Origin", "http://example.com"}, {"Host", ""}}), allowed
   ));
   REQUIRE_FALSE(OriginMatchesHost(
     MakeRequest(Method::GET, "/", {{"Origin", "http://example.com"}, {"Host", "bad host"}}),
     allowed
   ));
   REQUIRE(matches("http://example.com", "EXAMPLE.Com"));
   REQUIRE(matches("http://example.com", "example.com:80"));
   REQUIRE(matches("http://example.com:80", "example.com"));
   REQUIRE(matches("http://192.0.2.10:8000", "192.0.2.10:8000"));
   REQUIRE(matches("http://[2001:0db8::1]:8000", "[2001:db8::1]:8000"));
   REQUIRE_FALSE(matches("https://example.com", "example.com"));
   REQUIRE_FALSE(matches("http://example.com:81", "example.com"));
   REQUIRE_FALSE(matches("http://example.com", "example.com:8000"));
   REQUIRE_FALSE(matches("http://example.com", "other.example.com"));
   REQUIRE_FALSE(matches("http://other.example", "example.com"));
   REQUIRE_FALSE(matches("http://192.0.2.11", "192.0.2.11"));
   REQUIRE_FALSE(matches("null", "example.com"));
   REQUIRE_FALSE(matches("http://example.com/path", "example.com"));
   REQUIRE_FALSE(matches("http://example.com", "bad host"));

   SecurityOptions lan{};
   lan.exposure_      = Exposure::LAN;
   lan.allowed_hosts_ = {"example.com"};
   lan.port_          = COVERAGE_PORT;
   lan.log_access_    = false;
   SecurityPolicy policy{lan};

   REQUIRE(policy.OriginAllowed(MakeRequest(
     Method::GET, "/", {{"Host", "example.com:8080"}, {"Origin", "http://example.com:8080"}}
   )));
   REQUIRE_FALSE(policy.OriginAllowed(MakeRequest(Method::GET, "/")));
   REQUIRE_FALSE(policy.OriginAllowed(MakeRequest(Method::GET, "/", {{"Origin", ""}})));
   REQUIRE_FALSE(policy.OriginAllowed(MakeRequest(
     Method::GET, "/", {{"Host", "example.com:8080"}, {"Origin", "https://example.com:8080"}}
   )));
   REQUIRE_FALSE(policy.OriginAllowed(
     MakeRequest(Method::GET, "/", {{"Host", "example.com"}, {"Origin", "http://example.com:8081"}})
   ));
   REQUIRE_FALSE(policy.OriginAllowed(
     MakeRequest(Method::GET, "/", {{"Host", "other.example"}, {"Origin", "http://other.example"}})
   ));

   // Originless LAN upgrades are admitted from loopback only, while an explicit origin list still
   // applies to remote peers when the same-origin shortcut is disabled.
   REQUIRE(policy.Authorize(MakeRequest(Method::GET, "/"), "127.0.0.1", true).allowed_);
   REQUIRE_FALSE(policy.Authorize(MakeRequest(Method::GET, "/"), "198.51.100.1", true).allowed_);
   REQUIRE(
     policy
       .Authorize(
         MakeRequest(Method::GET, "/", {{"Host", "example.com"}, {"Origin", "http://example.com"}}),
         "198.51.100.1",
         true
       )
       .allowed_
   );
   auto explicit_lan               = lan;
   explicit_lan.allowed_origins_   = {"custom://allowed"};
   explicit_lan.allow_lan_origins_ = false;
   SecurityPolicy explicit_policy{explicit_lan};
   REQUIRE(explicit_policy
             .Authorize(
               MakeRequest(Method::GET, "/", {{"Origin", "custom://allowed"}}), "198.51.100.1", true
             )
             .allowed_);
   REQUIRE_FALSE(
     explicit_policy
       .Authorize(
         MakeRequest(Method::GET, "/", {{"Host", "example.com"}, {"Origin", "http://example.com"}}),
         "198.51.100.1",
         true
       )
       .allowed_
   );
   REQUIRE_FALSE(explicit_policy
                   .Authorize(
                     MakeRequest(Method::GET, "/", {{"Origin", "http://127.0.0.1:9000"}}),
                     "::ffff:127.0.0.1",
                     true
                   )
                   .allowed_);
   auto local_lan                       = lan;
   local_lan.allow_lan_origins_         = false;
   local_lan.allow_originless_upgrades_ = false;
   SecurityPolicy local_lan_policy{local_lan};
   REQUIRE_FALSE(local_lan_policy
                   .Authorize(
                     MakeRequest(Method::GET, "/", {{"Origin", "http://localhost:9000"}}),
                     "::ffff:127.0.0.1",
                     true
                   )
                   .allowed_);
   auto loopback_lan               = lan;
   loopback_lan.allow_lan_origins_ = true;
   SecurityPolicy loopback_lan_policy{loopback_lan};
   REQUIRE(loopback_lan_policy
             .Authorize(
               MakeRequest(Method::GET, "/", {{"Origin", "http://localhost:9000"}}),
               "::ffff:127.0.0.1",
               true
             )
             .allowed_);

   // An empty Origin follows the configured originless-upgrade rule.
   auto strict_originless                       = explicit_lan;
   strict_originless.allow_originless_upgrades_ = false;
   SecurityPolicy strict_originless_policy{strict_originless};
   REQUIRE_FALSE(strict_originless_policy
                   .Authorize(MakeRequest(Method::GET, "/", {{"Origin", ""}}), "::1", true)
                   .allowed_);
   REQUIRE_FALSE(
     strict_originless_policy.Authorize(MakeRequest(Method::GET, "/"), "::1", true).allowed_
   );
   REQUIRE(explicit_policy.Authorize(MakeRequest(Method::GET, "/", {{"Origin", ""}}), "::1", true)
             .allowed_);
   REQUIRE_FALSE(policy.OriginAllowed(MakeRequest(Method::GET, "/", {{"Origin", ""}})));
   REQUIRE(
     policy.Authorize(MakeRequest(Method::GET, "/", {{"Origin", ""}}), "127.0.0.1", true).allowed_
   );
   REQUIRE_FALSE(
     policy
       .Authorize(
         MakeRequest(Method::GET, "/", {{"Authorization", "Bearer wrong"}}), "127.0.0.1", true
       )
       .allowed_
   );
   REQUIRE_FALSE(
     policy
       .Authorize(
         MakeRequest(Method::GET, "/", {{"Cookie", "jspronet_session=invalid"}}), "127.0.0.1", true
       )
       .allowed_
   );
}

TEST_CASE("Default retained readiness lease reports unavailability", "[security][coverage]") {
   SocketReadiness::Retained lease{};
   REQUIRE(std::string{lease.BackendName()} == "none");
   REQUIRE(lease.Now() == std::chrono::steady_clock::time_point{});

   auto wait = lease.Wait(transport::SocketPlatform::INVALID, SocketReadiness::Event::READ);
   wait.WaitDone();
   REQUIRE(wait.Rejected());

   auto timed = lease.Wait(
     transport::SocketPlatform::INVALID,
     SocketReadiness::Event::WRITE,
     std::chrono::steady_clock::now()
   );
   timed.WaitDone();
   REQUIRE(timed.Rejected());

   lease.Cancel(transport::SocketPlatform::INVALID);
   lease.Stop();

   Pool<true, 2> pool{"retained readiness lease"};
   {
      SocketReadiness readiness{pool};
      auto            live = readiness.Retain();
      REQUIRE(std::string{live.BackendName()} != "none");
      static_cast<void>(live.Now());
      live.Cancel(transport::SocketPlatform::INVALID);
      live.Stop();
   }
}

TEST_CASE("RotatingLogSink reports unwritable destinations", "[security][coverage]") {
   // A path without a parent directory exercises the relative-path branch.
   auto const relative = "jspronet-relative-log-" + RandomTokenHex(8) + ".log";
   {
      RotatingLogSink sink{relative, 0, 0};
      REQUIRE(sink.Healthy());
      sink.Write("relative");
   }
   {
      std::error_code error{};
      std::filesystem::remove(relative, error);
   }

   TempDirectory const dir{"jspronet-log-unwritable"};
   auto const          directory_path = dir.path_ / "not-a-file";
   std::filesystem::create_directories(directory_path);
   RotatingLogSink sink{directory_path.string()};
   REQUIRE_FALSE(sink.Healthy());
   sink.Write("dropped");
   sink.Flush();

#ifndef _WIN32
   // `/dev/full` fails every write once the stream buffer is flushed.
   RotatingLogSink full{"/dev/full", 0, 0};
   REQUIRE(full.Healthy());
   constexpr std::size_t KIB = 1024;
   full.Write(std::string(KIB * KIB, 'x'));
   REQUIRE_FALSE(full.Healthy());
   full.Write("dropped");
   full.Flush();
#endif
}
