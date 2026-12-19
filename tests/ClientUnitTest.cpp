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

#include <jspronet/client/ClientTls.h>
#include <jspronet/client/Url.h>
#include <jspronet/core/Error.h>
#include <jspronet/core/Transport.h>
#include <jspronet/http/Compression.h>
#include <jspronet/http/HttpRequestSerializer.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/http/HttpResponseParser.h>
#include <jspronet/websocket/WebSocketHandshake.h>

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <string>
#include <string_view>
#include <vector>

#include <catch2/catch_tostring.hpp>

#if defined(_MSC_VER)
namespace Catch {
std::string
StringMaker<std::string_view>::convert(std::string_view value) {
   return std::string{value};
}
}  // namespace Catch
#endif

namespace {

template <typename T>
transport::TransportError
ExpectRejection(Promise<T>& promise) {
   promise.WaitDone();
   REQUIRE(promise.Rejected());
   try {
      std::rethrow_exception(promise.Exception());
   } catch (transport::TransportError const& error) {
      return error;
   }
}

std::string
ParseResponse(std::string_view wire, transport::HttpResponseMessage& out) {
   transport::HttpResponseParser parser{};
   auto const                    consumed = parser.Feed(wire);
   REQUIRE(parser.Complete());
   out = parser.Response();
   return std::string{wire.substr(consumed)};
}

}  // namespace

TEST_CASE("URL parsing handles defaults, targets and IPv6", "[client]") {
   auto const url = transport::Url::Parse("http://Example.COM:8080/path?q=1#fragment");
   REQUIRE(url.scheme_ == transport::UrlScheme::HTTP);
   REQUIRE(url.host_ == "Example.COM");
   REQUIRE(url.port_ == 8080);
   REQUIRE(url.target_ == "/path?q=1");
   REQUIRE(url.HostHeader() == "Example.COM:8080");
   REQUIRE(url.Origin() == "http://Example.COM:8080");

   REQUIRE(transport::Url::Parse("https://example.com").port_ == 443);
   REQUIRE(transport::Url::Parse("ws://example.com").port_ == 80);
   REQUIRE(transport::Url::Parse("wss://example.com").port_ == 443);

   auto const bare = transport::Url::Parse("https://example.com?x=1");
   REQUIRE(bare.target_ == "/?x=1");
   REQUIRE(bare.HostHeader() == "example.com");
   REQUIRE(bare.Secure());

   auto const ipv6 = transport::Url::Parse("http://[::1]:8080/a");
   REQUIRE(ipv6.host_ == "::1");
   REQUIRE(ipv6.port_ == 8080);
   REQUIRE(ipv6.HostHeader() == "[::1]:8080");

   for (auto const bad : {
          "example.com",
          "ftp://example.com",
          "http://",
          "http://user:pass@example.com",
          "http://example.com:0",
          "http://example.com:99999",
          "http://example.com:",
          "http://exa mple.com",
          "http://example.com/a b",
        }) {
      REQUIRE_THROWS_AS(transport::Url::Parse(bad), transport::TransportError);
   }
}

TEST_CASE("URL redirect resolution handles absolute, path and relative locations", "[client]") {
   auto const base = transport::Url::Parse("http://example.com/dir/page?x=1");

   auto const absolute = transport::Url::Resolve(base, "https://other.test:8443/new");
   REQUIRE(absolute.scheme_ == transport::UrlScheme::HTTPS);
   REQUIRE(absolute.host_ == "other.test");
   REQUIRE(absolute.port_ == 8443);
   REQUIRE(absolute.target_ == "/new");

   auto const rooted = transport::Url::Resolve(base, "/next?y=2");
   REQUIRE(rooted.host_ == "example.com");
   REQUIRE(rooted.target_ == "/next?y=2");

   auto const relative = transport::Url::Resolve(base, "child");
   REQUIRE(relative.target_ == "/dir/child");

   auto const query = transport::Url::Resolve(base, "?z=3");
   REQUIRE(query.target_ == "/dir/page?z=3");

   auto const network = transport::Url::Resolve(base, "//cdn.test/a");
   REQUIRE(network.scheme_ == transport::UrlScheme::HTTP);
   REQUIRE(network.host_ == "cdn.test");
   REQUIRE(network.target_ == "/a");
}

TEST_CASE("HTTP request serializer frames headers and body defensively", "[client]") {
   transport::HttpRequest request{};
   request.method_  = transport::Method::POST;
   request.target_  = "/submit?a=1";
   request.headers_ = {{"Host", "example.com"}, {"Content-Type", "text/plain"}};
   request.body_    = "hello";

   auto const wire = transport::SerializeHttpRequest(request);
   REQUIRE(
     wire
     == "POST /submit?a=1 HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\n"
        "Content-Length: 5\r\n\r\nhello"
   );

   auto explicit_request = request;
   explicit_request.headers_.emplace_back("Content-Length", "5");
   auto const explicit_wire = transport::SerializeHttpRequest(explicit_request);
   REQUIRE(explicit_wire.find("Content-Length: 5\r\n") != std::string::npos);
   REQUIRE(
     explicit_wire.find("Content-Length: 5\r\n", explicit_wire.find("Content-Length: 5\r\n") + 1)
     == std::string::npos
   );

   transport::HttpRequest injected{};
   injected.method_  = transport::Method::GET;
   injected.target_  = "/";
   injected.headers_ = {{"X-Test", "ok\r\nInjected: yes"}};
   REQUIRE_THROWS_AS(transport::SerializeHttpRequest(injected), std::invalid_argument);

   transport::HttpRequest bad_target{};
   bad_target.method_ = transport::Method::GET;
   bad_target.target_ = "http://example.com/";
   REQUIRE_THROWS_AS(transport::SerializeHttpRequest(bad_target), std::invalid_argument);
}

TEST_CASE("HTTP response parser handles framing variants and limits", "[client]") {
   SECTION("Content-Length leaves following bytes unconsumed") {
      transport::HttpResponseMessage response{};
      auto const                     leftover = ParseResponse(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhelloNEXT",
        response
      );
      REQUIRE(response.status_code_ == 200);
      REQUIRE(response.body_ == "hello");
      REQUIRE(response.Get("content-type") == "text/plain");
      REQUIRE(response.WantsKeepAlive());
      REQUIRE(leftover == "NEXT");
   }

   SECTION("chunked responses decode and retain trailers") {
      transport::HttpResponseMessage response{};
      ParseResponse(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n"
        "5\r\nhello\r\n6\r\n world\r\n0\r\nX-End: yes\r\n\r\n",
        response
      );
      REQUIRE(response.body_ == "hello world");
      REQUIRE(response.Get("x-end") == "yes");
   }

   SECTION("interim responses are skipped") {
      transport::HttpResponseMessage response{};
      ParseResponse(
        "HTTP/1.1 100 Continue\r\nX-Interim: 1\r\n\r\n"
        "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok",
        response
      );
      REQUIRE(response.status_code_ == 201);
      REQUIRE(response.body_ == "ok");
      REQUIRE_FALSE(response.Get("x-interim").has_value());
   }

   SECTION("connection-close bodies complete at end of stream") {
      transport::HttpResponseMessage response{};
      transport::HttpResponseParser  parser{};
      auto const                     wire =
        std::string_view{"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nbody until eof"};
      static_cast<void>(parser.Feed(wire));
      REQUIRE_FALSE(parser.Complete());
      parser.Finish();
      REQUIRE(parser.Complete());
      response = parser.Response();
      REQUIRE(response.body_ == "body until eof");
      REQUIRE_FALSE(response.WantsKeepAlive());
   }

   SECTION("HEAD and 204 responses may carry metadata Content-Length") {
      transport::HttpResponseMessage response{};
      transport::HttpResponseParser  head_parser{transport::Limits::Default(), true};
      auto const wire = std::string_view{"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n"};
      static_cast<void>(head_parser.Feed(wire));
      REQUIRE(head_parser.Complete());
      response = head_parser.Response();
      REQUIRE(response.body_.empty());

      transport::HttpResponseMessage no_content{};
      ParseResponse("HTTP/1.1 204 No Content\r\n\r\n", no_content);
      REQUIRE(no_content.status_code_ == 204);
      REQUIRE(no_content.body_.empty());
   }

   SECTION("limits and malformed input reject") {
      transport::Limits limits{};
      limits.body_bytes_ = 4;
      transport::HttpResponseParser parser{limits};
      REQUIRE_THROWS_AS(
        parser.Feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"), transport::TransportError
      );

      transport::HttpResponseParser malformed{};
      REQUIRE_THROWS_AS(malformed.Feed("not an http response\r\n\r\n"), transport::TransportError);
   }

   SECTION("keep-alive decisions follow version and Connection") {
      transport::HttpResponseMessage response{};
      ParseResponse("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", response);
      REQUIRE_FALSE(response.WantsKeepAlive());
   }
}

TEST_CASE("WebSocket client handshake generates keys and validates accept", "[client]") {
   auto const first =
     transport::WebSocketHandshake::BuildClientRequest("example.com:8080", "/chat");
   auto const second =
     transport::WebSocketHandshake::BuildClientRequest("example.com:8080", "/chat");

   REQUIRE(first.key_.size() == 24);
   REQUIRE(first.key_ != second.key_);
   REQUIRE(first.request_.starts_with("GET /chat HTTP/1.1\r\n"));
   REQUIRE(first.request_.find("Host: example.com:8080\r\n") != std::string::npos);
   REQUIRE(first.request_.find("Upgrade: websocket\r\n") != std::string::npos);
   REQUIRE(first.request_.find("Connection: Upgrade\r\n") != std::string::npos);
   REQUIRE(first.request_.find("Sec-WebSocket-Version: 13\r\n") != std::string::npos);
   REQUIRE(first.request_.find("Sec-WebSocket-Key: " + first.key_ + "\r\n") != std::string::npos);
   REQUIRE(first.request_.ends_with("\r\n\r\n"));

   transport::HttpResponseMessage response{};
   response.status_code_ = 101;
   response.upgrade_     = true;
   response.headers_     = {
     {"Upgrade", "websocket"},
     {"Connection", "Upgrade"},
     {"Sec-WebSocket-Accept", transport::WebSocketHandshake::ExpectedAccept(first.key_)},
   };
   REQUIRE_NOTHROW(transport::WebSocketHandshake::ValidateClientResponse(response, first.key_));

   auto bad     = response;
   bad.headers_ = {
     {"Upgrade", "websocket"}, {"Connection", "Upgrade"}, {"Sec-WebSocket-Accept", "wrong"}
   };
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::ValidateClientResponse(bad, first.key_),
     transport::TransportError
   );

   auto wrong_status         = response;
   wrong_status.status_code_ = 200;
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::ValidateClientResponse(wrong_status, first.key_),
     transport::TransportError
   );
}

TEST_CASE("Null client TLS engine refuses secure connections", "[client]") {
   auto engine = transport::MakeNullClientTlsEngine();
   REQUIRE_FALSE(engine->Secured());

   auto promise = engine->Wrap(
     transport::ClientTlsParams{.server_name_ = "example.com"},
     nullptr,
     transport::Limits::Default(),
     transport::Timeouts::Default()
   );
   auto const error = ExpectRejection(promise);
   REQUIRE(error.Code() == transport::ErrorCode::TLS);
}

TEST_CASE("URL helpers and malformed forms are handled", "[client]") {
   REQUIRE(transport::UrlSchemeName(transport::UrlScheme::HTTP) == "http");
   REQUIRE(transport::UrlSchemeName(transport::UrlScheme::HTTPS) == "https");
   REQUIRE(transport::UrlSchemeName(transport::UrlScheme::WS) == "ws");
   REQUIRE(transport::UrlSchemeName(transport::UrlScheme::WSS) == "wss");
   REQUIRE(transport::DefaultPort(transport::UrlScheme::HTTP) == 80);
   REQUIRE(transport::DefaultPort(transport::UrlScheme::HTTPS) == 443);
   REQUIRE(transport::DefaultPort(transport::UrlScheme::WS) == 80);
   REQUIRE(transport::DefaultPort(transport::UrlScheme::WSS) == 443);

   auto const url = transport::Url::Parse("https://example.com:8443/path?x=1");
   REQUIRE(url.String() == "https://example.com:8443/path?x=1");
   REQUIRE(url.Origin() == "https://example.com:8443");

   for (auto const bad : {
          "http://[::1",
          "http://[]/",
          "http://[zz::1]/",
          "http://[abc]/",
          "http://[::1]x/",
          "http://:80/",
          "http://bad^host/",
        }) {
      REQUIRE_THROWS_AS(transport::Url::Parse(bad), transport::TransportError);
   }

   auto const unknown_scheme = static_cast<transport::UrlScheme>(99);
   REQUIRE(transport::UrlSchemeName(unknown_scheme) == "http");
   REQUIRE(transport::DefaultPort(unknown_scheme) == 80);

   auto const base          = transport::Url::Parse("http://example.com/dir/page?x=1");
   auto const fragment_only = transport::Url::Resolve(base, "child#ignored");
   REQUIRE(fragment_only.target_ == "/dir/child");
   auto const empty = transport::Url::Resolve(base, "#only");
   REQUIRE(empty.target_ == base.target_);
}

TEST_CASE("HTTP request serializer validates methods, targets and headers", "[client]") {
   transport::HttpRequest request{};
   request.method_     = transport::Method::UNKNOWN;
   request.method_raw_ = "CUSTOM";
   request.target_     = "*";
   request.headers_    = {{"Transfer-Encoding", "chunked"}};
   request.body_       = "abc";
   auto const wire     = transport::SerializeHttpRequest(request);
   REQUIRE(wire.starts_with("CUSTOM * HTTP/1.1\r\n"));
   REQUIRE(wire.find("Transfer-Encoding: chunked\r\n") != std::string::npos);
   REQUIRE(wire.find("Content-Length") == std::string::npos);

   transport::HttpRequest no_length = request;
   no_length.headers_.clear();
   auto const wire_no_length = transport::SerializeHttpRequest(no_length, false);
   REQUIRE(wire_no_length.find("Content-Length") == std::string::npos);

   auto expect_invalid = [](transport::HttpRequest bad) {
      REQUIRE_THROWS_AS(transport::SerializeHttpRequest(bad), std::invalid_argument);
   };

   {
      transport::HttpRequest bad{};
      bad.method_ = transport::Method::UNKNOWN;
      bad.target_ = "/";
      expect_invalid(bad);
   }
   {
      transport::HttpRequest bad{};
      bad.method_raw_ = "BAD METHOD";
      bad.target_     = "/";
      expect_invalid(bad);
   }
   {
      transport::HttpRequest bad{};
      bad.method_ = transport::Method::GET;
      expect_invalid(bad);
   }
   {
      transport::HttpRequest bad{};
      bad.method_ = transport::Method::GET;
      bad.target_ = "/bad\x01";
      expect_invalid(bad);
   }
   {
      transport::HttpRequest bad{};
      bad.method_  = transport::Method::GET;
      bad.target_  = "/";
      bad.headers_ = {{"", "value"}};
      expect_invalid(bad);
   }
   {
      transport::HttpRequest bad{};
      bad.method_  = transport::Method::GET;
      bad.target_  = "/";
      bad.headers_ = {{"Bad:Name", "value"}};
      expect_invalid(bad);
   }
}

TEST_CASE("Compression negotiation and malformed quality values are handled", "[client]") {
   static_cast<void>(transport::NegotiateEncoding("gzip;q=2.0"));
   static_cast<void>(transport::NegotiateEncoding("gzip;q=abc"));
   static_cast<void>(transport::NegotiateEncoding("gzip;q=0.5;foo=bar"));
   static_cast<void>(transport::NegotiateEncoding("gzip;q=1.0.0"));
   static_cast<void>(transport::NegotiateEncoding("gzip;q=10"));
   static_cast<void>(transport::NegotiateEncoding("gzip;q=999999999999999999999999999.0"));
}

TEST_CASE("HTTP response parser misuse, limits and incremental states are reported", "[client]") {
   SECTION("misuse throws or is ignored") {
      transport::HttpResponseParser parser{};
      REQUIRE_FALSE(parser.Complete());
      REQUIRE_THROWS_AS(parser.Response(), std::logic_error);
      REQUIRE_THROWS_AS(parser.Headers(), std::logic_error);

      transport::HttpResponseParser incomplete{};
      static_cast<void>(incomplete.Feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"));
      REQUIRE_FALSE(incomplete.Complete());
      REQUIRE_THROWS_AS(incomplete.Finish(), transport::TransportError);
   }

   SECTION("incremental headers and body") {
      transport::HttpResponseParser parser{};
      auto const head = std::string_view{"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"};
      REQUIRE(parser.Feed(head) == head.size());
      REQUIRE_FALSE(parser.Complete());
      REQUIRE(parser.HeaderBlockComplete());
      REQUIRE(parser.Headers().status_code_ == 200);

      auto const body = std::string_view{"hello"};
      REQUIRE(parser.Feed(body) == body.size());
      REQUIRE(parser.Complete());
      REQUIRE_FALSE(parser.HeaderBlockComplete());
      REQUIRE(parser.Response().body_ == "hello");
      parser.Finish();
      REQUIRE_THROWS_AS(parser.Feed(body), std::logic_error);
   }

   SECTION("header and trailer limits") {
      transport::Limits limits{};
      limits.header_bytes_ = 4;
      transport::HttpResponseParser small_headers{limits};
      REQUIRE_THROWS_AS(
        small_headers.Feed("HTTP/1.1 200 OK\r\nX-Long-Header: value\r\n\r\n"),
        transport::TransportError
      );

      transport::Limits trailer_limits{};
      trailer_limits.trailer_bytes_ = 4;
      transport::HttpResponseParser small_trailers{trailer_limits};
      REQUIRE_THROWS_AS(
        small_trailers.Feed(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "0\r\nX-Long-Trailer: value\r\n\r\n"
        ),
        transport::TransportError
      );
   }

   SECTION("streamed body limit") {
      transport::Limits limits{};
      limits.body_bytes_ = 4;
      transport::HttpResponseParser parser{limits};
      REQUIRE_THROWS_AS(
        parser.Feed(
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
          "A\r\n0123456789\r\n0\r\n\r\n"
        ),
        transport::TransportError
      );
   }

   SECTION("vendor status and connection tokens") {
      transport::HttpResponseMessage response{};
      ParseResponse(
        "HTTP/1.1 599 Custom\r\nContent-Length: 0\r\nConnection: upgrade\r\n\r\n", response
      );
      REQUIRE(response.status_code_ == 599);
      REQUIRE_FALSE(response.status_.has_value());
      REQUIRE(response.status_text_ == "Custom");
      REQUIRE(response.WantsKeepAlive());

      transport::HttpResponseMessage http10{};
      ParseResponse(
        "HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n", http10
      );
      REQUIRE(http10.WantsKeepAlive());

      transport::HttpResponseMessage other{};
      ParseResponse("HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: x\r\n\r\n", other);
      REQUIRE_FALSE(other.WantsKeepAlive());
   }

   SECTION("101 upgrade completes and leaves following bytes") {
      transport::HttpResponseMessage response{};
      auto const                     leftover = ParseResponse(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: "
        "Upgrade\r\n\r\nFRAME",
        response
      );
      REQUIRE(response.status_code_ == 101);
      REQUIRE(response.upgrade_);
      REQUIRE(leftover == "FRAME");
   }
}

TEST_CASE("WebSocket server handshake rejects malformed upgrade headers", "[client]") {
   auto make_request = [](std::vector<std::pair<std::string, std::string>> headers) {
      transport::HttpRequest request{};
      request.method_  = transport::Method::GET;
      request.major_   = 1;
      request.minor_   = 1;
      request.headers_ = std::move(headers);
      return request;
   };

   auto base = std::vector<std::pair<std::string, std::string>>{
     {"Host", "example.com"},
     {"Upgrade", "websocket"},
     {"Connection", "Upgrade"},
     {"Sec-WebSocket-Version", "13"},
     {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
   };

   REQUIRE_NOTHROW(transport::WebSocketHandshake::Accept(make_request(base)));

   {
      auto headers = base;
      headers.emplace_back("Host", "second.example");
      REQUIRE_THROWS_AS(
        transport::WebSocketHandshake::Accept(make_request(headers)), std::runtime_error
      );
   }
   {
      auto headers = base;
      headers[0].second.clear();
      REQUIRE_THROWS_AS(
        transport::WebSocketHandshake::Accept(make_request(headers)), std::runtime_error
      );
   }
   {
      auto headers = base;
      headers.emplace_back("Sec-WebSocket-Version", "13");
      REQUIRE_THROWS_AS(
        transport::WebSocketHandshake::Accept(make_request(headers)), std::runtime_error
      );
   }
   {
      auto headers      = base;
      headers[3].second = "8";
      REQUIRE_THROWS_AS(
        transport::WebSocketHandshake::Accept(make_request(headers)), std::runtime_error
      );
   }
   {
      auto headers = base;
      headers.emplace_back("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
      REQUIRE_THROWS_AS(
        transport::WebSocketHandshake::Accept(make_request(headers)), std::runtime_error
      );
   }
   {
      auto headers      = base;
      headers[4].second = "not-a-key";
      REQUIRE_THROWS_AS(
        transport::WebSocketHandshake::Accept(make_request(headers)), std::runtime_error
      );
   }
   {
      auto headers = base;
      headers.erase(headers.begin() + 3);
      REQUIRE_THROWS_AS(
        transport::WebSocketHandshake::Accept(make_request(headers)), std::runtime_error
      );
   }
}

TEST_CASE("WebSocket client handshake validates inputs and response tokens", "[client]") {
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::BuildClientRequest("", "/"), transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::BuildClientRequest("bad\r\nhost", "/"),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::BuildClientRequest("example.com", "relative"),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::BuildClientRequest("example.com", "/bad\r\ntarget"),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::BuildClientRequest("example.com", "/", {{"", "value"}}),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::BuildClientRequest("example.com", "/", {{"Bad:Name", "value"}}),
     transport::TransportError
   );
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::BuildClientRequest(
       "example.com", "/", {{"X-Test", "bad\r\nvalue"}}
     ),
     transport::TransportError
   );

   auto const built = transport::WebSocketHandshake::BuildClientRequest(
     "example.com",
     "/chat",
     {{"Host", "ignored"},
      {"Upgrade", "ignored"},
      {"Connection", "ignored"},
      {"Sec-WebSocket-Key", "ignored"},
      {"Sec-WebSocket-Version", "ignored"},
      {"Origin", "https://example.com"}}
   );
   REQUIRE(built.request_.find("Origin: https://example.com\r\n") != std::string::npos);
   REQUIRE(built.request_.find("Host: ignored") == std::string::npos);

   auto make_accept = [&] {
      transport::HttpResponseMessage response{};
      response.status_code_ = 101;
      response.headers_     = {
        {"Upgrade", "websocket"},
        {"Connection", "Upgrade"},
        {"Sec-WebSocket-Accept", transport::WebSocketHandshake::ExpectedAccept(built.key_)},
      };
      return response;
   };

   auto bad_upgrade               = make_accept();
   bad_upgrade.headers_[0].second = "h2c";
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::ValidateClientResponse(bad_upgrade, built.key_),
     transport::TransportError
   );

   auto near_upgrade               = make_accept();
   near_upgrade.headers_[0].second = "websockft";
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::ValidateClientResponse(near_upgrade, built.key_),
     transport::TransportError
   );

   auto bad_connection               = make_accept();
   bad_connection.headers_[1].second = "keep-alive, close";
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::ValidateClientResponse(bad_connection, built.key_),
     transport::TransportError
   );

   auto comma_tokens               = make_accept();
   comma_tokens.headers_[0].second = "h2c,  websocket ";
   comma_tokens.headers_[1].second = "keep-alive, upgrade";
   comma_tokens.headers_[2].second =
     " " + transport::WebSocketHandshake::ExpectedAccept(built.key_) + " ";
   REQUIRE_NOTHROW(transport::WebSocketHandshake::ValidateClientResponse(comma_tokens, built.key_));
}

TEST_CASE("Response builders and content decoding cover edge cases", "[client]") {
   auto response = transport::HttpResponse::Text(transport::Status::OK, "old");
   response.AddHeader("X-One", "1").AddHeader("X-One", "2");
   REQUIRE(response.headers_.size() == 3);
   response.SetBody("new", "text/plain");
   REQUIRE(response.body_ == "new");
   response.SetBody("plain");
   REQUIRE(response.body_ == "plain");

   response.status_text_ = "Custom";
   REQUIRE(response.Serialize().starts_with("HTTP/1.1 200 Custom\r\n"));
   response.status_text_.clear();
   response.status_code_ = 599;
   REQUIRE(response.Serialize().starts_with("HTTP/1.1 599 Unknown\r\n"));
   response.status_text_ = "bad\r\nphrase";
   REQUIRE_THROWS_AS(response.Serialize(), std::invalid_argument);
   response.status_text_.clear();
   response.status_code_ = 200;
   response.headers_.emplace_back("Bad\r\nHeader", "value");
   REQUIRE_THROWS_AS(response.Serialize(), std::invalid_argument);

   REQUIRE(transport::DecodeBody(transport::Encoding::NONE, "plain") == "plain");
   REQUIRE(transport::DecodeBody(transport::Encoding::GZIP, "") == "");

   if (transport::CompressionSupport::Gzip()) {
      transport::CompressionPolicy policy{};
      auto const compressed = transport::Compress(transport::Encoding::GZIP, "hello world", policy);
      REQUIRE(transport::DecodeBody(transport::Encoding::GZIP, compressed) == "hello world");

      auto const payload          = std::string(32768, 'a');
      auto const compressed_large = transport::Compress(transport::Encoding::GZIP, payload, policy);
      REQUIRE(transport::DecodeBody(transport::Encoding::GZIP, compressed_large) == payload);

      auto const truncated = compressed.substr(0, compressed.size() / 2);
      REQUIRE_THROWS_AS(
        transport::DecodeBody(transport::Encoding::GZIP, truncated), transport::TransportError
      );
   }

   REQUIRE_THROWS_AS(
     transport::DecodeBody(transport::Encoding::GZIP, "not gzip data"), transport::TransportError
   );

#if !JSPRONET_HAS_BROTLI
   REQUIRE_THROWS_AS(
     transport::DecodeBody(transport::Encoding::BROTLI, "data"), transport::TransportError
   );
#endif
}

TEST_CASE("Small value helpers behave consistently", "[client]") {
   REQUIRE(transport::CompressionPolicy::Fast().threshold_bytes_ == 2048);
   REQUIRE(transport::CompressionPolicy::Default().gzip_level_ == 6);

   transport::ByteLimit limit = 10;
   REQUIRE(limit <= 10);
   REQUIRE_FALSE(limit <= 9);
   REQUIRE(limit < 11);
   REQUIRE_FALSE(limit < 10);
   REQUIRE(limit == 10);
   REQUIRE_FALSE(limit == 9);
   REQUIRE(limit.Remaining(4) == 6);
   REQUIRE(limit.Remaining(10) == 0);
}
