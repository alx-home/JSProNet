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

#include <jspronet/Error.h>
#include <jspronet/HttpRequestParser.h>
#include <jspronet/HttpResponse.h>
#include <jspronet/Types.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_tostring.hpp>

#include <string>
#include <string_view>

#if defined(_MSC_VER)
namespace Catch {

/**
 * @brief Define the `std::string_view` stringifier that Catch2 declares.
 *
 * Catch2 3.5 declares this specialization in its header but only compiles the body when the whole
 * library is built with `CATCH_CONFIG_CPP17_STRING_VIEW`. The prebuilt library used here is not, so
 * the declaration resolves to a missing symbol as soon as an assertion stringifies a view - which
 * this API does everywhere. Defining it here is the supported escape hatch.
 */
std::string
StringMaker<std::string_view>::convert(std::string_view value) {
   return std::string{value};
}

}  // namespace Catch
#endif

TEST_CASE("Status codes round-trip and classify", "[transport]") {
   REQUIRE(transport::ToCode(transport::Status::OK) == 200);
   REQUIRE(transport::ReasonPhrase(transport::Status::OK) == "OK");
   REQUIRE(transport::ReasonPhrase(transport::Status::IM_A_TEAPOT) == "I'm a teapot");
   REQUIRE(transport::StatusClass(transport::Status::NOT_FOUND) == 4);
   REQUIRE(transport::IsBodyless(transport::Status::NO_CONTENT));
   REQUIRE(transport::IsBodyless(transport::Status::NOT_MODIFIED));
   REQUIRE_FALSE(transport::IsBodyless(transport::Status::OK));

   for (auto const status : {transport::Status::OK, transport::Status::NOT_FOUND}) {
      auto const code = transport::ToCode(status);
      REQUIRE(transport::FromCode(code) == status);
   }

   SECTION("unnamed codes are kept verbatim") {
      REQUIRE_FALSE(transport::FromCode(599).has_value());
      REQUIRE_FALSE(transport::FromCode(99).has_value());
      REQUIRE_FALSE(transport::FromCode(600).has_value());
   }

   SECTION("response lines parse back") {
      REQUIRE(transport::ParseStatusCode("200 OK") == 200);
      REQUIRE(transport::ParseStatusCode("404") == 404);
      REQUIRE_FALSE(transport::ParseStatusCode("2x0 OK").has_value());
      REQUIRE_FALSE(transport::ParseStatusCode("20").has_value());
   }
}

TEST_CASE("Methods map to and from their wire tokens", "[transport]") {
   REQUIRE(transport::MethodName(transport::Method::GET) == "GET");
   REQUIRE(transport::MethodName(transport::Method::POST) == "POST");
   REQUIRE(transport::MethodName(transport::Method::M_SEARCH) == "M-SEARCH");

   REQUIRE(transport::MethodFromName("GET") == transport::Method::GET);
   REQUIRE(transport::MethodFromName("PURGE") == transport::Method::PURGE);
   REQUIRE(transport::MethodFromName("BREW") == transport::Method::UNKNOWN);
   REQUIRE(transport::MethodName(transport::Method::UNKNOWN).empty());

   SECTION("every named method round-trips") {
      for (std::uint8_t raw = 0; raw < static_cast<std::uint8_t>(transport::Method::UNKNOWN);
           ++raw) {
         auto const method = static_cast<transport::Method>(raw);
         REQUIRE(transport::MethodFromName(transport::MethodName(method)) == method);
      }
   }
}

TEST_CASE("Header names are lowercase and comparable without case", "[transport]") {
   REQUIRE(transport::HeaderName(transport::Header::CONTENT_LENGTH) == "content-length");
   REQUIRE(transport::HeaderName(transport::Header::SEC_WEB_SOCKET_KEY) == "sec-websocket-key");
   REQUIRE(transport::HeaderName(transport::Header::COUNT).empty());

   REQUIRE(transport::EqualsAsciiNoCase("Content-Length", "content-length"));
   REQUIRE(transport::EqualsAsciiNoCase("UPGRADE", "upgrade"));
   REQUIRE_FALSE(transport::EqualsAsciiNoCase("Upgrade", "upgrades"));
   REQUIRE_FALSE(transport::EqualsAsciiNoCase("Upgrade", "upgrad"));
}

TEST_CASE("Byte limits report remaining room", "[transport]") {
   transport::ByteLimit const limit{1024};
   REQUIRE(limit.bytes_ == 1024);
   REQUIRE(limit.Remaining(0) == 1024);
   REQUIRE(limit.Remaining(1024) == 0);
   REQUIRE(limit.Remaining(2048) == 0);

   transport::ByteLimit const implicit = 8 * 1024;
   REQUIRE(implicit.bytes_ == 8192);
}

TEST_CASE("Transport errors expose a switchable code", "[transport]") {
   transport::TransportError const error{transport::ErrorCode::TOO_LARGE, "HTTP headers too large"};
   REQUIRE(error.Code() == transport::ErrorCode::TOO_LARGE);
   REQUIRE(std::string_view{error.what()} == "HTTP headers too large");
   REQUIRE(error.Describe() == "TooLarge: HTTP headers too large");

   transport::TransportError const bare{transport::ErrorCode::TIMEOUT};
   REQUIRE(std::string_view{bare.what()} == "Timeout");

   REQUIRE(
     transport::StatusFor(transport::ErrorCode::INVALID_HTTP) == transport::Status::BAD_REQUEST
   );
   REQUIRE(
     transport::StatusFor(transport::ErrorCode::TOO_LARGE) == transport::Status::CONTENT_TOO_LARGE
   );
   REQUIRE(
     transport::StatusFor(transport::ErrorCode::TIMEOUT) == transport::Status::REQUEST_TIMEOUT
   );
   REQUIRE(transport::StatusFor(transport::ErrorCode::CANCELLED) == std::nullopt);
}

TEST_CASE("Requests expose typed header lookups and keep-alive", "[transport]") {
   auto const parse = [](std::string_view text) {
      transport::HttpRequestParser parser{};
      static_cast<void>(parser.Feed(std::span<char const>{text}));
      return parser.Request();
   };

   auto const request = parse(
     "GET /index.html HTTP/1.1\r\n"
     "Host: localhost\r\n"
     "Content-Length: 0\r\n"
     "\r\n"
   );

   REQUIRE(request.method_ == transport::Method::GET);
   REQUIRE(request.method_raw_ == "GET");
   REQUIRE(request.Get(transport::Header::HOST) == "localhost");
   REQUIRE(request.Get(transport::Header::CONTENT_LENGTH) == "0");
   REQUIRE_FALSE(request.Get(transport::Header::AUTHORIZATION).has_value());
   REQUIRE(request.Get("HOST") == "localhost");
   REQUIRE(request.WantsKeepAlive());

   SECTION("Connection: close opts out") {
      auto const closing = parse("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
      REQUIRE_FALSE(closing.WantsKeepAlive());
   }

   SECTION("HTTP/1.0 closes unless asked to keep alive") {
      auto const legacy = parse("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
      REQUIRE_FALSE(legacy.WantsKeepAlive());

      auto const legacy_keep =
        parse("GET / HTTP/1.0\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
      REQUIRE(legacy_keep.WantsKeepAlive());
   }

   SECTION("methods llhttp does not know are rejected as invalid HTTP") {
      // llhttp validates the method token against its table, so an unknown verb never reaches the
      // mapping: `Method::UNKNOWN` exists for method values a future llhttp adds.
      transport::HttpRequestParser parser{};
      try {
         static_cast<void>(
           parser.Feed(std::span<char const>{"BREW /pot HTTP/1.1\r\nHost: localhost\r\n\r\n"})
         );
         FAIL("llhttp accepted an unknown method");
      } catch (transport::TransportError const& error) {
         REQUIRE(error.Code() == transport::ErrorCode::INVALID_HTTP);
      }
   }
}

TEST_CASE("Parser limits are configurable per request", "[transport]") {
   auto const request = std::string{
     "GET / HTTP/1.1\r\nHost: localhost\r\nX-Padding: " + std::string(64, 'p') + "\r\n\r\n"
   };

   SECTION("default limits accept it") {
      transport::HttpRequestParser parser{};
      REQUIRE(parser.Feed(std::span<char const>{request}) == request.size());
      REQUIRE(parser.Complete());
   }

   SECTION("a smaller header limit rejects it as TooLarge") {
      transport::HttpRequestParser parser{transport::Limits{.header_bytes_ = 32}};
      try {
         static_cast<void>(parser.Feed(std::span<char const>{request}));
         FAIL("a 32 byte header limit accepted a larger header block");
      } catch (transport::TransportError const& error) {
         REQUIRE(error.Code() == transport::ErrorCode::TOO_LARGE);
      }
   }

   SECTION("a smaller body limit rejects a body as TooLarge") {
      transport::HttpRequestParser parser{transport::Limits{.body_bytes_ = 4}};
      std::string const            body{
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\n\r\n12345678"
      };
      try {
         static_cast<void>(parser.Feed(std::span<char const>{body}));
         FAIL("a 4 byte body limit accepted 8 bytes");
      } catch (transport::TransportError const& error) {
         REQUIRE(error.Code() == transport::ErrorCode::TOO_LARGE);
      }
   }

   SECTION("limits carry their documented defaults") {
      transport::Limits const defaults{};
      REQUIRE(defaults.header_bytes_ == 8192);
      REQUIRE(defaults.body_bytes_ == 1024 * 1024);
      REQUIRE(transport::Limits::Local().body_bytes_ < defaults.body_bytes_);
      REQUIRE(transport::Timeouts::Relaxed().header_ > transport::Timeouts::Default().header_);
      REQUIRE(transport::ConnectionPolicy::Default().max_connections_ == 10'000);
   }
}

TEST_CASE("Response builders set consistent status, type and length", "[transport]") {
   SECTION("text") {
      auto const text = transport::HttpResponse::Text(transport::Status::OK, "hello");
      REQUIRE(text.Code() == 200);
      REQUIRE(text.Phrase() == "OK");
      REQUIRE(text.body_ == "hello");
      REQUIRE(
        text.Serialize()
        == "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
           "Content-Length: 5\r\n\r\nhello"
      );
   }

   SECTION("json") {
      auto const json = transport::HttpResponse::Json(transport::Status::CREATED, "{}");
      REQUIRE(
        json.Serialize().starts_with("HTTP/1.1 201 Created\r\nContent-Type: application/json")
      );
   }

   SECTION("empty") {
      auto const empty = transport::HttpResponse::Empty(transport::Status::NO_CONTENT);
      REQUIRE(empty.Serialize() == "HTTP/1.1 204 No Content\r\n\r\n");
   }

   SECTION("redirect normalises a non-3xx status") {
      auto const redirect = transport::HttpResponse::Redirect(transport::Status::OK, "/login");
      REQUIRE(redirect.Code() == 302);
      REQUIRE(redirect.Serialize().find("Location: /login\r\n") != std::string::npos);
   }

   SECTION("SetHeader replaces case-insensitively") {
      transport::HttpResponse response{};
      response.SetHeader("Content-Type", "text/plain").SetHeader("content-type", "text/html");
      REQUIRE(response.headers_.size() == 1);
      REQUIRE(response.headers_.front().second == "text/html");
   }
}
