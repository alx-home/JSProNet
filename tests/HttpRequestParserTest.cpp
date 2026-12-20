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

#include <jspronet/http/HttpRequestParser.h>
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <string>

TEST_CASE(
  "HTTP request parsing handles fragmented headers and preserves upgrade bytes",
  "[transport]"
) {
   transport::HttpRequestParser parser;
   std::string const            request =
     "GET /?alive=1 HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
     "Upgrade: websocket\r\nX-Empty:\r\nX-Test: first\r\nX-Test: second\r\n\r\n";

   for (std::size_t i = 0; i < request.size(); ++i) {
      REQUIRE(parser.Feed(std::span<char const>{request}.subspan(i, 1)) == 1);
   }
   REQUIRE(parser.Complete());
   auto const& parsed = parser.Request();
   REQUIRE(parsed.method_ == transport::Method::GET);
   REQUIRE(parsed.target_ == "/?alive=1");
   REQUIRE(parsed.major_ == 1);
   REQUIRE(parsed.minor_ == 1);
   REQUIRE(parsed.upgrade_);
   REQUIRE(parsed.headers_.size() == 6);
   REQUIRE(parsed.headers_.at(3).first == "X-Empty");
   REQUIRE(parsed.headers_.at(3).second.empty());
   REQUIRE(parsed.headers_.at(5).second == "second");

   transport::HttpRequestParser combined;
   auto const                   input = request + "frame bytes";
   REQUIRE(combined.Feed(std::span<char const>{input}) == request.size());
   REQUIRE(combined.Complete());
   REQUIRE_THROWS_AS(combined.Feed(std::span<char const>{input}), std::logic_error);
}

TEST_CASE("HTTP request parsing validates lengths and syntax", "[transport]") {
   transport::HttpRequestParser body;
   std::string const            message =
     "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\ntestNEXT";
   REQUIRE(body.Feed(std::span<char const>{message}) == message.size() - 4);
   REQUIRE(body.Complete());
   REQUIRE(body.Request().method_ == transport::Method::POST);
   REQUIRE_FALSE(body.Request().upgrade_);

   transport::HttpRequestParser invalid;
   std::string const            malformed = "GET / HTTP/1.1\r\nBad Header: x\r\n\r\n";
   REQUIRE_THROWS_AS(invalid.Feed(std::span<char const>{malformed}), std::runtime_error);

   transport::HttpRequestParser ambiguous;
   std::string const            conflicting =
     "POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
   REQUIRE_THROWS_AS(ambiguous.Feed(std::span<char const>{conflicting}), std::runtime_error);

   transport::HttpRequestParser too_large;
   std::string const            large_header = "GET / HTTP/1.1\r\nX: " + std::string(8192, 'x');
   REQUIRE_THROWS_AS(too_large.Feed(std::span<char const>{large_header}), std::runtime_error);

   transport::HttpRequestParser exact_header;
   std::string const            prefix = "GET / HTTP/1.1\r\nX: ";
   std::string const            suffix = "\r\n\r\n";
   std::string const            header =
     prefix + std::string(8192 - prefix.size() - suffix.size(), 'x') + suffix;
   REQUIRE(exact_header.Feed(std::span<char const>{header}) == header.size());
   REQUIRE(exact_header.Complete());

   transport::HttpRequestParser large_body;
   std::string const            large_message =
     "POST / HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n" + std::string(1048577, 'x');
   REQUIRE_THROWS_AS(large_body.Feed(std::span<char const>{large_message}), std::runtime_error);

   // The declared length is rejected as soon as the headers are complete, without waiting for a
   // single body byte: an announced oversized upload must not cost the server a body read or hold
   // the connection until the body deadline.
   transport::HttpRequestParser declared_too_large;
   std::string const            declared_only =
     "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048577\r\n\r\n";
   REQUIRE_THROWS_AS(
     declared_too_large.Feed(std::span<char const>{declared_only}), std::runtime_error
   );
   REQUIRE_FALSE(declared_too_large.Complete());

   transport::HttpRequestParser large_trailer;
   std::string const trailers = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: "
                                + std::string(8192, 'x') + "\r\n\r\n";
   REQUIRE_THROWS_AS(large_trailer.Feed(std::span<char const>{trailers}), std::runtime_error);
}

TEST_CASE("HTTP request parsing handles incomplete input and chunked trailers", "[transport]") {
   transport::HttpRequestParser parser;
   REQUIRE_THROWS_AS(parser.Request(), std::logic_error);
   // `Headers()` is the pre-body view an `Expect: 100-continue` decision uses, so it has its own
   // guard: before the header block ends there is nothing to hand over.
   REQUIRE_THROWS_AS(parser.Headers(), std::logic_error);
   REQUIRE(parser.Feed(std::span<char const>{}) == 0);
   REQUIRE_FALSE(parser.Complete());

   std::string const request =
     "POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
     "4\r\ntest\r\n0\r\nX-Checksum: ok\r\n\r\n";
   REQUIRE(parser.Feed(std::span<char const>{request}) == request.size());
   REQUIRE(parser.Complete());
   REQUIRE(parser.Request().method_ == transport::Method::POST);
   REQUIRE(parser.Request().target_ == "/upload");
}

TEST_CASE("HTTP request parsing enforces trailer limits on names and values", "[transport]") {
   std::string const prefix = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";

   SECTION("oversized trailer name") {
      transport::HttpRequestParser parser;
      auto const                   request = prefix + std::string(8193, 'X') + ": value\r\n\r\n";
      REQUIRE_THROWS_WITH(
        parser.Feed(std::span<char const>{request}), "HTTP request trailers exceed the size limit"
      );
   }
   SECTION("oversized trailer value") {
      transport::HttpRequestParser parser;
      auto const                   request = prefix + "X: " + std::string(8192, 'x') + "\r\n\r\n";
      REQUIRE_THROWS_WITH(
        parser.Feed(std::span<char const>{request}), "HTTP request trailers exceed the size limit"
      );
   }
}

TEST_CASE("A chunked body over the limit is refused as it arrives", "[transport]") {
   // A declared `Content-Length` is checked when the headers complete; a chunked body has no
   // declared size, so the limit can only be enforced on the bytes that actually arrive.
   constexpr std::size_t SMALL_BODY_LIMIT = 8;

   transport::Limits limits{};
   limits.body_bytes_ = SMALL_BODY_LIMIT;

   transport::HttpRequestParser parser{limits};
   std::string const            request = "POST / HTTP/1.1\r\nHost: localhost\r\n"
                                          "Transfer-Encoding: chunked\r\n\r\n9\r\n123456789\r\n0\r\n\r\n";

   REQUIRE_THROWS_WITH(
     parser.Feed(std::span<char const>{request}), "HTTP request body exceeds the size limit"
   );
}

TEST_CASE("Keep-alive defaults follow the HTTP version", "[transport]") {
   transport::HttpRequest request{};
   request.major_ = 1;
   request.minor_ = 0;

   // HTTP/1.0 closes by default; only an explicit keep-alive token keeps the connection open.
   REQUIRE_FALSE(request.WantsKeepAlive());
   request.headers_ = {{"Connection", "keep-alive"}};
   REQUIRE(request.WantsKeepAlive());

   // HTTP/1.1 (and anything newer) keeps the connection open unless it is told to close.
   request.major_   = 1;
   request.minor_   = 1;
   request.headers_ = {};
   REQUIRE(request.WantsKeepAlive());
   request.headers_ = {{"Connection", "close"}};
   REQUIRE_FALSE(request.WantsKeepAlive());

   request.major_   = 2;
   request.minor_   = 0;
   request.headers_ = {};
   REQUIRE(request.WantsKeepAlive());
   request.headers_ = {{"Connection", "close"}};
   REQUIRE_FALSE(request.WantsKeepAlive());
}
