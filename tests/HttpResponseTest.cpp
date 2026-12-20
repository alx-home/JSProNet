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

#include <jspronet/http/HttpResponse.h>
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <string>

namespace {

constexpr std::uint16_t VENDOR_STATUS_CODE    = 599;
constexpr std::uint16_t NOT_FOUND_STATUS_CODE = 404;

/**
 * @brief Remove the `Date` header, so an exact-byte assertion can ignore it.
 *
 * The serialized response is the wire format and carries a `Date` (RFC 9110 6.6.1), whose value
 * changes every second. Tests that assert every other byte do not want to depend on the clock, and
 * a separate case checks the header itself.
 */
std::string
WithoutDate(std::string serialized) {
   auto const at = serialized.find("Date: ");
   if (at == std::string::npos) {
      return serialized;
   }

   auto const end = serialized.find("\r\n", at);
   if (end == std::string::npos) {
      return serialized;
   }

   serialized.erase(at, end + 2 - at);
   return serialized;
}

}  // namespace

TEST_CASE("HTTP responses serialize headers and binary body lengths", "[transport]") {
   transport::HttpResponse response{
     .status_  = transport::Status::CREATED,
     .headers_ = {{"Content-Type", "application/octet-stream"}, {"Location", "/item/42"}},
     .body_    = std::string{"a\0b", 3}
   };
   REQUIRE(
     WithoutDate(response.Serialize())
     == "HTTP/1.1 201 Created\r\nContent-Type: application/octet-stream\r\n"
        "Location: /item/42\r\nContent-Length: 3\r\n\r\n"
          + std::string{"a\0b", 3}
   );

   response.include_content_length_ = false;
   REQUIRE(
     WithoutDate(response.Serialize())
     == "HTTP/1.1 201 Created\r\nContent-Type: application/octet-stream\r\n"
        "Location: /item/42\r\n\r\n"
          + std::string{"a\0b", 3}
   );
}

TEST_CASE("Content-Length is formatted for every body size", "[transport]") {
   // The length is now written into a stack buffer with `std::to_chars` rather than through
   // `std::to_string`, which is one less allocation per response but also one hand-rolled format.
   // The boundaries that format has to get right: zero digits, a single digit, and a value long
   // enough to cross a digit-count boundary.
   for (auto const size :
        {std::size_t{0},
         std::size_t{1},
         std::size_t{9},
         std::size_t{10},
         std::size_t{99},
         std::size_t{100},
         std::size_t{123456}}) {
      INFO("body size " << size);

      transport::HttpResponse response =
        transport::HttpResponse::Text(transport::Status::OK, std::string(size, 'x'));

      auto const serialized = WithoutDate(response.Serialize());
      auto const expected   = "Content-Length: " + std::to_string(size) + "\r\n";

      REQUIRE(serialized.find(expected) != std::string::npos);
   }
}

TEST_CASE("Every response carries a well-formed Date", "[transport]") {
   // RFC 9110 6.6.1: a server generates a Date on every response except 1xx. Caches and clients use
   // it to age an object, so a missing header is a conformance failure, not a nicety.
   transport::HttpResponse response{};
   auto const              serialized = response.Serialize();

   auto const at = serialized.find("Date: ");
   REQUIRE(at != std::string::npos);
   REQUIRE(at < serialized.find("\r\n\r\n"));

   auto const value = serialized.substr(at + 6, serialized.find("\r\n", at) - at - 6);

   // IMF-fixdate is exactly 29 characters: "Sun, 06 Nov 1994 08:49:37 GMT".
   REQUIRE(value.size() == 29);
   REQUIRE(value.substr(25) == " GMT");

   // The same second must produce the same value, or caching would flap.
   REQUIRE(response.Serialize().find("Date: " + value) != std::string::npos);

   SECTION("a caller-supplied Date is not duplicated") {
      response.headers_.emplace_back("Date", "Sun, 06 Nov 1994 08:49:37 GMT");
      auto const custom = response.Serialize();
      REQUIRE(custom.find("Date: Sun, 06 Nov 1994 08:49:37 GMT") != std::string::npos);

      // Exactly one Date line, whatever its value.
      auto count = std::size_t{0};
      for (auto pos = custom.find("Date: "); pos != std::string::npos;
           pos      = custom.find("Date: ", pos + 1)) {
         ++count;
      }
      REQUIRE(count == 1);
   }

   SECTION("interim responses carry none") {
      response.status_ = transport::Status::CONTINUE;
      REQUIRE(response.Serialize().find("Date: ") == std::string::npos);
   }
}

TEST_CASE("HTTP responses reject status and header injection", "[transport]") {
   transport::HttpResponse response;
   SECTION("reason phrase with a newline") {
      response.status_text_ = "OK\r\nInjected: value";
      REQUIRE_THROWS_WITH(response.Serialize(), "Invalid HTTP reason phrase");
   }
   SECTION("custom reason phrase") {
      response.status_      = transport::Status::IM_A_TEAPOT;
      response.status_text_ = "Short and stout";
      REQUIRE(response.Serialize().starts_with("HTTP/1.1 418 Short and stout\r\n"));
   }
   SECTION("vendor status code") {
      response.status_code_ = VENDOR_STATUS_CODE;
      REQUIRE(response.Serialize().starts_with("HTTP/1.1 599 Unknown\r\n"));
   }
   SECTION("an overridden code keeps its registered phrase") {
      // `status_code_` wins over `status_`, and a code that names a status must still produce the
      // phrase for that status rather than the generic fallback.
      response.status_code_ = NOT_FOUND_STATUS_CODE;
      REQUIRE(response.Serialize().starts_with("HTTP/1.1 404 Not Found\r\n"));
   }
   SECTION("empty header name") {
      response.headers_.emplace_back("", "value");
      REQUIRE_THROWS_WITH(response.Serialize(), "Invalid HTTP response header");
   }
   SECTION("header name with a colon") {
      response.headers_.emplace_back("Name:Injected", "value");
      REQUIRE_THROWS_WITH(response.Serialize(), "Invalid HTTP response header");
   }
   SECTION("header name with a newline") {
      response.headers_.emplace_back("Name\nInjected", "value");
      REQUIRE_THROWS_WITH(response.Serialize(), "Invalid HTTP response header");
   }
   SECTION("header value with a newline") {
      response.headers_.emplace_back("Name", "value\r\nInjected: value");
      REQUIRE_THROWS_WITH(response.Serialize(), "Invalid HTTP response header");
   }
}

TEST_CASE("The named builders fill in only what they were given", "[transport]") {
   SECTION("With without a content type omits the header") {
      auto const response = transport::HttpResponse::With(transport::Status::OK, "body", "");

      REQUIRE(response.body_ == "body");
      for (auto const& [name, value] : response.headers_) {
         REQUIRE_FALSE(transport::EqualsAsciiNoCase(name, "Content-Type"));
      }
   }

   SECTION("Redirect keeps a 3xx status and replaces anything else") {
      REQUIRE(
        transport::HttpResponse::Redirect(transport::Status::MOVED_PERMANENTLY, "/new").status_
        == transport::Status::MOVED_PERMANENTLY
      );
      REQUIRE(
        transport::HttpResponse::Redirect(transport::Status::OK, "/new").status_
        == transport::Status::FOUND
      );
      REQUIRE(
        transport::HttpResponse::Redirect(transport::Status::NOT_FOUND, "/new").status_
        == transport::Status::FOUND
      );
   }
}
