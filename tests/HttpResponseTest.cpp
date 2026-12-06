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

#include <jspronet/HttpResponse.h>
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <string>

TEST_CASE("HTTP responses serialize headers and binary body lengths", "[transport]") {
   transport::HttpResponse response{
     .status_  = "201 Created",
     .headers_ = {{"Content-Type", "application/octet-stream"}, {"Location", "/item/42"}},
     .body_    = std::string{"a\0b", 3}
   };
   REQUIRE(
     response.Serialize()
     == "HTTP/1.1 201 Created\r\nContent-Type: application/octet-stream\r\n"
        "Location: /item/42\r\nContent-Length: 3\r\n\r\n"
          + std::string{"a\0b", 3}
   );

   response.include_content_length_ = false;
   REQUIRE(
     response.Serialize()
     == "HTTP/1.1 201 Created\r\nContent-Type: application/octet-stream\r\n"
        "Location: /item/42\r\n\r\n"
          + std::string{"a\0b", 3}
   );
}

TEST_CASE("HTTP responses reject status and header injection", "[transport]") {
   transport::HttpResponse response;
   SECTION("status with a newline") {
      response.status_ = "200 OK\r\nInjected: value";
      REQUIRE_THROWS_WITH(response.Serialize(), "Invalid HTTP status line");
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
