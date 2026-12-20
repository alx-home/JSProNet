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
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/core/Observability.h>
#include <jspronet/core/Types.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_tostring.hpp>

#include <bit>
#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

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

namespace {

constexpr std::size_t   KIB                 = 1024;
constexpr std::size_t   MIB                 = KIB * KIB;
constexpr std::size_t   SMALL_HEADER_LIMIT  = 32;
constexpr unsigned char PRINTABLE_ASCII_MIN = 0x20;
constexpr unsigned char PRINTABLE_ASCII_MAX = 0x7e;
constexpr std::uint16_t HTTP_STATUS_MIN     = 100;
constexpr std::uint16_t HTTP_STATUS_MAX     = 599;

/**
 * @brief Build an enum from its raw representation, including values with no enumerator.
 *
 * @tparam ENUM Enum type to produce.
 * @tparam RAW Integer type with the same size as @p ENUM.
 * @param raw Bit pattern of the value.
 *
 * @return The enum value with those bits.
 */
template <typename ENUM, typename RAW>
[[nodiscard]] ENUM
FromRaw(RAW raw) noexcept {
   return std::bit_cast<ENUM>(raw);
}

}  // namespace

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

   SECTION("an out-of-range status has no phrase") {
      // The switch covers every enumerator; the trailing fallback keeps a value that was never
      // meant to exist - a cast from an int, a corrupted field - from reading past the table.
      REQUIRE(transport::ReasonPhrase(FromRaw<transport::Status>(std::uint16_t{999})) == "Unknown");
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
   // Out of range: an unnamed method has no token, and the table must not be overrun.
   REQUIRE(
     transport::MethodName(FromRaw<transport::Method>(static_cast<std::uint8_t>(999))).empty()
   );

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
   // Out of range: nothing names it, and the table must not be read past its end.
   REQUIRE(
     transport::HeaderName(FromRaw<transport::Header>(static_cast<std::uint8_t>(999))).empty()
   );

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

   constexpr std::size_t      EIGHT_KIB = 8 * KIB;
   transport::ByteLimit const implicit  = EIGHT_KIB;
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

   SECTION("an out-of-range code is named Unknown") {
      // The switch is exhaustive over the enumerators; the fallback exists so a cast-from-int code
      // produces a readable log line instead of undefined behaviour.
      auto const unknown = FromRaw<transport::ErrorCode>(999);
      REQUIRE(transport::ErrorCodeName(unknown) == "Unknown");
   }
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
   REQUIRE_FALSE(request.Get("X-Absent").has_value());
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
      transport::HttpRequestParser parser{transport::Limits{.header_bytes_ = SMALL_HEADER_LIMIT}};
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
      REQUIRE(defaults.body_bytes_ == MIB);
      REQUIRE(transport::Limits::Local().body_bytes_ < defaults.body_bytes_);
      REQUIRE(transport::Timeouts::Relaxed().header_ > transport::Timeouts::Default().header_);
      REQUIRE(transport::ConnectionPolicy::Default().max_connections_ == 10'000);
   }
}

TEST_CASE("Response builders set consistent status, type and length", "[transport]") {
   // The `Date` header changes every second, so an exact-byte assertion strips it first; a
   // dedicated case in `http_response_test` checks the header itself.
   auto const without_date = [](std::string serialized) {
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
   };

   SECTION("text") {
      auto const text = transport::HttpResponse::Text(transport::Status::OK, "hello");
      REQUIRE(text.Code() == 200);
      REQUIRE(text.Phrase() == "OK");
      REQUIRE(text.body_ == "hello");
      REQUIRE(
        without_date(text.Serialize())
        == "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
           "Content-Length: 5\r\n\r\nhello"
      );
   }

   SECTION("json") {
      auto const json = transport::HttpResponse::Json(transport::Status::CREATED, "{}");
      // `Date` sits between the status line and the entity headers, so the check is on the parts
      // rather than on one contiguous prefix.
      REQUIRE(json.Serialize().starts_with("HTTP/1.1 201 Created\r\n"));
      REQUIRE(json.Serialize().find("Content-Type: application/json\r\n") != std::string::npos);
      REQUIRE(json.Serialize().find("Content-Length: 2\r\n") != std::string::npos);
   }

   SECTION("empty") {
      auto const empty = transport::HttpResponse::Empty(transport::Status::NO_CONTENT);
      REQUIRE(without_date(empty.Serialize()) == "HTTP/1.1 204 No Content\r\n\r\n");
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

namespace {

/** @brief Whether every character of @p text is printable ASCII and not a control character. */
bool
IsPrintablePhrase(std::string_view text) {
   if (text.empty()) {
      return false;
   }
   for (char const character : text) {
      auto const code = static_cast<unsigned char>(character);
      if (code < PRINTABLE_ASCII_MIN || code > PRINTABLE_ASCII_MAX) {
         return false;
      }
   }
   // A reason phrase is a single line with no surrounding noise: a stray space is invisible in a
   // response line but shows up here.
   return text.front() != ' ' && text.back() != ' ';
}

/** @brief Whether @p text is a lowercase HTTP field name token (RFC 9110 5.1). */
bool
IsLowercaseToken(std::string_view text) {
   if (text.empty()) {
      return false;
   }
   for (char const character : text) {
      bool const valid = (character >= 'a' && character <= 'z')
                         || (character >= '0' && character <= '9') || character == '-';
      if (!valid) {
         return false;
      }
   }
   return true;
}

/** @brief Whether @p text is a lowercase snake_case identifier, as metric names are. */
bool
IsSnakeIdentifier(std::string_view text) {
   if (text.empty()) {
      return false;
   }
   for (char const character : text) {
      bool const valid = (character >= 'a' && character <= 'z')
                         || (character >= '0' && character <= '9') || character == '_';
      if (!valid) {
         return false;
      }
   }
   // No leading, trailing or doubled separator: `_a`, `a_` and `a__b` are not identifiers.
   return text.front() != '_' && text.back() != '_' && text.find("__") == std::string_view::npos;
}

}  // namespace

TEST_CASE("Every status code has a canonical phrase and round-trips", "[transport]") {
   // A reason phrase is the human-readable half of the status line, and a typo there is invisible
   // to every test that only checks numeric codes. This walks the whole table instead: every code
   // the library names must produce a well-formed phrase, map back to itself, and classify
   // consistently with its number.
   std::set<std::string_view> phrases{};
   std::size_t                named = 0;

   for (std::uint16_t code = HTTP_STATUS_MIN; code <= HTTP_STATUS_MAX; ++code) {
      auto const status = transport::FromCode(code);
      if (!status) {
         continue;
      }

      ++named;
      INFO("status code " << code);

      REQUIRE(transport::ToCode(*status) == code);

      auto const phrase = transport::ReasonPhrase(*status);
      REQUIRE(IsPrintablePhrase(phrase));
      REQUIRE(phrase.find('\r') == std::string_view::npos);
      REQUIRE(phrase.find('\n') == std::string_view::npos);

      // Distinct codes must not share a phrase, or logs and metrics become ambiguous.
      REQUIRE(phrases.insert(phrase).second);

      REQUIRE(transport::StatusClass(*status) == static_cast<std::uint16_t>(code / 100));

      // RFC 9110 6.4.1: these are the only statuses that must never carry a body.
      bool const expect_bodyless = code == 204 || code == 304 || (code >= 100 && code < 200);
      REQUIRE(transport::IsBodyless(*status) == expect_bodyless);

      // `<code> <phrase>` is what actually goes on the wire, so parse it back.
      auto const line = std::to_string(code) + " " + std::string{phrase};
      REQUIRE(transport::ParseStatusCode(line) == code);
   }

   REQUIRE(named >= 60);
}

TEST_CASE("Every method and header name is a unique, well-formed token", "[transport]") {
   std::set<std::string_view> method_tokens{};
   for (std::uint8_t raw = 0; raw < static_cast<std::uint8_t>(transport::Method::UNKNOWN); ++raw) {
      auto const method = static_cast<transport::Method>(raw);
      auto const token  = transport::MethodName(method);
      INFO("method index " << static_cast<int>(raw));

      // RFC 9110 9.1: a method token is uppercase letters, digits and the tchar punctuation.
      REQUIRE_FALSE(token.empty());
      REQUIRE(token.find(' ') == std::string_view::npos);
      REQUIRE(token.front() != '-');
      REQUIRE(method_tokens.insert(token).second);
      REQUIRE(transport::MethodFromName(token) == method);
   }

   std::set<std::string_view> header_names{};
   for (std::uint8_t raw = 0; raw < static_cast<std::uint8_t>(transport::Header::COUNT); ++raw) {
      auto const header = static_cast<transport::Header>(raw);
      auto const name   = transport::HeaderName(header);
      INFO("header index " << static_cast<int>(raw));

      REQUIRE(IsLowercaseToken(name));
      REQUIRE(header_names.insert(name).second);
   }

   REQUIRE(header_names.size() >= 20);
}

TEST_CASE("Every error code and metric has a distinct, stable name", "[transport]") {
   // Names end up in logs and in dashboards, so a duplicate or an empty one is a real defect
   // rather than a cosmetic one.
   std::set<std::string_view> error_names{};
   for (int raw = 0; raw <= static_cast<int>(transport::ErrorCode::SYSTEM); ++raw) {
      auto const code = static_cast<transport::ErrorCode>(raw);
      auto const name = transport::ErrorCodeName(code);
      INFO("error code index " << raw);

      REQUIRE(IsPrintablePhrase(name));
      REQUIRE(error_names.insert(name).second);

      // `StatusFor` answers only for failures a peer can still be told about; every other code
      // means the connection is already gone, so the exact set is part of the contract.
      auto const status = transport::StatusFor(code);
      switch (code) {
         case transport::ErrorCode::INVALID_HTTP:
         case transport::ErrorCode::INVALID_UPGRADE:
         case transport::ErrorCode::INVALID_FRAME:
            REQUIRE(status == transport::Status::BAD_REQUEST);
            break;

         case transport::ErrorCode::TOO_LARGE:
            REQUIRE(status == transport::Status::CONTENT_TOO_LARGE);
            break;

         case transport::ErrorCode::TIMEOUT:
            REQUIRE(status == transport::Status::REQUEST_TIMEOUT);
            break;

         case transport::ErrorCode::UNAVAILABLE:
            REQUIRE(status == transport::Status::SERVICE_UNAVAILABLE);
            break;

         default:
            REQUIRE_FALSE(status.has_value());
            break;
      }
   }

   std::set<std::string_view> metric_names{};
   for (std::uint8_t raw = 0; raw < static_cast<std::uint8_t>(transport::Metric::COUNT); ++raw) {
      auto const metric = static_cast<transport::Metric>(raw);
      auto const name   = transport::MetricName(metric);
      INFO("metric index " << static_cast<int>(raw));

      REQUIRE(IsSnakeIdentifier(name));
      REQUIRE(metric_names.insert(name).second);
   }

   std::set<std::string_view> level_names{};
   for (int raw = 0; raw <= static_cast<int>(transport::LogLevel::ERR); ++raw) {
      auto const level = static_cast<transport::LogLevel>(raw);
      auto const name  = transport::LogLevelName(level);
      INFO("log level index " << raw);

      REQUIRE(IsPrintablePhrase(name));
      REQUIRE(level_names.insert(name).second);
   }

   REQUIRE(level_names.size() == 4);

   SECTION("an out-of-range metric or level still names something") {
      // Both tables are indexed by enumerator, so the fallback is what keeps a bad cast from
      // reading past the end. The level fallback picks the least alarming name on purpose.
      REQUIRE(transport::MetricName(static_cast<transport::Metric>(999)).empty());
      REQUIRE(transport::LogLevelName(static_cast<transport::LogLevel>(999)) == "INFO");
   }
}
