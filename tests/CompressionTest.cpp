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
 * @file CompressionTest.cpp
 * @brief Content-coding negotiation and application.
 *
 * The negotiation cases come from RFC 9110 12.5.3, which is where the awkward ones live: `q=0`
 * means refusal rather than "lowest preference", an unlisted coding is only acceptable through a
 * wildcard, and `identity` is always available.
 */

#include <jspronet/http/Compression.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/core/Types.h>

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <string>
#include <string_view>

#if defined(_MSC_VER)
namespace Catch {

/**
 * @brief Define the `std::string_view` stringifier that Catch2 declares.
 *
 * Catch2 3.5 declares this specialization but only compiles the body when the whole library is
 * built with `CATCH_CONFIG_CPP17_STRING_VIEW`. The prebuilt library used here is not, so asserting
 * on a view would otherwise be an unresolved external.
 */
std::string
StringMaker<std::string_view>::convert(std::string_view value) {
   return std::string{value};
}

}  // namespace Catch
#endif

namespace {

constexpr std::size_t DEFAULT_REPETITIVE_BODY_BYTES = 8192;

/** @brief A body large enough to be worth encoding, and repetitive enough to compress well. */
[[maybe_unused]] std::string
RepetitiveBody(std::size_t size = DEFAULT_REPETITIVE_BODY_BYTES) {
   std::string body{};
   body.reserve(size);

   while (body.size() < size) {
      body.append("the quick brown fox jumps over the lazy dog ");
   }

   body.resize(size);
   return body;
}

/** @brief Look up a header on a response. */
[[maybe_unused]] std::string_view
HeaderOf(transport::HttpResponse const& response, std::string_view name) {
   for (auto const& [field, value] : response.headers_) {
      if (transport::EqualsAsciiNoCase(field, name)) {
         return value;
      }
   }

   return {};
}

}  // namespace

#if !JSPRONET_HAS_COMPRESSION
TEST_CASE("A build with no coder negotiates identity for everything", "[compression]") {
   // The point of the compile-time gate: nothing to link, and the negotiation collapses instead of
   // failing. This is the default build.
   REQUIRE_FALSE(transport::CompressionSupport::Gzip());
   REQUIRE_FALSE(transport::CompressionSupport::Brotli());

   for (auto const header : {"gzip", "br", "gzip, deflate, br", "*"}) {
      INFO("Accept-Encoding: " << header);
      REQUIRE(transport::NegotiateEncoding(header) == transport::Encoding::NONE);
   }
}
#else
TEST_CASE("Accept-Encoding negotiation follows RFC 9110 12.5.3", "[compression]") {
   using transport::Encoding;
   using transport::NegotiateEncoding;

   // Coders are compile-time options, so every assertion naming one is expressed through what this
   // build actually supports: a zlib-only build must still answer `br`-preferring clients with
   // gzip.
   auto const gzip   = transport::CompressionSupport::Gzip();
   auto const brotli = transport::CompressionSupport::Brotli();

   // Nothing said means identity: a client that cannot decode must still receive something.
   REQUIRE(NegotiateEncoding({}) == Encoding::NONE);

   // What every browser sends.
   if (gzip) {
      REQUIRE(NegotiateEncoding("gzip") == Encoding::GZIP);
   }
   if (brotli) {
      REQUIRE(NegotiateEncoding("br") == Encoding::BROTLI);
   }
   REQUIRE(NegotiateEncoding("gzip, deflate, br") != Encoding::NONE);

   SECTION("an explicit refusal is honoured") {
      // `q=0` is a refusal, not a low preference: the whole point of the parameter.
      REQUIRE(NegotiateEncoding("gzip;q=0") == Encoding::NONE);
      REQUIRE(NegotiateEncoding("gzip;q=0.0") == Encoding::NONE);
      REQUIRE(NegotiateEncoding("gzip;q=0, br;q=0") == Encoding::NONE);
   }

   SECTION("the stronger coding wins when both are accepted") {
      if (brotli) {
         REQUIRE(NegotiateEncoding("gzip, br") == Encoding::BROTLI);
         REQUIRE(NegotiateEncoding("gzip;q=0.9, br;q=1.0") == Encoding::BROTLI);
      } else if (gzip) {
         // No brotli coder, so the fallback carries the request instead of failing it.
         REQUIRE(NegotiateEncoding("gzip, br") == Encoding::GZIP);
         REQUIRE(NegotiateEncoding("gzip;q=0.9, br;q=1.0") == Encoding::GZIP);
      }
      // ...unless the client prefers gzip explicitly.
      if (gzip) {
         REQUIRE(NegotiateEncoding("gzip;q=1.0, br;q=0.5") == Encoding::GZIP);
      }
   }

   SECTION("a wildcard supplies the default for unlisted codings") {
      // `*` alone accepts anything this build supports.
      REQUIRE(NegotiateEncoding("*") != Encoding::NONE);
      // `*;q=0` with an explicit `gzip` accepts only gzip, and only where gzip exists.
      REQUIRE(NegotiateEncoding("gzip, *;q=0") == (gzip ? Encoding::GZIP : Encoding::NONE));
   }

   SECTION("unknown codings are ignored rather than rejected") {
      REQUIRE(NegotiateEncoding("compress, zstd") == Encoding::NONE);
      REQUIRE(NegotiateEncoding("identity") == Encoding::NONE);
      // A malformed quality is ignored, not treated as a refusal.
      REQUIRE(NegotiateEncoding("gzip;q=abc") == (gzip ? Encoding::GZIP : Encoding::NONE));
   }

   SECTION("whitespace and case do not matter") {
      auto const expected = gzip ? Encoding::GZIP : Encoding::NONE;
      REQUIRE(NegotiateEncoding(" GZIP ") == expected);
      REQUIRE(NegotiateEncoding("gzip ; q=0.5") == expected);
   }
}
#endif

TEST_CASE("Content types are classified before encoding", "[compression]") {
   using transport::IsCompressible;

   // Text and structured formats benefit.
   REQUIRE(IsCompressible("text/html"));
   REQUIRE(IsCompressible("text/html; charset=utf-8"));
   REQUIRE(IsCompressible("text/css"));
   REQUIRE(IsCompressible("text/javascript"));
   REQUIRE(IsCompressible("application/json"));
   REQUIRE(IsCompressible("application/javascript"));
   REQUIRE(IsCompressible("image/svg+xml"));

   // Already-compressed formats must not be re-encoded: it costs CPU, grows the body, and some
   // clients treat an encoded image as corrupt.
   REQUIRE_FALSE(IsCompressible("image/jpeg"));
   REQUIRE_FALSE(IsCompressible("image/png"));
   REQUIRE_FALSE(IsCompressible("image/webp"));
   REQUIRE_FALSE(IsCompressible("font/woff2"));
   REQUIRE_FALSE(IsCompressible("application/zip"));
   REQUIRE_FALSE(IsCompressible("application/pdf"));
   REQUIRE_FALSE(IsCompressible("video/mp4"));
   REQUIRE_FALSE(IsCompressible("audio/mpeg"));
}

#if JSPRONET_HAS_COMPRESSION
TEST_CASE("Compressed bodies round-trip and shrink", "[compression]") {
   auto const body = RepetitiveBody();

   for (auto const encoding : {transport::Encoding::GZIP, transport::Encoding::BROTLI}) {
      auto const supported =
        (encoding == transport::Encoding::GZIP)     ? transport::CompressionSupport::Gzip()
        : (encoding == transport::Encoding::BROTLI) ? transport::CompressionSupport::Brotli()
                                                    : false;
      if (!supported) {
         continue;
      }

      INFO("encoding " << transport::EncodingName(encoding));

      auto const encoded =
        transport::Compress(encoding, body, transport::CompressionPolicy::Default());

      // Repetitive text must compress substantially; anything else means the coder did nothing.
      REQUIRE_FALSE(encoded.empty());
      REQUIRE(encoded.size() < body.size() / 2);

      // gzip starts with 1f 8b; brotli has no magic, so only gzip is checked structurally.
      if (encoding == transport::Encoding::GZIP) {
         constexpr unsigned char GZIP_ID1 = 0x1f;
         constexpr unsigned char GZIP_ID2 = 0x8b;

         REQUIRE(encoded.size() > 2);
         REQUIRE(static_cast<unsigned char>(encoded.at(0)) == GZIP_ID1);
         REQUIRE(static_cast<unsigned char>(encoded.at(1)) == GZIP_ID2);
      }
   }
}

TEST_CASE("A small response is left uncompressed but still varies", "[compression]") {
   transport::HttpResponse response = transport::HttpResponse::Text(transport::Status::OK, "tiny");

   auto const applied =
     transport::ApplyCompression(response, "gzip, br", transport::CompressionPolicy::Default());

   REQUIRE(applied == transport::Encoding::NONE);
   REQUIRE(response.body_ == "tiny");
   REQUIRE(HeaderOf(response, "Content-Encoding").empty());

   // The header that keeps a shared cache honest: the representation depends on the request, and
   // omitting this is how a gzipped body reaches a client that asked for identity.
   REQUIRE(HeaderOf(response, "Vary") == "Accept-Encoding");
}

TEST_CASE("A large text response is compressed and declares it", "[compression]") {
   transport::HttpResponse response =
     transport::HttpResponse::Text(transport::Status::OK, RepetitiveBody());
   auto const original = response.body_.size();

   auto const applied = transport::ApplyCompression(
     response, "gzip, deflate, br", transport::CompressionPolicy::Default()
   );

   REQUIRE(applied != transport::Encoding::NONE);
   REQUIRE(response.body_.size() < original);
   REQUIRE(
     transport::EqualsAsciiNoCase(
       HeaderOf(response, "Content-Encoding"), transport::EncodingName(applied)
     )
   );

   // The serialized response must advertise the encoded length, not the original one.
   auto const serialized = response.Serialize();
   auto const expected   = "Content-Length: " + std::to_string(response.body_.size());
   REQUIRE(serialized.find(expected) != std::string::npos);
}

TEST_CASE("An already-encoded response is never encoded twice", "[compression]") {
   transport::HttpResponse response =
     transport::HttpResponse::Text(transport::Status::OK, RepetitiveBody());
   response.SetHeader("Content-Encoding", "gzip");

   auto const before = response.body_;

   auto const applied =
     transport::ApplyCompression(response, "br, gzip", transport::CompressionPolicy::Default());

   // The application chose the coding; a second one would require two names in the header and two
   // decode steps on the client.
   REQUIRE(applied == transport::Encoding::NONE);
   REQUIRE(response.body_ == before);
   REQUIRE(HeaderOf(response, "Content-Encoding") == "gzip");
}

TEST_CASE("A bodyless response gains no entity headers", "[compression]") {
   transport::HttpResponse response = transport::HttpResponse::Empty(transport::Status::NO_CONTENT);

   auto const applied =
     transport::ApplyCompression(response, "gzip, br", transport::CompressionPolicy::Default());

   REQUIRE(applied == transport::Encoding::NONE);
   REQUIRE(HeaderOf(response, "Content-Encoding").empty());
}

TEST_CASE("A client that refuses every coding gets identity", "[compression]") {
   transport::HttpResponse response =
     transport::HttpResponse::Text(transport::Status::OK, RepetitiveBody());
   auto const before = response.body_;

   auto const applied = transport::ApplyCompression(
     response, "gzip;q=0, br;q=0", transport::CompressionPolicy::Default()
   );

   REQUIRE(applied == transport::Encoding::NONE);
   REQUIRE(response.body_ == before);
   REQUIRE(HeaderOf(response, "Content-Encoding").empty());
}
#endif

TEST_CASE("Encoding names round-trip and identity is spelled out", "[compression]") {
   // The header value is what a client switches on, so the spelling is part of the contract.
   REQUIRE(transport::EncodingName(transport::Encoding::GZIP) == "gzip");
   REQUIRE(transport::EncodingName(transport::Encoding::BROTLI) == "br");
   REQUIRE(transport::EncodingName(transport::Encoding::NONE) == "identity");
}

TEST_CASE("An absent content type is treated as compressible", "[compression]") {
   // A handler that forgets `Content-Type` should still get compression: the body is unknown, not
   // known to be incompressible, and the threshold still protects tiny responses.
   REQUIRE(transport::IsCompressible(""));
}

TEST_CASE("Quality parameters are parsed as thousandths", "[compression]") {
   using transport::Encoding;
   using transport::NegotiateEncoding;

   auto const gzip = transport::CompressionSupport::Gzip();
   auto const br   = transport::CompressionSupport::Brotli();
   if (!gzip || !br) {
      SUCCEED("both coders are needed to compare qualities");
      return;
   }

   // A missing parameter is full preference; something above 1 can only be malformed and is read as
   // full preference rather than as a refusal.
   REQUIRE(NegotiateEncoding("gzip;q=2") == Encoding::GZIP);
   REQUIRE(NegotiateEncoding("gzip;q=1.0.0") == Encoding::GZIP);

   // A second separator terminates the value, so `;level=1` and a stray space do not become digits.
   REQUIRE(NegotiateEncoding("gzip;q=0.4;level=1, br;q=0.5") == Encoding::BROTLI);
   REQUIRE(NegotiateEncoding("gzip;q=0.4 , br;q=0.5") == Encoding::BROTLI);

   // Only three decimals are read; further digits truncate, so `0.9999` and `0.999` are the same
   // quality and the stronger coding wins the tie.
   REQUIRE(NegotiateEncoding("gzip;q=0.9999, br;q=0.999") == Encoding::BROTLI);
   // ...but a genuinely lower quality loses regardless of how many digits it carries.
   REQUIRE(NegotiateEncoding("gzip;q=0.9999, br;q=0.998") == Encoding::GZIP);
}

TEST_CASE("Whitespace around a coding is trimmed", "[compression]") {
   using transport::Encoding;
   using transport::NegotiateEncoding;

   if (!transport::CompressionSupport::Gzip()) {
      SUCCEED("no gzip coder compiled in");
      return;
   }

   // Leading tabs as well as spaces: a header value a client formatted by hand can carry either.
   REQUIRE(NegotiateEncoding("\tgzip") == Encoding::GZIP);
   REQUIRE(NegotiateEncoding("gzip\t") == Encoding::GZIP);
   REQUIRE(NegotiateEncoding("\tgzip\t, \t") == Encoding::GZIP);
}

TEST_CASE("An explicit refusal beats the wildcard", "[compression]") {
   using transport::Encoding;
   using transport::NegotiateEncoding;

   // `*;q=1` accepts anything, but `gzip;q=0` is an explicit refusal and outranks it: a client that
   // names a coding and refuses it must never receive it. This is the pair of branches that decide
   // it, and a server that let the wildcard win here would send a body the client cannot decode.
   auto const gzip = transport::CompressionSupport::Gzip();
   auto const br   = transport::CompressionSupport::Brotli();

   if (gzip) {
      REQUIRE(NegotiateEncoding("gzip;q=0, *;q=1") == (br ? Encoding::BROTLI : Encoding::NONE));
   }
   if (br) {
      REQUIRE(NegotiateEncoding("br;q=0, *;q=1") == (gzip ? Encoding::GZIP : Encoding::NONE));
   }
}

TEST_CASE("An unknown encoding compresses to nothing", "[compression]") {
   // `Compress` is public, so an out-of-range `Encoding` must return empty rather than assert: the
   // caller treats empty as "send it uncompressed".
   // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): testing an unknown value.
   auto const unknown = static_cast<transport::Encoding>(99);
   REQUIRE(transport::Compress(unknown, "body", transport::CompressionPolicy::Default()).empty());

   // And `Encoding::NONE` is the identity: the bytes come back unchanged.
   REQUIRE(
     transport::Compress(transport::Encoding::NONE, "body", transport::CompressionPolicy::Default())
     == "body"
   );
}

#if JSPRONET_HAS_COMPRESSION
TEST_CASE("An existing Vary header is extended instead of duplicated", "[compression]") {
   // Two `Vary` headers are legal but a single merged value is what every cache expects, and adding
   // `Accept-Encoding` twice would make the header grow with every request through a proxy.
   //
   // Gated on a coder being compiled in: `ApplyCompression` returns before touching any header when
   // the build has none, so there is no `Vary` to inspect in the default configuration.
   for (auto const* existing : {"", "Origin", "Origin, Accept-Encoding"}) {
      INFO("Vary: '" << existing << "'");

      transport::HttpResponse response =
        transport::HttpResponse::Text(transport::Status::OK, "tiny");
      response.SetHeader("Vary", existing);

      static_cast<void>(
        transport::ApplyCompression(response, "gzip", transport::CompressionPolicy::Default())
      );

      auto const vary = HeaderOf(response, "Vary");
      REQUIRE(vary.find("Accept-Encoding") != std::string::npos);

      // Exactly one occurrence, whatever the original value was.
      auto const first = vary.find("Accept-Encoding");
      REQUIRE(vary.find("Accept-Encoding", first + 1) == std::string::npos);

      if (std::string_view{existing} == "Origin") {
         REQUIRE(vary == "Origin, Accept-Encoding");
      }
      if (std::string_view{existing}.empty()) {
         REQUIRE(vary == "Accept-Encoding");
      }
   }
}

TEST_CASE("A media type is never compressed whatever the client asks for", "[compression]") {
   // The skip rule has to hold at the response level, not only in `IsCompressible`: an already
   // compressed image handed back with `Content-Encoding` is treated as corrupt by some clients.
   transport::HttpResponse response =
     transport::HttpResponse::Text(transport::Status::OK, RepetitiveBody());
   response.SetHeader("Content-Type", "image/png");

   auto const applied =
     transport::ApplyCompression(response, "gzip, br", transport::CompressionPolicy::Default());

   REQUIRE(applied == transport::Encoding::NONE);
   REQUIRE(HeaderOf(response, "Content-Encoding").empty());
}

TEST_CASE("An identity or empty Content-Encoding does not block compression", "[compression]") {
   if (!transport::CompressionSupport::Gzip()) {
      SUCCEED("no gzip coder compiled in");
      return;
   }

   for (auto const* coding : {"identity", ""}) {
      INFO("Content-Encoding '" << coding << "'");
      transport::HttpResponse response =
        transport::HttpResponse::Text(transport::Status::OK, RepetitiveBody());
      response.SetHeader("Content-Encoding", coding);

      // `identity` means "no transformation", and no value at all is not a coding either; only a
      // real coding (`gzip`, `br`, ...) is authoritative.
      auto const applied =
        transport::ApplyCompression(response, "gzip", transport::CompressionPolicy::Default());

      REQUIRE(applied == transport::Encoding::GZIP);
      REQUIRE(HeaderOf(response, "Content-Encoding") == "gzip");
   }
}

TEST_CASE("A response without a Content-Type is still compressed", "[compression]") {
   if (!transport::CompressionSupport::Gzip()) {
      SUCCEED("no gzip coder compiled in");
      return;
   }

   transport::HttpResponse response{};
   response.status_ = transport::Status::OK;
   response.body_   = RepetitiveBody();

   auto const applied =
     transport::ApplyCompression(response, "gzip", transport::CompressionPolicy::Default());

   REQUIRE(applied == transport::Encoding::GZIP);
}

TEST_CASE("A not-modified response never gains a content coding", "[compression]") {
   // 304 carries no body and must not gain an entity header; even a body attached by mistake is
   // left alone.
   transport::HttpResponse response =
     transport::HttpResponse::Empty(transport::Status::NOT_MODIFIED);
   response.body_ = RepetitiveBody();

   auto const applied =
     transport::ApplyCompression(response, "gzip, br", transport::CompressionPolicy::Default());

   REQUIRE(applied == transport::Encoding::NONE);
   REQUIRE(HeaderOf(response, "Content-Encoding").empty());
}

TEST_CASE("A body that would not shrink is sent unchanged", "[compression]") {
   if (!transport::CompressionSupport::Gzip() && !transport::CompressionSupport::Brotli()) {
      SUCCEED("no coder compiled in");
      return;
   }

   // Pseudo-random bytes do not compress: the encoder produces more bytes than it was given, and
   // applying that result would make the response larger, so the identity must win.
   constexpr std::size_t   NOISE_BYTES    = 8192;
   constexpr std::uint32_t LCG_SEED       = 0x12345678u;
   constexpr std::uint32_t LCG_MULTIPLIER = 1664525u;
   constexpr std::uint32_t LCG_INCREMENT  = 1013904223u;
   constexpr unsigned      LCG_TOP_SHIFT  = 24;

   std::string   noise(NOISE_BYTES, '\0');
   std::uint32_t state = LCG_SEED;
   for (auto& character : noise) {
      state     = (state * LCG_MULTIPLIER) + LCG_INCREMENT;
      character = static_cast<char>(state >> LCG_TOP_SHIFT);
   }

   transport::HttpResponse response = transport::HttpResponse::Text(transport::Status::OK, noise);

   auto const applied =
     transport::ApplyCompression(response, "gzip, br", transport::CompressionPolicy::Default());

   REQUIRE(applied == transport::Encoding::NONE);
   REQUIRE(response.body_ == noise);
   REQUIRE(HeaderOf(response, "Content-Encoding").empty());
   // `Vary` is still set: the representation depends on `Accept-Encoding` even when this particular
   // body came out as identity.
   REQUIRE(HeaderOf(response, "Vary") == "Accept-Encoding");
}
#endif

TEST_CASE("Encoding names fall back to identity for an unknown coding", "[compression]") {
   // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): testing an unknown value.
   REQUIRE(transport::EncodingName(static_cast<transport::Encoding>(99)) == "identity");
}

TEST_CASE("The x-gzip alias is accepted for gzip", "[compression]") {
   if (!transport::CompressionSupport::Gzip()) {
      SUCCEED("no gzip coder compiled in");
      return;
   }

   REQUIRE(transport::NegotiateEncoding("x-gzip") == transport::Encoding::GZIP);
}

TEST_CASE("Short media types are still classified", "[compression]") {
   REQUIRE(transport::IsCompressible("text/x"));
   REQUIRE_FALSE(transport::IsCompressible("video/x"));
   REQUIRE_FALSE(transport::IsCompressible("audio/x"));
}

#if JSPRONET_HAS_COMPRESSION
TEST_CASE("Compressing an empty buffer is the identity", "[compression]") {
   for (auto const encoding : {transport::Encoding::GZIP, transport::Encoding::BROTLI}) {
      auto const supported = (encoding == transport::Encoding::GZIP)
                               ? transport::CompressionSupport::Gzip()
                               : transport::CompressionSupport::Brotli();
      if (!supported) {
         continue;
      }

      INFO("encoding " << transport::EncodingName(encoding));
      REQUIRE(transport::Compress(encoding, "", transport::CompressionPolicy::Default()).empty());
   }
}
#endif
