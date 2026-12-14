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

#include <jspronet/Compression.h>

#include <jspronet/Types.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#if JSPRONET_HAS_ZLIB
#   include <zlib.h>
#endif

#if JSPRONET_HAS_BROTLI
#   include <brotli/encode.h>
#endif

namespace transport {
namespace {

/** @brief Split a header value on commas, trimming optional whitespace. */
std::vector<std::string_view>
SplitCodings(std::string_view value) noexcept {
   std::vector<std::string_view> parts{};
   std::size_t                   start = 0;

   while (start <= value.size()) {
      auto const comma = value.find(',', start);
      auto const end   = comma == std::string_view::npos ? value.size() : comma;
      auto       part  = value.substr(start, end - start);

      // Trim: `gzip ; q=0.5` is legal and the space would otherwise break the comparison.
      while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) {
         part.remove_prefix(1);
      }
      while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) {
         part.remove_suffix(1);
      }

      if (!part.empty()) {
         parts.push_back(part);
      }

      if (comma == std::string_view::npos) {
         break;
      }
      start = comma + 1;
   }

   return parts;
}

/** @brief Split `token;key=value` into the token and the parameters. */
std::pair<std::string_view, std::string_view>
SplitParameters(std::string_view item) noexcept {
   auto const semicolon = item.find(';');
   if (semicolon == std::string_view::npos) {
      return {item, {}};
   }

   return {item.substr(0, semicolon), item.substr(semicolon + 1)};
}

/**
 * @brief Parse a quality value.
 *
 * @param parameters `;q=0.8` style parameters, possibly empty.
 *
 * @return Quality in thousandths (1000 = 1.0, 0 = refuse), defaulting to 1000 when absent.
 */
int
ParseQuality(std::string_view parameters) noexcept {
   auto const at = parameters.find("q=");
   if (at == std::string_view::npos) {
      return 1000;
   }

   auto       value = parameters.substr(at + 2);
   auto const end   = value.find_first_of("; \t");
   if (end != std::string_view::npos) {
      value = value.substr(0, end);
   }

   // Parsed as integer thousandths: `0.8` becomes 800, `1` becomes 1000, `1.0` becomes 1000.
   // Floating point would add a rounding question to a header that only ever needs three decimals.
   int  whole    = 0;
   int  frac     = 0;
   int  scale    = 1000;
   bool seen_dot = false;

   for (char const character : value) {
      if (character == '.') {
         if (seen_dot) {
            return 1000;  // malformed: ignore the parameter rather than refusing the coding
         }
         seen_dot = true;
         continue;
      }

      if (character < '0' || character > '9') {
         return 1000;
      }

      if (!seen_dot) {
         whole = whole * 10 + (character - '0');
      } else if (scale > 1) {
         // Only three decimals are meaningful; further digits are truncated rather than rounded,
         // which is what keeps `q=0.999` from becoming a refusal of everything else.
         scale /= 10;
         frac += (character - '0') * scale;
      }
   }

   if (whole > 1) {
      return 1000;  // above 1 needs the fixed-point form `1.000`, so treat it as full preference
   }

   return std::clamp(whole * 1000 + frac, 0, 1000);
}

/** @brief Trim optional whitespace from both ends. */
std::string_view
TrimWhitespace(std::string_view value) noexcept {
   while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
      value.remove_prefix(1);
   }

   while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
      value.remove_suffix(1);
   }

   return value;
}

/** @brief Whether a build has any coding at all. */
bool
AnySupported() noexcept {
   return CompressionSupport::Gzip() || CompressionSupport::Brotli();
}

}  // namespace

std::string_view
EncodingName(Encoding encoding) noexcept {
   switch (encoding) {
      case Encoding::GZIP:
         return "gzip";
      case Encoding::BROTLI:
         return "br";
      case Encoding::NONE:
         break;
   }

   return "identity";
}

bool
CompressionSupport::Gzip() noexcept {
#if JSPRONET_HAS_ZLIB
   return true;
#else
   return false;
#endif
}

bool
CompressionSupport::Brotli() noexcept {
#if JSPRONET_HAS_BROTLI
   return true;
#else
   return false;
#endif
}

Encoding
NegotiateEncoding(std::string_view accept_encoding) noexcept {
   if (accept_encoding.empty() || !AnySupported()) {
      return Encoding::NONE;
   }

   // Quality per coding; `-1` means "not mentioned", which is different from an explicit `q=0`.
   // Conflating the two would let the `*` wildcard override a refusal: RFC 9110 12.5.3 says `*`
   // supplies the quality only for codings the client did not list, so `br;q=0, *;q=1` must not
   // hand back brotli.
   int gzip_q   = -1;
   int brotli_q = -1;
   int star_q   = -1;

   for (auto const item : SplitCodings(accept_encoding)) {
      auto const [token, parameters] = SplitParameters(item);
      // The token can carry trailing whitespace before the `;` - `gzip ; q=0.5` is legal - so it is
      // trimmed before comparison.
      auto const coding  = TrimWhitespace(token);
      auto const quality = ParseQuality(parameters);

      if (EqualsAsciiNoCase(coding, "gzip") || EqualsAsciiNoCase(coding, "x-gzip")) {
         gzip_q = quality;
      } else if (EqualsAsciiNoCase(coding, "br")) {
         brotli_q = quality;
      } else if (coding == "*") {
         star_q = quality;
      }
   }

   // An unlisted coding takes the `*` quality, or stays unacceptable when there is no wildcard.
   if (star_q >= 0) {
      if (gzip_q < 0) {
         gzip_q = star_q;
      }
      if (brotli_q < 0) {
         brotli_q = star_q;
      }
   }

   if (!CompressionSupport::Brotli()) {
      brotli_q = 0;
   }
   if (!CompressionSupport::Gzip()) {
      gzip_q = 0;
   }

   // Brotli wins a tie: it is strictly smaller on text at the qualities used here.
   if (brotli_q > 0 && brotli_q >= gzip_q) {
      return Encoding::BROTLI;
   }

   if (gzip_q > 0) {
      return Encoding::GZIP;
   }

   return Encoding::NONE;
}

bool
IsCompressible(std::string_view content_type) noexcept {
   if (content_type.empty()) {
      // Unknown type: compress, because the alternative is never compressing anything an
      // application did not explicitly label. A caller that cares can set `Content-Encoding`
      // itself or exclude the type through `Vary`-style policy.
      return true;
   }

   auto const type = content_type.substr(0, content_type.find(';'));

   // Already-compressed formats: re-encoding costs CPU, usually grows the body, and some clients
   // treat an encoded image as corrupt.
   for (auto const& skip :
        {"image/jpeg",
         "image/png",
         "image/gif",
         "image/webp",
         "image/avif",
         "image/x-icon",
         "video/",
         "audio/",
         "font/woff",
         "font/woff2",
         "application/zip",
         "application/gzip",
         "application/x-gzip",
         "application/zstd",
         "application/x-brotli",
         "application/pdf",
         "application/octet-stream"}) {
      if (EqualsAsciiNoCase(type, skip)) {
         return false;
      }
   }

   // Prefix rules, for the media families listed with a trailing slash above.
   for (auto const& prefix : {"video/", "audio/"}) {
      if (type.size() >= 6 && EqualsAsciiNoCase(type.substr(0, 6), prefix)) {
         return false;
      }
   }

   return true;
}

std::string
Compress(Encoding encoding, std::string_view data, CompressionPolicy policy) noexcept(false) {
   if (encoding == Encoding::NONE || data.empty()) {
      return std::string{data};
   }

#if JSPRONET_HAS_ZLIB
   if (encoding == Encoding::GZIP) {
      z_stream stream{};
      // 15 + 16 selects a gzip wrapper rather than a raw deflate stream: what `Content-Encoding:
      // gzip` means on the wire.
      if (
        deflateInit2(
          &stream, std::clamp(policy.gzip_level_, 1, 9), Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY
        )
        != Z_OK
      ) {
         return {};
      }

      // Worst case for deflate is input + 0.1 % + 12 bytes; reserving it avoids the growing buffer
      // that would otherwise copy the output several times.
      std::string output{};
      output.resize(deflateBound(&stream, static_cast<uLong>(data.size())));

      stream.next_in   = reinterpret_cast<Bytef*>(const_cast<char*>(data.data()));
      stream.avail_in  = static_cast<uInt>(data.size());
      stream.next_out  = reinterpret_cast<Bytef*>(output.data());
      stream.avail_out = static_cast<uInt>(output.size());

      auto const status  = deflate(&stream, Z_FINISH);
      auto const written = stream.total_out;
      deflateEnd(&stream);

      if (status != Z_STREAM_END) {
         return {};
      }

      output.resize(written);
      return output;
   }
#else
   static_cast<void>(policy);
#endif

#if JSPRONET_HAS_BROTLI
   if (encoding == Encoding::BROTLI) {
      auto const quality = std::clamp(policy.brotli_quality_, 0, 11);
      auto const window  = std::clamp(policy.brotli_window_, 10, 24);

      auto const bound = BrotliEncoderMaxCompressedSize(data.size());
      if (bound == 0) {
         return {};
      }

      std::string output{};
      output.resize(bound);
      auto size = bound;

      if (
        BrotliEncoderCompress(
          quality,
          window,
          BROTLI_MODE_TEXT,
          data.size(),
          reinterpret_cast<std::uint8_t const*>(data.data()),
          &size,
          reinterpret_cast<std::uint8_t*>(output.data())
        )
        == BROTLI_FALSE
      ) {
         return {};
      }

      output.resize(size);
      return output;
   }
#else
   static_cast<void>(policy);
#endif

   return {};
}

Encoding
ApplyCompression(
  HttpResponse&     response,
  std::string_view  accept_encoding,
  CompressionPolicy policy
) noexcept(false) {
   if (!AnySupported() || response.body_.empty()) {
      return Encoding::NONE;
   }

   // An `Encoding` the application already chose is authoritative: adding a second coding would
   // mean the client has to decode twice, and `Content-Encoding` would need both names.
   for (auto const& [name, value] : response.headers_) {
      if (
        EqualsAsciiNoCase(name, "Content-Encoding") && !value.empty()
        && !EqualsAsciiNoCase(value, "identity")
      ) {
         return Encoding::NONE;
      }
   }

   // A bodyless status has nothing to encode; 204 and 304 must not gain an entity header.
   if (IsBodyless(response.status_) || response.status_ == Status::NOT_MODIFIED) {
      return Encoding::NONE;
   }

   auto const content_type = [&]() -> std::string_view {
      for (auto const& [name, value] : response.headers_) {
         if (EqualsAsciiNoCase(name, "Content-Type")) {
            return value;
         }
      }
      return {};
   }();

   if (!IsCompressible(content_type)) {
      return Encoding::NONE;
   }

   // `Vary` regardless of the outcome: the representation depends on `Accept-Encoding`, so a shared
   // cache must key on it. Omitting this is the classic bug where a cache hands a gzipped body to a
   // client that asked for identity.
   bool has_vary = false;
   for (auto& [name, value] : response.headers_) {
      if (EqualsAsciiNoCase(name, "Vary")) {
         has_vary = true;
         if (value.find("Accept-Encoding") == std::string::npos) {
            if (!value.empty()) {
               value.append(", ");
            }
            value.append("Accept-Encoding");
         }
      }
   }
   if (!has_vary) {
      response.headers_.emplace_back("Vary", "Accept-Encoding");
   }

   if (response.body_.size() < policy.threshold_bytes_) {
      return Encoding::NONE;
   }

   auto const encoding = NegotiateEncoding(accept_encoding);
   if (encoding == Encoding::NONE) {
      return Encoding::NONE;
   }

   auto encoded = Compress(encoding, response.body_, policy);

   // Compression that did not help is not applied: a body that grew would make the response larger
   // and the client slower, which is the opposite of the point.
   if (encoded.empty() || encoded.size() >= response.body_.size()) {
      return Encoding::NONE;
   }

   response.body_ = std::move(encoded);
   response.SetHeader("Content-Encoding", std::string{EncodingName(encoding)});
   // The serializer recomputes `Content-Length` from the body, so only the encoded size matters.
   response.include_content_length_ = true;

   return encoding;
}

}  // namespace transport
