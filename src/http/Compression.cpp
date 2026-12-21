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

#include <jspronet/http/Compression.h>

#include <jspronet/core/Types.h>

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#if JSPRONET_HAS_ZLIB
#   include <zlib.h>
#endif

#if JSPRONET_HAS_BROTLI
#   include <brotli/decode.h>
#   include <brotli/encode.h>
#endif

#include <jspronet/core/Error.h>

namespace transport {
namespace {

/** @brief Scale of quality values: 1.0 is represented as 1000. */
constexpr std::uint32_t QUALITY_SCALE = 1000;
/** @brief Maximum number of fractional decimal digits parsed from a quality value. */
constexpr std::size_t QUALITY_FRACTION_DIGITS = 3;
/** @brief Place values of the first three fractional digits of a quality value. */
constexpr std::array<std::uint32_t, QUALITY_FRACTION_DIGITS + 1> QUALITY_SCALES{
  QUALITY_SCALE,
  100,
  10,
  1
};
#if JSPRONET_HAS_ZLIB || JSPRONET_HAS_BROTLI
/** @brief Size of one gzip/brotli decode output chunk, in bytes. */
constexpr std::size_t DECODE_CHUNK_KIB = 16;
/** @brief Bytes in one kibibyte. */
constexpr std::size_t BYTES_PER_KIB = 1024;
/** @brief Size of one gzip/brotli decode output chunk, in bytes. */
constexpr std::size_t DECODE_CHUNK_BYTES = DECODE_CHUNK_KIB * BYTES_PER_KIB;
#endif

/** @brief View a pointer as a pointer to another byte type without `reinterpret_cast`. */
template <typename T, typename U>
[[nodiscard]] T*
BytePtr(U* pointer) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(pointer);
   return std::bit_cast<T*>(raw);
}

/** @brief Mutable byte pointer for a buffer the caller owns but a C API declares non-const. */
template <typename T, typename U>
[[nodiscard]] T*
MutableBytePtr(U const* pointer) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(pointer);
   return std::bit_cast<T*>(raw);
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

/** @brief Split `token;key=value` into the token and the parameters. */
std::pair<std::string_view, std::string_view>
SplitParameters(std::string_view item) noexcept {
   auto const semicolon = item.find(';');
   if (semicolon == std::string_view::npos) {
      return {item, {}};
   }

   return {item.substr(0, semicolon), item.substr(semicolon + 1)};
}

/** @brief Whether every character of `text` is an ASCII digit; true for an empty string. */
bool
AllDigits(std::string_view text) noexcept {
   return std::ranges::all_of(text, [](char character) {
      return character >= '0' && character <= '9';
   });
}

/**
 * @brief Parse an unsigned decimal field that is known to contain only digits.
 *
 * @param text Digits to parse; may be empty, which yields zero.
 * @param out  Receives the value.
 *
 * @return True when the digits fit in `out`.
 */
bool
ParseDigits(std::string_view text, std::uint32_t& out) noexcept {
   if (text.empty()) {
      out = 0;
      return true;
   }

   auto const digits       = std::span{text};
   auto const begin        = digits.data();
   auto const finish       = std::to_address(digits.end());
   auto const [end, error] = std::from_chars(begin, finish, out);
   return error == std::errc{} && end == finish;
}

/**
 * @brief Parse a quality decimal into thousandths.
 *
 * Integer thousandths rather than floating point: `0.8` becomes 800, `1` becomes 1000, `1.0`
 * becomes 1000, and no rounding question arises on a header that only needs three decimals.
 *
 * @param value Decimal digits such as `0.8` or `1.0`.
 *
 * @return Quality in thousandths (1000 = 1.0, 0 = refuse), or 1000 for malformed input.
 */
int
ParseThousandths(std::string_view value) noexcept {
   auto const dot        = value.find('.');
   auto const whole_text = value.substr(0, dot);
   auto const frac_text =
     dot == std::string_view::npos ? std::string_view{} : value.substr(dot + 1);

   // A second dot, a sign or a letter makes the parameter malformed; the coding is then treated
   // as fully preferred rather than refused.
   if (!AllDigits(whole_text) || !AllDigits(frac_text)) {
      return static_cast<int>(QUALITY_SCALE);
   }

   // Only three decimals are meaningful; further digits are truncated rather than rounded, which
   // is what keeps `q=0.999` from becoming a refusal of everything else.
   auto const kept = std::min(frac_text.size(), QUALITY_FRACTION_DIGITS);

   std::uint32_t whole = 0;
   std::uint32_t frac  = 0;
   if (!ParseDigits(whole_text, whole) || !ParseDigits(frac_text.substr(0, kept), frac)) {
      return static_cast<int>(QUALITY_SCALE);
   }

   if (whole > 1) {
      // above 1 needs the fixed-point form `1.000`, so treat it as full preference
      return static_cast<int>(QUALITY_SCALE);
   }

   return static_cast<int>(
     std::min<std::uint32_t>(whole * QUALITY_SCALE + frac * QUALITY_SCALES.at(kept), QUALITY_SCALE)
   );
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
      return static_cast<int>(QUALITY_SCALE);
   }

   auto       value = parameters.substr(at + 2);
   auto const end   = value.find_first_of("; \t");
   if (end != std::string_view::npos) {
      value = value.substr(0, end);
   }

   return ParseThousandths(value);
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

/** @brief Quality each coding was given in `Accept-Encoding`; `-1` means not mentioned. */
struct CodingQualities {
   /** @brief Quality of `gzip` or `x-gzip`, `-1` when absent. */
   int gzip_q_{-1};
   /** @brief Quality of `br`, `-1` when absent. */
   int brotli_q_{-1};
   /** @brief Quality of `*`, `-1` when absent. */
   int star_q_{-1};
};

/** @brief Record one coding's quality; unknown codings are ignored. */
void
RecordCoding(CodingQualities& qualities, std::string_view coding, int quality) noexcept {
   if (EqualsAsciiNoCase(coding, "gzip") || EqualsAsciiNoCase(coding, "x-gzip")) {
      qualities.gzip_q_ = quality;
   } else if (EqualsAsciiNoCase(coding, "br")) {
      qualities.brotli_q_ = quality;
   } else if (coding == "*") {
      qualities.star_q_ = quality;
   }
}

/** @brief Parse the qualities of every coding listed in an `Accept-Encoding` value. */
CodingQualities
ParseCodingQualities(std::string_view accept_encoding) noexcept {
   // `-1` means "not mentioned", which is different from an explicit `q=0`. Conflating the two
   // would let the `*` wildcard override a refusal: RFC 9110 12.5.3 says `*` supplies the quality
   // only for codings the client did not list, so `br;q=0, *;q=1` must not hand back brotli.
   CodingQualities qualities{};

   // Walk the comma-separated list in place: parsing must stay allocation-free because
   // `NegotiateEncoding` is noexcept and runs on the response path.
   std::size_t start = 0;
   while (start <= accept_encoding.size()) {
      auto const comma = accept_encoding.find(',', start);
      auto const end   = comma == std::string_view::npos ? accept_encoding.size() : comma;
      // `gzip ; q=0.5` is legal, and the whitespace would otherwise break the comparison.
      auto const part = TrimWhitespace(accept_encoding.substr(start, end - start));
      if (!part.empty()) {
         auto const [token, parameters] = SplitParameters(part);
         RecordCoding(qualities, TrimWhitespace(token), ParseQuality(parameters));
      }

      if (comma == std::string_view::npos) {
         break;
      }

      start = comma + 1;
   }

   return qualities;
}

/** @brief Apply the `*` wildcard to codings the client did not mention. */
void
ApplyWildcard(CodingQualities& qualities) noexcept {
   if (qualities.star_q_ < 0) {
      return;
   }

   if (qualities.gzip_q_ < 0) {
      qualities.gzip_q_ = qualities.star_q_;
   }

   if (qualities.brotli_q_ < 0) {
      qualities.brotli_q_ = qualities.star_q_;
   }
}

/** @brief Clear the quality of any coding this build cannot produce. */
void
DisableUnsupportedCodings(CodingQualities& qualities) noexcept {
   if (!CompressionSupport::Brotli()) {
      qualities.brotli_q_ = 0;
   }

   if (!CompressionSupport::Gzip()) {
      qualities.gzip_q_ = 0;
   }
}

/** @brief Pick the preferred coding from the effective qualities. */
Encoding
PreferredCoding(CodingQualities const& qualities) noexcept {
   // Brotli wins a tie: it is strictly smaller on text at the qualities used here.
   if (qualities.brotli_q_ > 0 && qualities.brotli_q_ >= qualities.gzip_q_) {
      return Encoding::BROTLI;
   }

   if (qualities.gzip_q_ > 0) {
      return Encoding::GZIP;
   }

   return Encoding::NONE;
}

Encoding
NegotiateEncoding(std::string_view accept_encoding) noexcept {
   if (accept_encoding.empty() || !AnySupported()) {
      return Encoding::NONE;
   }

   auto qualities = ParseCodingQualities(accept_encoding);
   ApplyWildcard(qualities);
   DisableUnsupportedCodings(qualities);
   return PreferredCoding(qualities);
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
      auto const prefix_text = std::string_view{prefix};
      if (
        type.size() >= prefix_text.size()
        && EqualsAsciiNoCase(type.substr(0, prefix_text.size()), prefix_text)
      ) {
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

      auto const bytes = std::span{data};
      stream.next_in   = MutableBytePtr<Bytef>(bytes.data());
      stream.avail_in  = static_cast<uInt>(data.size());
      stream.next_out  = BytePtr<Bytef>(output.data());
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

      auto const input = std::span{data};
      if (
        BrotliEncoderCompress(
          quality,
          window,
          BROTLI_MODE_TEXT,
          data.size(),
          BytePtr<std::uint8_t const>(input.data()),
          &size,
          BytePtr<std::uint8_t>(output.data())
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

namespace {

/** @brief Whether the application already chose a non-identity content coding. */
bool
HasContentEncoding(HttpResponse const& response) noexcept {
   // An `Encoding` the application already chose is authoritative: adding a second coding would
   // mean the client has to decode twice, and `Content-Encoding` would need both names.
   for (auto const& [name, value] : response.headers_) {
      if (
        EqualsAsciiNoCase(name, "Content-Encoding") && !value.empty()
        && !EqualsAsciiNoCase(value, "identity")
      ) {
         return true;
      }
   }

   return false;
}

/** @brief The response's declared media type, empty when absent. */
std::string_view
ContentTypeOf(HttpResponse const& response) noexcept {
   for (auto const& [name, value] : response.headers_) {
      if (EqualsAsciiNoCase(name, "Content-Type")) {
         return value;
      }
   }

   return {};
}

/** @brief Whether a response may be compressed at all, before any coding is considered. */
bool
EligibleForCompression(HttpResponse const& response) noexcept {
   if (response.body_.empty() || HasContentEncoding(response)) {
      return false;
   }

   // A bodyless status has nothing to encode; 204 and 304 must not gain an entity header.
   if (IsBodyless(response.status_) || response.status_ == Status::NOT_MODIFIED) {
      return false;
   }

   return IsCompressible(ContentTypeOf(response));
}

/** @brief Add `Accept-Encoding` to one `Vary` field value unless it is already there. */
void
AppendAcceptEncoding(std::string& value) {
   if (value.find("Accept-Encoding") != std::string::npos) {
      return;
   }

   if (!value.empty()) {
      value.append(", ");
   }
   value.append("Accept-Encoding");
}

/**
 * @brief Ensure the response carries `Vary: Accept-Encoding`.
 *
 * `Vary` is set regardless of the compression outcome: the representation depends on
 * `Accept-Encoding`, so a shared cache must key on it. Omitting this is the classic bug where a
 * cache hands a gzipped body to a client that asked for identity.
 */
void
EnsureVaryAcceptEncoding(HttpResponse& response) {
   bool has_vary = false;
   for (auto& [name, value] : response.headers_) {
      if (!EqualsAsciiNoCase(name, "Vary")) {
         continue;
      }

      has_vary = true;
      AppendAcceptEncoding(value);
   }

   if (!has_vary) {
      response.headers_.emplace_back("Vary", "Accept-Encoding");
   }
}

/**
 * @brief Compress the response body in place, unless the result would not be smaller.
 *
 * @return True when the response was encoded.
 */
bool
EncodeBody(HttpResponse& response, Encoding encoding, CompressionPolicy const& policy) {
   auto encoded = Compress(encoding, response.body_, policy);

   // Compression that did not help is not applied: a body that grew would make the response larger
   // and the client slower, which is the opposite of the point.
   if (encoded.empty() || encoded.size() >= response.body_.size()) {
      return false;
   }

   response.body_ = std::move(encoded);
   response.SetHeader("Content-Encoding", std::string{EncodingName(encoding)});
   // The serializer recomputes `Content-Length` from the body, so only the encoded size matters.
   response.include_content_length_ = true;
   return true;
}

}  // namespace

Encoding
ApplyCompression(
  HttpResponse&     response,
  std::string_view  accept_encoding,
  CompressionPolicy policy
) noexcept(false) {
   if (!AnySupported() || !EligibleForCompression(response)) {
      return Encoding::NONE;
   }

   EnsureVaryAcceptEncoding(response);

   if (response.body_.size() < policy.threshold_bytes_) {
      return Encoding::NONE;
   }

   auto const encoding = NegotiateEncoding(accept_encoding);
   if (encoding == Encoding::NONE || !EncodeBody(response, encoding, policy)) {
      return Encoding::NONE;
   }

   return encoding;
}

std::string
DecodeBody(Encoding encoding, std::string_view data) noexcept(false) {
   if (encoding == Encoding::NONE || data.empty()) {
      return std::string{data};
   }

   if (encoding == Encoding::GZIP) {
#if JSPRONET_HAS_ZLIB
      z_stream stream{};
      if (inflateInit2(&stream, 15 + 32) != Z_OK) {
         throw TransportError{ErrorCode::INVALID_HTTP, "Unable to initialize gzip decoder"};
      }

      std::string                          output{};
      std::array<char, DECODE_CHUNK_BYTES> buffer{};
      auto const                           bytes = std::span{data};
      stream.next_in                             = MutableBytePtr<Bytef>(bytes.data());
      stream.avail_in                            = static_cast<uInt>(data.size());

      for (;;) {
         stream.next_out   = BytePtr<Bytef>(buffer.data());
         stream.avail_out  = static_cast<uInt>(buffer.size());
         auto const before = stream.avail_in;
         auto const status = inflate(&stream, Z_NO_FLUSH);

         if (
           status == Z_OK && stream.avail_in == before
           && stream.avail_out == static_cast<uInt>(buffer.size())
         ) {
            inflateEnd(&stream);
            throw TransportError{ErrorCode::INVALID_HTTP, "Invalid gzip response body"};
         }

         if (status != Z_OK && status != Z_STREAM_END) {
            inflateEnd(&stream);
            throw TransportError{ErrorCode::INVALID_HTTP, "Invalid gzip response body"};
         }

         output.append(buffer.data(), buffer.size() - stream.avail_out);

         if (status == Z_STREAM_END) {
            break;
         }
      }

      inflateEnd(&stream);
      return output;
#else
      throw TransportError{ErrorCode::UNSUPPORTED, "gzip decoding is not enabled in this build"};
#endif
   }

#if JSPRONET_HAS_BROTLI
   auto* state = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
   if (state == nullptr) {
      throw TransportError{ErrorCode::INVALID_HTTP, "Unable to initialize brotli decoder"};
   }

   std::string                                  output{};
   std::array<std::uint8_t, DECODE_CHUNK_BYTES> buffer{};
   auto const                                   bytes   = std::span{data};
   auto const*                                  next_in = BytePtr<std::uint8_t const>(bytes.data());
   std::size_t                                  available_in = data.size();

   for (;;) {
      auto*       next_out      = buffer.data();
      std::size_t available_out = buffer.size();
      auto const  result        = BrotliDecoderDecompressStream(
        state, &available_in, &next_in, &available_out, &next_out, nullptr
      );
      output.append(BytePtr<char const>(buffer.data()), buffer.size() - available_out);

      if (result == BROTLI_DECODER_RESULT_SUCCESS) {
         BrotliDecoderDestroyInstance(state);
         return output;
      }

      if (result == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
         continue;
      }

      BrotliDecoderDestroyInstance(state);
      throw TransportError{ErrorCode::INVALID_HTTP, "Invalid brotli response body"};
   }
#else
   throw TransportError{ErrorCode::UNSUPPORTED, "brotli decoding is not enabled in this build"};
#endif
}

}  // namespace transport
