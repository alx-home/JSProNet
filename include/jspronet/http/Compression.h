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

#pragma once

#include <jspronet/http/HttpResponse.h>

#include <cstddef>
#include <string>
#include <string_view>

namespace transport {

/** @brief Bodies smaller than this are left alone. */
constexpr std::size_t COMPRESSION_DEFAULT_THRESHOLD = 1024;
/** @brief Default gzip level, 1-9. */
constexpr int GZIP_DEFAULT_LEVEL = 6;
/** @brief Default Brotli quality, 0-11. */
constexpr int BROTLI_DEFAULT_QUALITY = 5;
/** @brief Default Brotli window size, 10-24. */
constexpr int BROTLI_DEFAULT_WINDOW = 22;
/** @brief Threshold used by `CompressionPolicy::Fast()` for large bodies. */
constexpr std::size_t COMPRESSION_FAST_THRESHOLD = 2048;
/** @brief Smaller Brotli window used by `CompressionPolicy::Fast()`. */
constexpr int BROTLI_FAST_WINDOW = 18;

/**
 * @brief Content coding a response can be sent with.
 *
 * Ordered worst to best: a negotiation that compares enumerators picks the strongest supported
 * coding the client accepts.
 */
enum class Encoding : std::uint8_t {
   /** @brief No transformation; the body is sent as it is. */
   NONE,
   /** @brief `gzip`, which browsers and every HTTP client accept. */
   GZIP,
   /** @brief `br`, 15-25 % smaller than gzip on text at equal CPU. */
   BROTLI,
};

/** @brief Wire name of a coding, for `Content-Encoding`. */
[[nodiscard]] std::string_view EncodingName(Encoding encoding) noexcept;

/**
 * @brief Which content codings this build can produce.
 *
 * Fixed at compile time by the build options, so a build with nothing linked reports none and the
 * negotiation becomes a no-op rather than a runtime failure.
 */
class CompressionSupport {
public:
   /** @brief Whether this build can emit `gzip`. */
   [[nodiscard]] static bool Gzip() noexcept;
   /** @brief Whether this build can emit `br`. */
   [[nodiscard]] static bool Brotli() noexcept;
};

/**
 * @brief How compression behaves for a server.
 */
struct CompressionPolicy {
   /**
    * @brief Bodies smaller than this are left alone.
    *
    * Compressing 200 bytes costs more CPU than it saves on the wire, and gzip output of a tiny body
    * can be larger than the input - which some clients handle badly and every proxy notices.
    */
   std::size_t threshold_bytes_{COMPRESSION_DEFAULT_THRESHOLD};

   /** @brief gzip level, 1-9. 6 is the usual CPU/ratio trade and what every server defaults to. */
   int gzip_level_{GZIP_DEFAULT_LEVEL};

   /** @brief Brotli quality, 0-11. 5 is the usual dynamic-content trade; 11 is for static assets.
    */
   int brotli_quality_{BROTLI_DEFAULT_QUALITY};

   /** @brief Brotli's window size, 10-24. Larger compresses better and buffers more. */
   int brotli_window_{BROTLI_DEFAULT_WINDOW};

   /** @brief The defaults. */
   [[nodiscard]] static constexpr CompressionPolicy Default() noexcept {
      return CompressionPolicy{};
   }

   /** @brief Cheapest settings, for a server that is CPU-bound rather than bandwidth-bound. */
   [[nodiscard]] static constexpr CompressionPolicy Fast() noexcept {
      return CompressionPolicy{
        .threshold_bytes_ = COMPRESSION_FAST_THRESHOLD,
        .gzip_level_      = 3,
        .brotli_quality_  = 3,
        .brotli_window_   = BROTLI_FAST_WINDOW,
      };
   }
};

/**
 * @brief Choose the coding to answer a request with.
 *
 * Implements RFC 9110 12.5.3 negotiation over `Accept-Encoding`: known codings are considered with
 * their quality values, `q=0` is a refusal, `*` supplies a default, and the strongest accepted
 * coding this build supports wins. Identity is always an option, since it means "no coding".
 *
 * @param accept_encoding Value of the request's `Accept-Encoding`, or empty when absent.
 *
 * @return The coding to use, or `Encoding::NONE` for identity.
 *
 * @note An empty or absent header means identity: a client that says nothing gets bytes it can read
 *       without decoding.
 */
[[nodiscard]] Encoding NegotiateEncoding(std::string_view accept_encoding) noexcept;

/**
 * @brief Whether a content type benefits from compression.
 *
 * @param content_type `Content-Type` value, possibly with parameters.
 *
 * @return True for text and structured formats, false for what is already compressed.
 *
 * @note Re-compressing a JPEG or a zip costs CPU and produces a slightly larger body, and some
 *       clients treat `Content-Encoding: gzip` on an image as a corruption.
 */
[[nodiscard]] bool IsCompressible(std::string_view content_type) noexcept;

/**
 * @brief Compress a buffer with the requested coding.
 *
 * @param encoding Coding to produce; `Encoding::NONE` returns the input unchanged.
 * @param data Bytes to compress.
 * @param policy Level, quality and window to use.
 *
 * @return The encoded bytes, or an empty string when encoding failed or was not attempted.
 *
 * @note An empty result for a non-empty input means "send it uncompressed": compression is an
 *       optimisation, and a failure to compress must never fail a request.
 */
[[nodiscard]] std::string
Compress(Encoding encoding, std::string_view data, CompressionPolicy policy) noexcept(false);

/**
 * @brief Apply content coding to a response for a given request.
 *
 * This is the whole integration: it negotiates, checks the body and content type, compresses, and
 * rewrites `Content-Encoding`, `Content-Length` and `Vary`. A response that is already encoded,
 * that has no body, or whose type is already compressed is left untouched.
 *
 * @param response Response to modify in place.
 * @param accept_encoding Value of the request's `Accept-Encoding`.
 * @param policy Threshold, levels and quality.
 *
 * @return The coding actually applied.
 *
 * @note `Vary: Accept-Encoding` is added whenever compression is *possible*, not only when applied.
 *       That is what stops a shared cache from handing a gzipped body to a client that asked for
 *       identity - the failure mode that makes a correct implementation look broken.
 */
Encoding ApplyCompression(
  HttpResponse&     response,
  std::string_view  accept_encoding,
  CompressionPolicy policy
) noexcept(false);

/**
 * @brief Decode a response body encoded with gzip or brotli.
 *
 * @param encoding Coding to decode; `Encoding::NONE` returns the input unchanged.
 * @param data Encoded bytes.
 *
 * @return Decoded bytes.
 *
 * @throws TransportError with `ErrorCode::UNSUPPORTED` when the build lacks the decoder, or
 *         `ErrorCode::INVALID_HTTP` when the payload is truncated or corrupt.
 */
[[nodiscard]] std::string DecodeBody(Encoding encoding, std::string_view data) noexcept(false);

}  // namespace transport
