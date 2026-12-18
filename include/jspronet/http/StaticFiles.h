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

#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/http/HttpResponse.h>

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>

namespace transport {

/**
 * @brief `Content-Type` for a file name, from its extension.
 *
 * The mapping is deliberately a short allow-list of what a web build actually emits rather than a
 * full IANA table: an unknown extension gets `application/octet-stream`, which makes the browser
 * download the file instead of guessing at a type and executing it.
 *
 * @param path File name or path; only the part after the last `.` is inspected.
 *
 * @return A media type, never empty.
 *
 * @note The distinction that matters is `text/javascript` versus `text/html`: a stylesheet served
 * as `text/html` is refused by the browser (strict MIME checking), so a bundle whose CSS lives in
 *       a separate file silently loses its styling in production.
 */
[[nodiscard]] std::string_view MimeType(std::string_view path) noexcept;

/**
 * @brief A read-only resource looked up by path, as a web build emits it.
 *
 * Both entry points return an empty view for a missing path, so the caller decides whether that is
 * a 404 or a fallback. The bytes must outlive the response, which is what makes a
 * `std::string_view` over embedded data - or over a memory-mapped file - the right shape here.
 */
using ResourceLookup = std::function<std::string_view(std::string_view path)>;

/**
 * @brief How to answer a path the resource set does not contain.
 */
enum class SpaFallback : std::uint8_t {
   /** @brief Answer 404. Correct for a plain file server. */
   NONE,
   /**
    * @brief Answer `index.html` for any extensionless path.
    *
    * Client-side routers own URLs such as `/settings/network`, which exist only in the browser. A
    * server that answered 404 for them would break every deep link and every refresh, which is why
    * this is the default for a single-page application - and why it is not applied to a path with
    * an extension: a missing `.js` must stay a 404, or the browser receives HTML where it expects
    * JavaScript and reports a syntax error that points at the wrong file.
    */
   INDEX,
};

/**
 * @brief Options for `StaticFiles`.
 */
struct StaticFilesConfig {
   /** @brief Prefix to strip from the request target before the lookup, e.g. `/app`. */
   std::string mount_{};

   /** @brief Path answered for `/` and, with `SpaFallback::INDEX`, for unknown paths. */
   std::string index_{"index.html"};

   /** @brief Fallback behaviour for a path that does not exist. */
   SpaFallback fallback_{SpaFallback::INDEX};

   /** @brief Extra `Cache-Control` for a matched path; empty leaves the header off. */
   std::string cache_control_{};

   /**
    * @brief Whether to answer `HEAD` with headers and no body.
    *
    * `Server` already strips the body of a `HEAD` response, so this only matters when the responses
    * are written by a caller that does not.
    */
   bool honour_head_{true};
};

/**
 * @brief Serve a set of in-memory resources as an HTTP handler.
 *
 * This is the piece a server that embeds a web UI needs and the one thing every project writes
 * badly: the parent repository's own version maps every extension except `.js` to `text/html`,
 * which loses the stylesheet in a production build. Nothing here is clever - a lookup, a MIME type,
 * a 404 or a fallback - but getting it right once is cheaper than getting it wrong per project.
 *
 * @param resources Lookup over the resource set, usually a generated `name -> bytes` map.
 * @param config Mount point, index file and fallback behaviour.
 *
 * @return A handler usable directly as `Server::OnRequest`, ignoring the request beyond its target
 *         and method.
 *
 * @note Bodies are copied into the response, because `HttpResponse` owns its bytes once compression
 *       may rewrite them. For a bundle of a few hundred kilobytes that is one copy per request; a
 *       cache in front (`ETag`, `Last-Modified`) is the next step if that ever shows up in a
 * profile.
 */
[[nodiscard]] std::function<HttpResponse(HttpRequest const&)>
StaticFiles(ResourceLookup resources, StaticFilesConfig config = {});

/**
 * @brief Overload for the common case of an owning map of `path -> contents`.
 *
 * @param resources Map from path (no leading slash) to file contents.
 * @param config Mount point, index file and fallback behaviour.
 *
 * @return A handler usable directly as `Server::OnRequest`.
 *
 * @note The map is captured by reference, so it must outlive the server. Passing a generated
 *       `static const` table is the intended use.
 */
[[nodiscard]] std::function<HttpResponse(HttpRequest const&)> StaticFiles(
  std::map<std::string, std::string, std::less<>> const& resources,
  StaticFilesConfig                                      config = {}
);

}  // namespace transport
