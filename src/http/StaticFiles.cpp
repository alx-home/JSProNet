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

#include <jspronet/http/StaticFiles.h>

#include <algorithm>
#include <array>
#include <string>
#include <utility>

namespace transport {
namespace {

/** @brief Extension of a path, or an empty view when it has none. */
std::string_view
ExtensionOf(std::string_view path) noexcept {
   // A dot in a directory name is not an extension, so only the last segment counts.
   auto const slash = path.find_last_of('/');
   auto const name  = slash == std::string_view::npos ? path : path.substr(slash + 1);
   auto const dot   = name.find_last_of('.');

   if (dot == std::string_view::npos || dot == 0) {
      return {};
   }

   return name.substr(dot + 1);
}

/** @brief Whether a path is a client-side route rather than a file request. */
bool
HasExtension(std::string_view path) noexcept {
   return !ExtensionOf(path).empty();
}

/** @brief Build a `200 OK` response for one resource. */
HttpResponse
Serve(std::string_view path, std::string_view body, StaticFilesConfig const& config) {
   auto response = HttpResponse::With(Status::OK, std::string{body}, MimeType(path));

   if (!config.cache_control_.empty()) {
      response.SetHeader("Cache-Control", config.cache_control_);
   }

   return response;
}

/** @brief Case-insensitive comparison without allocating; `lower` is already lowercase. */
bool
EqualsLowerAscii(std::string_view value, std::string_view lower) noexcept {
   if (value.size() != lower.size()) {
      return false;
   }

   for (std::size_t i = 0; i < value.size(); ++i) {
      auto const character = static_cast<unsigned char>(value.at(i));
      auto const lowered   = static_cast<char>(std::tolower(character));

      if (lowered != lower.at(i)) {
         return false;
      }
   }

   return true;
}

/**
 * @brief One row of the media-type table.
 *
 * A table rather than a chain of comparisons: the chain is what a reviewer reads as a list and a
 * complexity metric rightly flags as 27 branches, while the data itself is flat and auditable.
 */
struct MimeEntry {
   std::string_view extension_;
   std::string_view type_;
};

/**
 * @brief The extensions a web build actually emits.
 *
 * `text/javascript` rather than the older `application/javascript`, which is what RFC 9239
 * designates; a stylesheet served as `text/html` is refused by the browser, which is the failure
 * this whole handler exists to prevent.
 */
constexpr auto MIME_TABLE = std::to_array<MimeEntry>({
  {.extension_ = "html", .type_ = "text/html; charset=utf-8"},
  {.extension_ = "htm", .type_ = "text/html; charset=utf-8"},
  {.extension_ = "js", .type_ = "text/javascript; charset=utf-8"},
  {.extension_ = "mjs", .type_ = "text/javascript; charset=utf-8"},
  {.extension_ = "css", .type_ = "text/css; charset=utf-8"},
  {.extension_ = "json", .type_ = "application/json"},
  {.extension_ = "map", .type_ = "application/json"},
  {.extension_ = "svg", .type_ = "image/svg+xml"},
  {.extension_ = "png", .type_ = "image/png"},
  {.extension_ = "jpg", .type_ = "image/jpeg"},
  {.extension_ = "jpeg", .type_ = "image/jpeg"},
  {.extension_ = "gif", .type_ = "image/gif"},
  {.extension_ = "webp", .type_ = "image/webp"},
  {.extension_ = "avif", .type_ = "image/avif"},
  {.extension_ = "ico", .type_ = "image/x-icon"},
  {.extension_ = "woff", .type_ = "font/woff"},
  {.extension_ = "woff2", .type_ = "font/woff2"},
  {.extension_ = "ttf", .type_ = "font/ttf"},
  {.extension_ = "otf", .type_ = "font/otf"},
  {.extension_ = "txt", .type_ = "text/plain; charset=utf-8"},
  {.extension_ = "md", .type_ = "text/plain; charset=utf-8"},
  {.extension_ = "xml", .type_ = "application/xml"},
  {.extension_ = "wasm", .type_ = "application/wasm"},
  {.extension_ = "pdf", .type_ = "application/pdf"},
  {.extension_ = "webmanifest", .type_ = "application/manifest+json"},
});

}  // namespace

std::string_view
MimeType(std::string_view path) noexcept {
   auto const extension = ExtensionOf(path);
   if (extension.empty()) {
      return "application/octet-stream";
   }

   for (auto const& entry : MIME_TABLE) {
      if (EqualsLowerAscii(extension, entry.extension_)) {
         return entry.type_;
      }
   }

   // Unknown: octet-stream makes the browser download it rather than interpret it as something.
   return "application/octet-stream";
}

namespace {

/** @brief Strip the query and fragment: `?v=1` and `#top` are not part of the path. */
std::string_view
PathOf(std::string_view target) noexcept {
   if (auto const cut = target.find_first_of("?#"); cut != std::string_view::npos) {
      target = target.substr(0, cut);
   }

   return target;
}

/**
 * @brief Map a request target onto a resource key.
 *
 * @param target Request target, already stripped of its query.
 * @param mount Mount point, or an empty string for the root.
 * @param index Index file name.
 *
 * @return The key to look up, or `nullopt` when the target is outside the mount point.
 */
std::optional<std::string>
KeyOf(std::string_view target, std::string_view mount, std::string_view index) {
   if (!mount.empty() && mount != "/") {
      if (target == mount) {
         target = "/";
      } else if (
        target.size() > mount.size() && target.starts_with(mount) && target.at(mount.size()) == '/'
      ) {
         target.remove_prefix(mount.size());
      } else {
         return std::nullopt;
      }
   }

   if (target.empty() || target == "/") {
      return std::string{index};
   }

   return std::string{target.starts_with("/") ? target.substr(1) : target};
}

/** @brief `mount` without its trailing slashes, keeping a lone `/` intact. */
std::string_view
TrimTrailingSlashes(std::string_view mount) noexcept {
   while (mount.size() > 1 && mount.back() == '/') {
      mount.remove_suffix(1);
   }

   return mount;
}

/**
 * @brief Normalise `index_` and `mount_` so lookups always see a bare index name and a leading
 *        slash on the mount point.
 *
 * @param config Configuration as the caller supplied it.
 *
 * @return The normalised configuration.
 */
StaticFilesConfig
Normalise(StaticFilesConfig config) {
   if (!config.index_.empty() && config.index_.front() == '/') {
      config.index_.erase(0, 1);
   }

   if (!config.mount_.empty() && config.mount_.front() != '/') {
      config.mount_.insert(config.mount_.begin(), '/');
   }

   // The mount point is matched with or without its trailing slash, so both `/app` and `/app/`
   // resolve to the index.
   config.mount_ = std::string{TrimTrailingSlashes(config.mount_)};
   return config;
}

/**
 * @brief Answer one request from the resource set.
 *
 * @param resources Lookup over the embedded files.
 * @param config Normalised configuration.
 * @param request Request to serve.
 *
 * @return 200 with the file, 404, or the SPA fallback.
 */
HttpResponse
ServeRequest(
  ResourceLookup const&    resources,
  StaticFilesConfig const& config,
  HttpRequest const&       request
) {
   auto const key = KeyOf(PathOf(request.target_), config.mount_, config.index_);
   if (!key) {
      return HttpResponse::Text(Status::NOT_FOUND, "Not Found");
   }

   if (auto const found = resources(*key); !found.empty()) {
      return Serve(*key, found, config);
   }

   // A missing file must stay a 404 even with a SPA fallback: answering HTML where the browser
   // asked for JavaScript produces a syntax error in an unrelated file, which is a memorable way
   // to lose an afternoon.
   if (config.fallback_ == SpaFallback::NONE || HasExtension(*key)) {
      return HttpResponse::Text(Status::NOT_FOUND, "Not Found");
   }

   if (auto const index = resources(config.index_); !index.empty()) {
      return Serve(config.index_, index, config);
   }

   return HttpResponse::Text(Status::NOT_FOUND, "Not Found");
}

}  // namespace

std::function<HttpResponse(HttpRequest const&)>
StaticFiles(ResourceLookup resources, StaticFilesConfig config) {
   config = Normalise(std::move(config));

   struct Handler {
      ResourceLookup     resources_;
      StaticFilesConfig  config_;

      /**
       * @brief Answer one request from the captured resource set.
       *
       * @param request Incoming request.
       *
       * @return The response, copied from the resource bytes.
       *
       * @throws std::bad_alloc if the response body cannot be allocated.
       */
      HttpResponse operator()(HttpRequest const& request) const noexcept(false) {
         return ServeRequest(resources_, config_, request);
      }
   };

   return Handler{.resources_ = std::move(resources), .config_ = std::move(config)};
}

std::function<HttpResponse(HttpRequest const&)>
StaticFiles(
  std::map<std::string, std::string, std::less<>> const& resources,
  StaticFilesConfig                                      config
) {
   return StaticFiles(
     [&resources](std::string_view path) -> std::string_view {
        auto const it = resources.find(path);
        return it == resources.end() ? std::string_view{} : std::string_view{it->second};
     },
     std::move(config)
   );
}

}  // namespace transport
