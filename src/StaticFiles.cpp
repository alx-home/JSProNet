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

#include <jspronet/StaticFiles.h>

#include <algorithm>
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

}  // namespace

std::string_view
MimeType(std::string_view path) noexcept {
   auto const extension = ExtensionOf(path);

   if (extension.empty()) {
      return "application/octet-stream";
   }

   // Lowercased in place for comparison: extensions are case-insensitive on the platforms a build
   // runs on, so `App.JS` must not fall through to the binary type.
   auto lowered = [extension] {
      std::string value{extension};
      std::ranges::transform(value, value.begin(), [](char character) {
         return static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
      });
      return value;
   }();

   auto const matches = [&lowered](std::string_view candidate) {
      return lowered == candidate;
   };

   // The types a web build actually emits. `text/javascript` rather than the older
   // `application/javascript` because that is what RFC 9239 designates.
   if (matches("html") || matches("htm")) {
      return "text/html; charset=utf-8";
   }
   if (matches("js") || matches("mjs")) {
      return "text/javascript; charset=utf-8";
   }
   if (matches("css")) {
      return "text/css; charset=utf-8";
   }
   if (matches("json") || matches("map")) {
      return "application/json";
   }
   if (matches("svg")) {
      return "image/svg+xml";
   }
   if (matches("png")) {
      return "image/png";
   }
   if (matches("jpg") || matches("jpeg")) {
      return "image/jpeg";
   }
   if (matches("gif")) {
      return "image/gif";
   }
   if (matches("webp")) {
      return "image/webp";
   }
   if (matches("avif")) {
      return "image/avif";
   }
   if (matches("ico")) {
      return "image/x-icon";
   }
   if (matches("woff")) {
      return "font/woff";
   }
   if (matches("woff2")) {
      return "font/woff2";
   }
   if (matches("ttf")) {
      return "font/ttf";
   }
   if (matches("otf")) {
      return "font/otf";
   }
   if (matches("txt") || matches("md")) {
      return "text/plain; charset=utf-8";
   }
   if (matches("xml")) {
      return "application/xml";
   }
   if (matches("wasm")) {
      return "application/wasm";
   }
   if (matches("pdf")) {
      return "application/pdf";
   }
   if (matches("webmanifest")) {
      return "application/manifest+json";
   }

   // Unknown: octet-stream makes the browser download it rather than interpret it as something.
   return "application/octet-stream";
}

std::function<HttpResponse(HttpRequest const&)>
StaticFiles(ResourceLookup resources, StaticFilesConfig config) {
   if (!config.index_.empty() && config.index_.front() == '/') {
      config.index_.erase(0, 1);
   }

   if (!config.mount_.empty() && config.mount_.front() != '/') {
      config.mount_.insert(config.mount_.begin(), '/');
   }

   // The mount point is matched with or without its trailing slash, so both `/app` and `/app/`
   // resolve to the index.
   std::string mount = config.mount_;
   while (mount.size() > 1 && mount.back() == '/') {
      mount.pop_back();
   }

   return [resources = std::move(resources),
           config    = std::move(config),
           mount     = std::move(mount)](HttpRequest const& request) -> HttpResponse {
      auto target = request.target_;

      // Strip the query and fragment before anything else: `?v=1` is not part of the path.
      if (auto const query = target.find_first_of("?#"); query != std::string::npos) {
         target.resize(query);
      }

      if (!mount.empty() && mount != "/") {
         if (target == mount) {
            target = "/";
         } else if (
           target.size() > mount.size() && target.starts_with(mount) && target[mount.size()] == '/'
         ) {
            target.erase(0, mount.size());
         } else {
            // Outside the mount point.
            return HttpResponse::Text(Status::NOT_FOUND, "Not Found");
         }
      }

      // A directory request means the index.
      if (target.empty() || target == "/") {
         target = "/" + config.index_;
      }

      // Strip the leading slash: resources are keyed by relative path.
      auto const key = target.starts_with("/") ? target.substr(1) : target;

      if (auto const found = resources(key); !found.empty()) {
         return Serve(key, found, config);
      }

      // A missing file must stay a 404 even with a SPA fallback: answering HTML where the browser
      // asked for JavaScript produces a syntax error in an unrelated file, which is a memorable way
      // to lose an afternoon.
      if (config.fallback_ == SpaFallback::NONE || HasExtension(key)) {
         return HttpResponse::Text(Status::NOT_FOUND, "Not Found");
      }

      if (auto const index = resources(config.index_); !index.empty()) {
         return Serve(config.index_, index, config);
      }

      return HttpResponse::Text(Status::NOT_FOUND, "Not Found");
   };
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
