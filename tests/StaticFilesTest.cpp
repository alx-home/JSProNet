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
 * @file StaticFilesTest.cpp
 * @brief End-to-end checks for the static-file handler a web UI needs.
 *
 * The handler exists because the obvious version is wrong in a specific, silent way: a build emits
 * a separate `.css`, and a stylesheet served as `text/html` is refused by the browser. So the MIME
 * table and the SPA fallback are asserted here rather than trusted.
 */

#include <jspronet/http/StaticFiles.h>

#include <catch2/catch_test_macros.hpp>

#include <functional>
#include <map>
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

/** @brief A minimal build output: an index, a bundle, a stylesheet, a font and an icon. */
std::map<std::string, std::string, std::less<>> const&
Bundle() {
   static std::map<std::string, std::string, std::less<>> const RESOURCES{
     {"index.html", "<!doctype html><div id=root></div>"},
     {"assets/app.js", "console.log('app')"},
     {"assets/app.css", "body{margin:0}"},
     {"assets/font.woff2", "font-bytes"},
     {"favicon.ico", "icon"},
     {"manifest.webmanifest", "{}"},
   };
   return RESOURCES;
}

/** @brief Run the handler against one target. */
transport::HttpResponse
Get(
  std::function<transport::HttpResponse(transport::HttpRequest const&)> const& handler,
  std::string const&                                                           target,
  transport::Method method = transport::Method::GET
) {
   auto request    = transport::HttpRequest{};
   request.method_ = method;
   request.target_ = target;

   return handler(request);
}

/** @brief Value of a response header, or an empty string when absent. */
std::string
HeaderOf(transport::HttpResponse const& response, std::string_view name) {
   for (auto const& [field, value] : response.headers_) {
      if (transport::EqualsAsciiNoCase(field, name)) {
         return value;
      }
   }

   return {};
}

}  // namespace

TEST_CASE("A media type is chosen from the extension", "[static]") {
   // The four that decide whether a production build renders at all.
   REQUIRE(transport::MimeType("app.js") == "text/javascript; charset=utf-8");
   REQUIRE(transport::MimeType("app.css") == "text/css; charset=utf-8");
   REQUIRE(transport::MimeType("index.html") == "text/html; charset=utf-8");
   REQUIRE(transport::MimeType("font.woff2") == "font/woff2");

   // Case does not matter: a build can emit `App.JS`.
   REQUIRE(transport::MimeType("App.JS") == "text/javascript; charset=utf-8");
   REQUIRE(transport::MimeType("Style.CSS") == "text/css; charset=utf-8");

   // An unknown extension must not be guessed at: `octet-stream` makes the browser download it
   // instead of interpreting it as something it is not.
   REQUIRE(transport::MimeType("data.xyz") == "application/octet-stream");
   REQUIRE(transport::MimeType("noextension") == "application/octet-stream");

   // A dot in a directory name is not an extension.
   REQUIRE(transport::MimeType("v1.2/app") == "application/octet-stream");
   // A dotfile has no extension either.
   REQUIRE(transport::MimeType(".gitignore") == "application/octet-stream");

   // Types a web build emits beyond the core four.
   REQUIRE(transport::MimeType("icon.svg") == "image/svg+xml");
   REQUIRE(transport::MimeType("app.wasm") == "application/wasm");
   REQUIRE(transport::MimeType("data.json") == "application/json");
   REQUIRE(transport::MimeType("site.webmanifest") == "application/manifest+json");
   REQUIRE(transport::MimeType("favicon.ico") == "image/x-icon");
}

TEST_CASE("The index is served for a directory request", "[static]") {
   auto const handler = transport::StaticFiles(Bundle());

   for (auto const* target : {"/", "/index.html"}) {
      INFO("target " << target);
      auto const response = Get(handler, target);

      REQUIRE(response.status_ == transport::Status::OK);
      REQUIRE(response.body_ == "<!doctype html><div id=root></div>");
      REQUIRE(HeaderOf(response, "Content-Type") == "text/html; charset=utf-8");
   }
}

TEST_CASE("A file is served with its own media type", "[static]") {
   auto const handler = transport::StaticFiles(Bundle());

   struct Case {
      char const* target_;
      char const* body_;
      char const* type_;
   };

   for (auto const& item :
        {Case{
           .target_ = "/assets/app.js",
           .body_   = "console.log('app')",
           .type_   = "text/javascript; charset=utf-8"
         },
         Case{
           .target_ = "/assets/app.css",
           .body_   = "body{margin:0}",
           .type_   = "text/css; charset=utf-8"
         },
         Case{.target_ = "/assets/font.woff2", .body_ = "font-bytes", .type_ = "font/woff2"},
         Case{.target_ = "/favicon.ico", .body_ = "icon", .type_ = "image/x-icon"}}) {
      INFO("target " << item.target_);

      auto const response = Get(handler, item.target_);
      REQUIRE(response.status_ == transport::Status::OK);
      REQUIRE(response.body_ == item.body_);
      REQUIRE(HeaderOf(response, "Content-Type") == item.type_);
   }
}

TEST_CASE("A query string is not part of the path", "[static]") {
   // A cache-busting suffix or a router query is stripped before the lookup; without this every
   // `app.js?v=abc` would 404.
   auto const handler = transport::StaticFiles(Bundle());

   for (auto const* target : {"/assets/app.js?v=abc", "/index.html#top"}) {
      INFO("target " << target);
      REQUIRE(Get(handler, target).status_ == transport::Status::OK);
   }
}

TEST_CASE("A missing file is a 404 even with the SPA fallback on", "[static]") {
   // The important half of the fallback rule: answering HTML where the browser asked for JavaScript
   // makes it fail to parse a file that is not even the one at fault.
   auto const handler =
     transport::StaticFiles(Bundle(), {.fallback_ = transport::SpaFallback::INDEX});

   for (auto const* target : {"/assets/missing.js", "/missing.css", "/nope.png"}) {
      INFO("target " << target);
      auto const response = Get(handler, target);
      REQUIRE(response.status_ == transport::Status::NOT_FOUND);
   }
}

TEST_CASE("An unknown client-side route falls back to the index", "[static]") {
   // Every deep link and every refresh of a routed page arrives here with no extension.
   auto const handler =
     transport::StaticFiles(Bundle(), {.fallback_ = transport::SpaFallback::INDEX});

   for (auto const* target : {"/settings/network", "/a/b/c"}) {
      INFO("target " << target);
      auto const response = Get(handler, target);
      REQUIRE(response.status_ == transport::Status::OK);
      REQUIRE(response.body_ == "<!doctype html><div id=root></div>");
      // The fallback is HTML whatever the route looked like.
      REQUIRE(HeaderOf(response, "Content-Type") == "text/html; charset=utf-8");
   }
}

TEST_CASE("The fallback can be turned off", "[static]") {
   auto const handler =
     transport::StaticFiles(Bundle(), {.fallback_ = transport::SpaFallback::NONE});

   REQUIRE(Get(handler, "/settings/network").status_ == transport::Status::NOT_FOUND);
}

TEST_CASE("A mount point is stripped before the lookup", "[static]") {
   // Serving under a prefix is what lets one server own both the API and the UI without a
   // rewrite layer in front.
   auto const handler = transport::StaticFiles(Bundle(), {.mount_ = "/ui"});

   // `/ui` and `/ui/` both mean the index.
   REQUIRE(Get(handler, "/ui").status_ == transport::Status::OK);
   REQUIRE(Get(handler, "/ui/").body_ == "<!doctype html><div id=root></div>");
   REQUIRE(Get(handler, "/ui/assets/app.css").body_ == "body{margin:0}");

   // A path outside the mount is not this handler's business.
   REQUIRE(Get(handler, "/assets/app.css").status_ == transport::Status::NOT_FOUND);
   // Neither is a prefix that merely starts with the same characters.
   REQUIRE(Get(handler, "/uix/assets/app.css").status_ == transport::Status::NOT_FOUND);
}

TEST_CASE("A configured cache policy is applied to matches only", "[static]") {
   auto const handler =
     transport::StaticFiles(Bundle(), {.cache_control_ = "public, max-age=31536000, immutable"});

   REQUIRE(
     HeaderOf(Get(handler, "/assets/app.js"), "Cache-Control")
     == "public, max-age=31536000, immutable"
   );
   // A 404 carries no caching instruction, or a browser would cache the failure.
   REQUIRE(HeaderOf(Get(handler, "/assets/missing.js"), "Cache-Control").empty());
}

TEST_CASE("A custom lookup supplies the resources", "[static]") {
   // The lookup overload is what a memory-mapped or generated table uses; nothing about the handler
   // depends on `std::map`.
   static std::map<std::string, std::string, std::less<>> const RESOURCES{{"only.txt", "hello"}};

   auto const handler = transport::StaticFiles(
     [](std::string_view path) -> std::string_view {
        auto const it = RESOURCES.find(path);
        return it == RESOURCES.end() ? std::string_view{} : std::string_view{it->second};
     },
     {.index_ = "only.txt", .fallback_ = transport::SpaFallback::NONE}
   );

   REQUIRE(Get(handler, "/only.txt").body_ == "hello");
   REQUIRE(Get(handler, "/").body_ == "hello");
}

TEST_CASE("A HEAD request is answered like a GET", "[static]") {
   // The handler stays method-agnostic: `Server` strips the body of a HEAD response, and a handler
   // that answered `204` here would send a HEAD whose headers disagree with the GET.
   auto const handler = transport::StaticFiles(Bundle());

   auto const head = Get(handler, "/assets/app.js", transport::Method::HEAD);
   auto const get  = Get(handler, "/assets/app.js");

   REQUIRE(head.status_ == get.status_);
   REQUIRE(head.body_ == get.body_);
   REQUIRE(head.include_content_length_ == get.include_content_length_);
}

TEST_CASE("A mount point is normalised whatever its spelling", "[static]") {
   // Slashes on either end are a spelling detail: `/ui`, `/ui/`, `ui` and `ui/` all name the same
   // prefix, and none of them should turn a working configuration into a 404.
   for (auto const* mount : {"/ui", "/ui/", "ui", "ui/"}) {
      INFO("mount '" << mount << "'");
      auto const handler = transport::StaticFiles(Bundle(), {.mount_ = mount});

      REQUIRE(Get(handler, "/ui").status_ == transport::Status::OK);
      REQUIRE(Get(handler, "/ui/").status_ == transport::Status::OK);
      REQUIRE(Get(handler, "/ui/assets/app.css").body_ == "body{margin:0}");
      REQUIRE(Get(handler, "/assets/app.css").status_ == transport::Status::NOT_FOUND);
      // Shorter than the mount point, and not equal to it: outside the mount.
      REQUIRE(Get(handler, "/u").status_ == transport::Status::NOT_FOUND);
   }
}

TEST_CASE("A root mount is the same as no mount", "[static]") {
   auto const handler = transport::StaticFiles(Bundle(), {.mount_ = "/"});

   REQUIRE(Get(handler, "/").status_ == transport::Status::OK);
   REQUIRE(Get(handler, "/assets/app.js").body_ == "console.log('app')");
}

TEST_CASE("The index name may be spelled with a leading slash", "[static]") {
   auto const handler = transport::StaticFiles(Bundle(), {.index_ = "/index.html"});

   auto const response = Get(handler, "/");
   REQUIRE(response.status_ == transport::Status::OK);
   REQUIRE(response.body_ == "<!doctype html><div id=root></div>");
}

TEST_CASE("A target without a leading slash is looked up as written", "[static]") {
   auto const handler = transport::StaticFiles(Bundle());

   REQUIRE(Get(handler, "assets/app.js").body_ == "console.log('app')");
   // An empty target names the index, exactly like `/`.
   REQUIRE(Get(handler, "").status_ == transport::Status::OK);
}

TEST_CASE("The fallback is a 404 when the index itself is missing", "[static]") {
   // The SPA fallback can only answer what the resource set contains: a bundle without an index
   // must report the miss rather than serve an empty page with a 200.
   static std::map<std::string, std::string, std::less<>> const RESOURCES{{"app.js", "x"}};

   auto const handler =
     transport::StaticFiles(RESOURCES, {.fallback_ = transport::SpaFallback::INDEX});

   REQUIRE(Get(handler, "/app.js").status_ == transport::Status::OK);
   REQUIRE(Get(handler, "/settings/network").status_ == transport::Status::NOT_FOUND);
}
