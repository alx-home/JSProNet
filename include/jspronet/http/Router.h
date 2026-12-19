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

#include <jspronet/core/Types.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/server/Server.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace transport {

/**
 * @brief Path parameters captured by a `Router` match.
 *
 * Patterns such as `/users/:id/posts/:post` produce an ordered list of named values, and a final `*`
 * produces one `*` entry holding the remainder of the path.
 */
struct RouteParams {
   /** @brief Captured name/value pairs in pattern order. */
   std::vector<std::pair<std::string, std::string>> values_{};

   /**
    * @brief Look up a captured parameter.
    *
    * @param name Parameter name, without the leading `:`.
    *
    * @return Its decoded value, or `std::nullopt` when the pattern has no such parameter.
    */
   [[nodiscard]] std::optional<std::string_view> Get(std::string_view name) const noexcept {
      for (auto const& [key, value] : values_) {
         if (key == name) {
            return std::string_view{value};
         }
      }
      return std::nullopt;
   }

   /** @brief Whether no parameter was captured. */
   [[nodiscard]] bool Empty() const noexcept { return values_.empty(); }

   /** @brief Number of captured parameters. */
   [[nodiscard]] std::size_t Size() const noexcept { return values_.size(); }
};

/**
 * @brief Match HTTP requests against method and path patterns and dispatch to handlers.
 *
 * Patterns are absolute paths whose segments are matched against the path part of the request
 * target (the query string is ignored during routing):
 * - a literal segment matches exactly, after percent-decoding the request path segment;
 * - `:name` matches one segment and captures its percent-decoded value as `name`;
 * - a final `*` segment matches the rest of the path (possibly empty) and captures it as `*`.
 *
 * `HEAD` requests fall back to a `GET` route when no explicit `HEAD` route matches. A request whose
 * path matches another method's route is answered with `405 Method Not Allowed` and an `Allow`
 * header listing the registered methods. A `Router` is cheap to copy: copies share the same route
 * table, so `Handler()` stays valid after the original goes out of scope while the server holds it.
 *
 * ```cpp
 * transport::Router router;
 * router.Get("/users/:id", [](auto const& request, auto const& params) {
 *    return transport::HttpResponse::Text(
 *      transport::Status::OK, "user " + std::string{*params.Get("id")}
 *    );
 * });
 * server->OnRequest(router.Handler());
 * ```
 */
class Router {
public:
   /** @brief Handler for one matched route. */
   using RouteHandler = std::function<HttpResponse(Server::Request const&, RouteParams const&)>;

   /** @brief Result of matching a method and target against the route table. */
   struct RouteResult {
      /** @brief `OK` when a handler matched; `NOT_FOUND` or `METHOD_NOT_ALLOWED` otherwise. */
      Status status_{Status::NOT_FOUND};
      /** @brief Matched handler, set when `status_` is `OK`. */
      RouteHandler handler_{};
      /** @brief Captured path parameters for the matched handler. */
      RouteParams params_{};
      /** @brief Methods allowed for the matched path when `status_` is `METHOD_NOT_ALLOWED`. */
      std::vector<std::string> allowed_methods_{};
   };

   /** @brief Construct an empty router that answers `404 Not Found`. */
   Router();

   /**
    * @brief Register a handler for a method and path pattern.
    *
    * @param method Request method to match.
    * @param pattern Path pattern, for example `/users/:id`.
    * @param handler Handler invoked on a match.
    *
    * @return This router, for chaining.
    *
    * @throws std::invalid_argument for an invalid pattern (not starting with `/`, empty parameter
    *         name, wildcard not last, or `:`/`*` inside a literal segment).
    */
   Router& Route(Method method, std::string pattern, RouteHandler handler);

   /** @brief Register a `GET` route. */
   Router& Get(std::string pattern, RouteHandler handler);
   /** @brief Register a `POST` route. */
   Router& Post(std::string pattern, RouteHandler handler);
   /** @brief Register a `PUT` route. */
   Router& Put(std::string pattern, RouteHandler handler);
   /** @brief Register a `PATCH` route. */
   Router& Patch(std::string pattern, RouteHandler handler);
   /** @brief Register a `DELETE` route. */
   Router& Delete(std::string pattern, RouteHandler handler);
   /** @brief Register an `OPTIONS` route. */
   Router& Options(std::string pattern, RouteHandler handler);
   /** @brief Register a `HEAD` route. */
   Router& Head(std::string pattern, RouteHandler handler);

   /**
    * @brief Replace the response used when no route matches the path.
    *
    * @param response Response to return; its body is copied for every unmatched request.
    *
    * @return This router, for chaining.
    */
   Router& NotFound(HttpResponse response);

   /**
    * @brief Match a method and request target without invoking a handler.
    *
    * @param method Request method.
    * @param target Request target, query string included and ignored during matching.
    *
    * @return Match result, including the allowed methods for a `405`.
    */
   [[nodiscard]] RouteResult Match(Method method, std::string_view target) const;

   /**
    * @brief Build a `Server::RequestHandler` that routes every request through this table.
    *
    * @return A handler suitable for `Server::OnRequest`.
    */
   [[nodiscard]] Server::RequestHandler Handler() const;

private:
   struct Impl;
   explicit Router(std::shared_ptr<Impl> impl);
   std::shared_ptr<Impl> impl_;
};

}  // namespace transport
