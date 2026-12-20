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

#include <jspronet/http/Router.h>

#include <jspronet/http/Query.h>

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace transport {
namespace {

/** @brief One compiled pattern segment. */
struct Segment {
   enum class Kind : std::uint8_t {
      LITERAL,
      PARAM,
      WILDCARD,
   };

   Kind        kind_{Kind::LITERAL};
   std::string text_{};
};

/** @brief One registered route with its compiled pattern. */
struct RouteEntry {
   Method               method_{Method::GET};
   std::vector<Segment> segments_{};
   Router::RouteHandler handler_{};
};

/** @brief Split a path into segments, ignoring one leading slash. */
std::vector<std::string_view>
SplitPath(std::string_view path) {
   std::vector<std::string_view> segments{};
   if (!path.empty() && path.front() == '/') {
      path.remove_prefix(1);
   }
   if (path.empty()) {
      return segments;
   }

   std::size_t offset = 0;
   while (offset <= path.size()) {
      auto const slash = path.find('/', offset);
      auto const end   = slash == std::string_view::npos ? path.size() : slash;
      segments.push_back(path.substr(offset, end - offset));
      if (slash == std::string_view::npos) {
         break;
      }
      offset = slash + 1;
   }
   return segments;
}

/** @brief Compile one path segment of a route pattern. */
Segment
CompileSegment(std::string_view part, std::size_t index, std::size_t count) {
   if (part == "*") {
      if (index + 1 != count) {
         throw std::invalid_argument("Route wildcard must be the last segment");
      }

      return Segment{.kind_ = Segment::Kind::WILDCARD, .text_ = "*"};
   }

   if (!part.empty() && part.front() == ':') {
      if (part.size() == 1) {
         throw std::invalid_argument("Route parameter needs a name");
      }

      return Segment{.kind_ = Segment::Kind::PARAM, .text_ = std::string{part.substr(1)}};
   }

   if (part.find_first_of(":*") != std::string_view::npos) {
      throw std::invalid_argument("Route literal segment cannot contain ':' or '*'");
   }

   return Segment{.kind_ = Segment::Kind::LITERAL, .text_ = std::string{part}};
}

std::vector<Segment>
Compile(std::string const& pattern) {
   if (pattern.empty() || pattern.front() != '/') {
      throw std::invalid_argument("Route pattern must start with '/'");
   }

   std::vector<Segment> segments{};
   auto const           raw = SplitPath(pattern);
   for (std::size_t i = 0; i < raw.size(); ++i) {
      segments.push_back(CompileSegment(raw.at(i), i, raw.size()));
   }
   return segments;
}

std::string_view
PathOf(std::string_view target) noexcept {
   auto const end = target.find('?');
   if (end == std::string_view::npos) {
      return target;
   }
   return target.substr(0, end);
}

/** @brief Whether a compiled route matches the decoded path segments and captures parameters. */
bool
MatchSegments(
  std::vector<Segment> const&     pattern,
  std::vector<std::string> const& path,
  RouteParams&                    params
) {
   params.values_.clear();
   std::size_t index = 0;

   for (auto const& segment : pattern) {
      if (segment.kind_ == Segment::Kind::WILDCARD) {
         std::string remainder{};
         for (std::size_t i = index; i < path.size(); ++i) {
            if (i != index) {
               remainder.push_back('/');
            }
            remainder.append(path.at(i));
         }
         params.values_.emplace_back("*", std::move(remainder));
         return true;
      }

      if (index >= path.size()) {
         return false;
      }

      if (segment.kind_ == Segment::Kind::PARAM) {
         params.values_.emplace_back(segment.text_, path.at(index));
      } else if (segment.text_ != path.at(index)) {
         return false;
      }
      ++index;
   }

   return index == path.size();
}

std::string
AllowedHeader(std::vector<std::string> const& methods) {
   std::string result{};
   for (auto const& method : methods) {
      if (!result.empty()) {
         result.append(", ");
      }
      result.append(method);
   }
   return result;
}

/** @brief Decode the path segments of a request target. */
std::vector<std::string>
DecodePath(std::string_view target) {
   auto const               raw_path = SplitPath(PathOf(target));
   std::vector<std::string> path{};
   path.reserve(raw_path.size());
   for (auto const& segment : raw_path) {
      path.push_back(PercentDecode(segment, false));
   }

   return path;
}

/** @brief Record a method allowed for a matched path, once. */
void
RecordAllowed(Router::RouteResult& result, Method allowed) {
   auto const name = std::string{MethodName(allowed)};
   if (name.empty()) {
      return;
   }

   auto const& methods = result.allowed_methods_;
   if (std::ranges::find(methods, name) == methods.end()) {
      result.allowed_methods_.push_back(name);
   }
}

/** @brief Whether an already matched route answers the requested method. */
bool
MethodMatches(Method route, Method requested, bool& explicit_head) {
   if (route == requested) {
      if (route == Method::HEAD) {
         explicit_head = true;
      }

      return true;
   }

   return requested == Method::HEAD && route == Method::GET && !explicit_head;
}

/** @brief Whether a matching route replaces the handler selected so far. */
bool
ShouldSelect(RouteEntry const& route, Method requested, Router::RouteResult const& result) {
   return !result.handler_ || route.method_ == requested || route.method_ == Method::HEAD;
}

/** @brief Add `HEAD` to the allowed methods when a `GET` route can answer it implicitly. */
void
AddHeadFallback(Router::RouteResult& result, Method requested) {
   auto const& methods = result.allowed_methods_;
   auto const  has     = [&methods](std::string_view name) {
      return std::ranges::find(methods, name) != methods.end();
   };

   if (requested != Method::HEAD || !has("GET") || has("HEAD")) {
      return;
   }

   result.allowed_methods_.emplace_back("HEAD");
}

}  // namespace

struct Router::Impl {
   std::vector<RouteEntry> routes_{};
   HttpResponse            not_found_{HttpResponse::Text(Status::NOT_FOUND, "Not Found")};
};

Router::Router()
   : impl_{std::make_shared<Impl>()} {}

Router::Router(std::shared_ptr<Impl> impl)
   : impl_{std::move(impl)} {}

Router&
Router::Route(Method method, std::string pattern, RouteHandler handler) {
   auto segments = Compile(pattern);
   impl_->routes_.push_back(
     RouteEntry{.method_ = method, .segments_ = std::move(segments), .handler_ = std::move(handler)}
   );
   return *this;
}

Router&
Router::Get(std::string pattern, RouteHandler handler) {
   return Route(Method::GET, std::move(pattern), std::move(handler));
}

Router&
Router::Post(std::string pattern, RouteHandler handler) {
   return Route(Method::POST, std::move(pattern), std::move(handler));
}

Router&
Router::Put(std::string pattern, RouteHandler handler) {
   return Route(Method::PUT, std::move(pattern), std::move(handler));
}

Router&
Router::Patch(std::string pattern, RouteHandler handler) {
   return Route(Method::PATCH, std::move(pattern), std::move(handler));
}

Router&
Router::Delete(std::string pattern, RouteHandler handler) {
   return Route(Method::DEL, std::move(pattern), std::move(handler));
}

Router&
Router::Options(std::string pattern, RouteHandler handler) {
   return Route(Method::OPTIONS, std::move(pattern), std::move(handler));
}

Router&
Router::Head(std::string pattern, RouteHandler handler) {
   return Route(Method::HEAD, std::move(pattern), std::move(handler));
}

Router&
Router::NotFound(HttpResponse response) {
   impl_->not_found_ = std::move(response);
   return *this;
}

Router::RouteResult
Router::Match(Method method, std::string_view target) const {
   auto const path = DecodePath(target);

   RouteResult result{};
   bool        path_matched  = false;
   bool        explicit_head = false;

   for (auto const& route : impl_->routes_) {
      RouteParams params{};
      if (!MatchSegments(route.segments_, path, params)) {
         continue;
      }

      path_matched = true;
      RecordAllowed(result, route.method_);

      if (
        !MethodMatches(route.method_, method, explicit_head) || !ShouldSelect(route, method, result)
      ) {
         continue;
      }

      result.status_  = Status::OK;
      result.handler_ = route.handler_;
      result.params_  = std::move(params);
   }

   if (result.handler_) {
      return result;
   }

   result.status_ = path_matched ? Status::METHOD_NOT_ALLOWED : Status::NOT_FOUND;
   AddHeadFallback(result, method);
   return result;
}

Server::RequestHandler
Router::Handler() const {
   auto impl = impl_;
   return [impl](Server::Request const& request) {
      auto result = Router{impl}.Match(request.Method(), request.Target());
      if (result.handler_) {
         return result.handler_(request, result.params_);
      }

      if (result.status_ == Status::METHOD_NOT_ALLOWED) {
         auto response = HttpResponse::Text(Status::METHOD_NOT_ALLOWED, "Method Not Allowed");
         response.SetHeader("Allow", AllowedHeader(result.allowed_methods_));
         return response;
      }

      return impl->not_found_;
   };
}

}  // namespace transport
