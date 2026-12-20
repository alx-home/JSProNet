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

#include <jspronet/server/Server.h>

#include <jspronet/http/Cookie.h>
#include <jspronet/http/Query.h>

#include <string>
#include <string_view>
#include <utility>

namespace transport {

Server::Request::Request(
  HttpRequest                     request,
  std::shared_ptr<PlainTransport> transport,
  std::size_t                     body_bytes,
  std::string                     peer,
  struct Limits                   limits
)
   : request_{std::move(request)}
   , transport_{std::move(transport)}
   , body_bytes_{body_bytes}
   , peer_{std::move(peer)}
   , limits_{limits} {}

std::string_view
Server::Request::Path() const noexcept {
   auto const end = request_.target_.find_first_of("?#");
   if (end == std::string::npos) {
      return request_.target_;
   }

   return std::string_view{request_.target_}.substr(0, end);
}

std::string_view
Server::Request::QueryString() const noexcept {
   auto const start = request_.target_.find('?');
   if (start == std::string::npos) {
      return {};
   }

   auto const end = request_.target_.find('#', start + 1);
   return std::string_view{request_.target_}.substr(
     start + 1, end == std::string::npos ? std::string::npos : end - start - 1
   );
}

std::optional<std::string>
Server::Request::Query(std::string_view name) const {
   return QueryValue(QueryString(), name);
}

std::optional<std::string>
Server::Request::Cookie(std::string_view name) const {
   auto const header = request_.Get(Header::COOKIE);
   if (!header) {
      return std::nullopt;
   }

   return FindCookie(*header, name);
}

Promise<std::string>
Server::Request::ReadBody() noexcept(false) {
   // The parser retains the body (bounded by `Limits::body_bytes_`), so hand it over once. A second
   // call returns empty rather than replaying it: a handler that needs the body twice should keep
   // the returned string.
   if (body_consumed_) {
      return Promise<std::string>::Resolve(std::string{});
   }

   body_consumed_ = true;
   return Promise<std::string>::Resolve(std::move(request_.body_));
}

}  // namespace transport
