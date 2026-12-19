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
 * @file CoveragePathsTest.cpp
 * @brief Edge cases of the request routing, cookie, query and session layers.
 */

#include <jspronet/http/Cookie.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/http/Query.h>
#include <jspronet/http/Router.h>
#include <jspronet/server/Server.h>
#include <jspronet/server/Session.h>
#include <jspronet/websocket/WebSocketHandshake.h>

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace std::chrono_literals;

transport::HttpResponse
Ok(std::string body = "ok") {
   return transport::HttpResponse::Text(transport::Status::OK, std::move(body));
}

transport::Server::Request
MakeRequest(transport::Method method, std::string target) {
   transport::HttpRequest raw{};
   raw.method_ = method;
   raw.target_ = std::move(target);
   return transport::Server::Request{std::move(raw), nullptr, 0};
}

}  // namespace

TEST_CASE("Router shorthand methods dispatch every HTTP verb", "[coverage][router]") {
   transport::Router router;
   router
     .Put(
       "/r",
       [](auto const&, auto const&) {
          return Ok("put");
       }
     )
     .Patch(
       "/r",
       [](auto const&, auto const&) {
          return Ok("patch");
       }
     )
     .Delete(
       "/r",
       [](auto const&, auto const&) {
          return Ok("delete");
       }
     )
     .Options(
       "/r",
       [](auto const&, auto const&) {
          return Ok("options");
       }
     )
     .Head("/r", [](auto const&, auto const&) {
        return Ok("head");
     });

   auto const handler = router.Handler();
   auto const send    = [&handler](transport::Method method) {
      auto const response = handler(MakeRequest(method, "/r"));
      REQUIRE(response.status_ == transport::Status::OK);
      return response.body_;
   };

   REQUIRE(send(transport::Method::PUT) == "put");
   REQUIRE(send(transport::Method::PATCH) == "patch");
   REQUIRE(send(transport::Method::DEL) == "delete");
   REQUIRE(send(transport::Method::OPTIONS) == "options");
   REQUIRE(send(transport::Method::HEAD) == "head");
}

TEST_CASE(
  "Router pattern validation rejects empty, unrooted and malformed patterns",
  "[coverage][router]"
) {
   transport::Router router;
   auto const        handler = [](auto const&, auto const&) {
      return Ok();
   };

   REQUIRE_THROWS_AS(router.Get("", handler), std::invalid_argument);
   REQUIRE_THROWS_AS(router.Get("relative", handler), std::invalid_argument);
   REQUIRE_THROWS_AS(router.Get("/bad:literal", handler), std::invalid_argument);
   REQUIRE_THROWS_AS(router.Get("/bad*literal", handler), std::invalid_argument);
   REQUIRE_THROWS_AS(router.Get("/a/*/b", handler), std::invalid_argument);
   REQUIRE_THROWS_AS(router.Get("/users/:", handler), std::invalid_argument);
}

TEST_CASE(
  "Router matching handles root, short paths, longer paths and wildcards",
  "[coverage][router]"
) {
   transport::Router router;
   router.Get("/", [](auto const&, auto const&) {
      return Ok("root");
   });
   router.Get("/users/:id", [](auto const&, auto const&) {
      return Ok("user");
   });
   router.Get("/files/*", [](auto const&, auto const& params) {
      return Ok(std::string{params.Get("*").value_or("")});
   });
   router.Post("/users/:id", [](auto const&, auto const&) {
      return Ok();
   });

   REQUIRE(router.Match(transport::Method::GET, "/").status_ == transport::Status::OK);
   REQUIRE(router.Match(transport::Method::GET, "/?q=1").status_ == transport::Status::OK);
   // An origin-form target without its leading slash is split the same way.
   REQUIRE(router.Match(transport::Method::GET, "users/1").status_ == transport::Status::OK);
   // A trailing slash adds an empty segment that no route matches.
   REQUIRE(
     router.Match(transport::Method::GET, "/users/1/").status_ == transport::Status::NOT_FOUND
   );
   // A pattern with more segments than the path does not match.
   REQUIRE(router.Match(transport::Method::GET, "/users").status_ == transport::Status::NOT_FOUND);
   // A path with more segments than the parameterised route does not match it.
   REQUIRE(
     router.Match(transport::Method::GET, "/users/1/extra").status_ == transport::Status::NOT_FOUND
   );
}

TEST_CASE("Router wildcard captures the remainder and may be empty", "[coverage][router]") {
   transport::Router router;
   router.Get("/files/*", [](auto const&, auto const& params) {
      return Ok(std::string{params.Get("*").value_or("missing")});
   });

   auto const handler = router.Handler();
   auto const empty   = handler(MakeRequest(transport::Method::GET, "/files"));
   REQUIRE(empty.status_ == transport::Status::OK);
   REQUIRE(empty.body_.empty());

   auto const nested = handler(MakeRequest(transport::Method::GET, "/files/a/b/c"));
   REQUIRE(nested.body_ == "a/b/c");
}

TEST_CASE("Router reports allowed methods and HEAD fallbacks", "[coverage][router]") {
   transport::Router router;
   router.Get("/thing", [](auto const&, auto const&) {
      return Ok("get");
   });
   router.Post("/thing", [](auto const&, auto const&) {
      return Ok("post");
   });
   router.Head("/head", [](auto const&, auto const&) {
      return Ok("head");
   });
   router.Get("/head", [](auto const&, auto const&) {
      return Ok("get");
   });
   router.Post("/post-only", [](auto const&, auto const&) {
      return Ok("post");
   });

   auto const handler = router.Handler();
   auto const refuse  = handler(MakeRequest(transport::Method::DEL, "/thing"));
   REQUIRE(refuse.status_ == transport::Status::METHOD_NOT_ALLOWED);
   REQUIRE(refuse.headers_.size() == 2);
   REQUIRE(refuse.headers_[0].first == "Content-Type");
   REQUIRE(refuse.headers_[1].first == "Allow");
   REQUIRE(refuse.headers_[1].second == "GET, POST");

   // An explicit HEAD route wins over the GET route and is reported once in Allow.
   auto const head = router.Match(transport::Method::HEAD, "/head");
   REQUIRE(head.status_ == transport::Status::OK);
   REQUIRE(head.allowed_methods_.size() == 2);

   // HEAD on a path that only has a POST route lists POST and adds the implicit HEAD fallback
   // only when GET exists.
   auto const post_only = router.Match(transport::Method::HEAD, "/post-only");
   REQUIRE(post_only.status_ == transport::Status::METHOD_NOT_ALLOWED);
   REQUIRE(post_only.allowed_methods_ == std::vector<std::string>{"POST"});

   auto const no_route = router.Match(transport::Method::HEAD, "/nowhere");
   REQUIRE(no_route.status_ == transport::Status::NOT_FOUND);
}

TEST_CASE("Router ignores routes whose method has no name", "[coverage][router]") {
   transport::Router router;
   router.Route(transport::Method::UNKNOWN, "/odd", [](auto const&, auto const&) {
      return Ok("odd");
   });

   auto const result = router.Match(transport::Method::GET, "/odd");
   REQUIRE(result.status_ == transport::Status::METHOD_NOT_ALLOWED);
   REQUIRE(result.allowed_methods_.empty());
}

TEST_CASE("Router parameters that miss leave a clean not-found result", "[coverage][router]") {
   transport::Router router;
   router.Get("/a/:x/b", [](auto const&, auto const&) {
      return Ok();
   });

   REQUIRE(router.Match(transport::Method::GET, "/a/1/c").status_ == transport::Status::NOT_FOUND);
   REQUIRE(router.Match(transport::Method::GET, "/a").status_ == transport::Status::NOT_FOUND);
   auto const matched = router.Match(transport::Method::GET, "/a/%31/b");
   REQUIRE(matched.status_ == transport::Status::OK);
   REQUIRE(matched.params_.Get("x") == "1");
   REQUIRE(matched.params_.Size() == 1);
   REQUIRE(matched.params_.Get("missing") == std::nullopt);
}

TEST_CASE(
  "Cookie serialization rejects empty names and every forbidden value class",
  "[coverage][cookie]"
) {
   transport::Cookie cookie{};
   cookie.name_ = "";
   REQUIRE_THROWS_AS(cookie.Serialize(), std::invalid_argument);

   cookie       = transport::Cookie{};
   cookie.name_ = "name";
   for (char const bad : {';', ',', '"', '\\', ' ', '\x01', '\x7F'}) {
      cookie.value_ = std::string{1, bad};
      REQUIRE_THROWS_AS(cookie.Serialize(), std::invalid_argument);
   }
   cookie.value_ = std::string{"\x80"};
   REQUIRE_THROWS_AS(cookie.Serialize(), std::invalid_argument);

   cookie.value_ = "ok";
   cookie.path_  = "/bad;path";
   REQUIRE_THROWS_AS(cookie.Serialize(), std::invalid_argument);
   cookie.path_.clear();
   cookie.domain_ = "bad domain";
   REQUIRE_THROWS_AS(cookie.Serialize(), std::invalid_argument);
   cookie.domain_.clear();
   cookie.same_site_ = static_cast<transport::SameSite>(2);  // NONE
   REQUIRE(cookie.Serialize().find("SameSite=None") != std::string::npos);
}

TEST_CASE("Cookie parsing trims whitespace and skips malformed pairs", "[coverage][cookie]") {
   auto const parsed = transport::ParseCookies("\t a \t= \t1\t ; ; =noname; bare ;\"q\"=\"v\"");
   REQUIRE(parsed.size() == 3);
   REQUIRE(parsed[0].name_ == "a");
   REQUIRE(parsed[0].value_ == "1");
   REQUIRE(parsed[1].name_ == "bare");
   REQUIRE(parsed[1].value_.empty());
   REQUIRE(parsed[2].name_ == "\"q\"");
   REQUIRE(parsed[2].value_ == "v");

   // An empty header and a lone pair exercise the end-of-loop branches.
   REQUIRE(transport::ParseCookies("").empty());
   REQUIRE(transport::ParseCookies("single=value").size() == 1);
   REQUIRE(transport::ParseCookies("trailing=1;").size() == 1);
   REQUIRE(transport::ParseCookies("=onlyvalue").empty());
   // A single quote character is not a quoted value.
   auto const one = transport::ParseCookies("q=\"");
   REQUIRE(one.size() == 1);
   REQUIRE(one[0].value_ == "\"");
}

TEST_CASE("Query decoding handles uppercase hex and truncated escapes", "[coverage][query]") {
   REQUIRE(transport::PercentDecode("%41%4A%4a%30", false) == "AJJ0");
   REQUIRE(transport::PercentDecode("%", false) == "%");
   REQUIRE(transport::PercentDecode("%4", false) == "%4");
   REQUIRE(transport::PercentDecode("%G1", false) == "%G1");
   REQUIRE(transport::ParseQuery("?").empty());
   REQUIRE(transport::ParseQuery("a=1&").size() == 1);
   REQUIRE(transport::QueryValue("?name=value", "name") == "value");
}

TEST_CASE(
  "Sessions support erasing, clearing and saving forgotten entries",
  "[coverage][session]"
) {
   transport::SessionConfig config{};
   config.cookie_name_ = "sid";
   config.ttl_         = 60s;
   transport::SessionStore store{config};

   auto response = Ok();
   auto session  = store.Open("", response);
   REQUIRE_FALSE(session->Erase("missing"));
   session->Set("a", "1");
   REQUIRE(session->Erase("a"));
   REQUIRE_FALSE(session->Get("a").has_value());
   session->Set("b", "2");
   session->Clear();
   REQUIRE(session->Values().empty());

   store.Destroy("sid=" + session->Id(), response);
   store.Save(*session);
   REQUIRE(store.Find("sid=" + session->Id()) == nullptr);
}

TEST_CASE("Session stores evict, expire and handle unknown cookies", "[coverage][session]") {
   transport::SessionConfig config{};
   config.cookie_name_   = "sid";
   config.ttl_           = 50ms;
   config.max_sessions_  = 2;
   config.cookie_secure_ = true;
   config.cookie_path_   = "/app";
   config.same_site_     = static_cast<transport::SameSite>(0);  // STRICT
   transport::SessionStore store{config};

   auto       first_response = Ok();
   auto       first          = store.Open("", first_response);
   auto const cookie         = first_response.Serialize();
   REQUIRE(cookie.find("Secure") != std::string::npos);
   REQUIRE(cookie.find("SameSite=Strict") != std::string::npos);
   REQUIRE(cookie.find("Path=/app") != std::string::npos);

   // A missing or unknown cookie does not resolve to a session.
   REQUIRE(store.Find("other=1") == nullptr);
   REQUIRE(store.Find("sid=does-not-exist") == nullptr);

   auto second_response = Ok();
   auto second          = store.Open("other=1", second_response);
   REQUIRE(second->Id() != first->Id());
   std::this_thread::sleep_for(5ms);
   auto third_response = Ok();
   auto third          = store.Open("", third_response);
   REQUIRE(third->Id() != second->Id());
   REQUIRE(store.Count() <= 2);

   // Saving a session the store no longer knows is a no-op.
   store.Destroy("sid=" + first->Id(), first_response);
   store.Save(*first);

   // Destroying without any cookie still expires the browser cookie.
   auto destroy_response = Ok();
   store.Destroy("", destroy_response);
   REQUIRE(destroy_response.Serialize().find("Max-Age=0") != std::string::npos);

   std::this_thread::sleep_for(80ms);
   REQUIRE(store.Find("sid=" + second->Id()) == nullptr);
   store.PurgeExpired();
   REQUIRE(store.Count() == 0);
}

TEST_CASE("Session with zero TTL falls back to the default lifetime", "[coverage][session]") {
   transport::SessionConfig config{};
   config.cookie_name_ = "sid";
   config.ttl_         = std::chrono::milliseconds{0};
   transport::SessionStore store{config};

   auto response = Ok();
   auto session  = store.Open("", response);
   REQUIRE(session != nullptr);
   REQUIRE(response.Serialize().find("Max-Age=3600") != std::string::npos);
   store.Save(*session);
   REQUIRE(store.Find("sid=" + session->Id()) != nullptr);
}

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
namespace {

transport::HttpRequest
UpgradeWithExtensions(std::string const& extensions) {
   transport::HttpRequest request{};
   request.method_  = transport::Method::GET;
   request.major_   = 1;
   request.minor_   = 1;
   request.headers_ = {
     {"Host", "server.example.com"},
     {"Connection", "Upgrade"},
     {"Upgrade", "websocket"},
     {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
     {"Sec-WebSocket-Version", "13"},
     {"Sec-WebSocket-Extensions", extensions}
   };
   return request;
}

transport::HttpResponseMessage
ExtensionResponse(std::string const& extensions) {
   transport::HttpResponseMessage response{};
   response.status_code_ = 101;

   if (!extensions.empty()) {
      response.headers_ = {{"Sec-WebSocket-Extensions", extensions}};
   }

   return response;
}

}  // namespace

TEST_CASE("permessage-deflate offers reject each malformed parameter", "[coverage][deflate]") {
   for (auto const* offer : {
          "permessage-deflate;",
          "permessage-deflate; server_no_context_takeover=1",
          "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
          "permessage-deflate; client_no_context_takeover=1",
          "permessage-deflate; client_no_context_takeover; client_no_context_takeover",
          "permessage-deflate; server_max_window_bits",
          "permessage-deflate; server_max_window_bits=",
          "permessage-deflate; server_max_window_bits=8",
          "permessage-deflate; server_max_window_bits=16",
          "permessage-deflate; server_max_window_bits=123",
          "permessage-deflate; server_max_window_bits=1x",
          "permessage-deflate; server_max_window_bits=12; server_max_window_bits=12",
          "permessage-deflate; client_max_window_bits; client_max_window_bits",
          "permessage-deflate; client_max_window_bits=7",
          "permessage-deflate; client_max_window_bits=xyz",
          "permessage-deflate; client_max_window_bits=123",
        }) {
      INFO(offer);
      auto const declined =
        transport::WebSocketHandshake::AcceptWithExtensions(UpgradeWithExtensions(offer));
      REQUIRE_FALSE(declined.deflate_.enabled_);
      REQUIRE(declined.response_.find("Sec-WebSocket-Extensions") == std::string::npos);
   }

   auto const accepted = transport::WebSocketHandshake::AcceptWithExtensions(
     UpgradeWithExtensions("permessage-deflate; client_max_window_bits=12")
   );
   REQUIRE(accepted.deflate_.enabled_);
   REQUIRE(accepted.deflate_.client_max_window_bits_ == 15);

   auto const valueless = transport::WebSocketHandshake::AcceptWithExtensions(
     UpgradeWithExtensions("permessage-deflate; client_max_window_bits")
   );
   REQUIRE(valueless.deflate_.enabled_);

   auto const bits = transport::WebSocketHandshake::AcceptWithExtensions(UpgradeWithExtensions(
     "permessage-deflate; server_no_context_takeover; client_no_context_takeover; "
     "server_max_window_bits=10"
   ));
   REQUIRE(bits.deflate_.enabled_);
   REQUIRE(bits.deflate_.server_max_window_bits_ == 10);
   REQUIRE(bits.response_.find("server_max_window_bits=10") != std::string::npos);
}

TEST_CASE("permessage-deflate responses reject each malformed parameter", "[coverage][deflate]") {
   // No extension header at all is the normal uncompressed response.
   auto const plain =
     transport::WebSocketHandshake::NegotiateClientExtensions(ExtensionResponse(""));
   REQUIRE_FALSE(plain.enabled_);

   for (auto const* header : {
          "permessage-deflate, permessage-deflate",
          "permessage-deflate;",
          "permessage-deflate; server_no_context_takeover=1",
          "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
          "permessage-deflate; client_no_context_takeover=1",
          "permessage-deflate; client_no_context_takeover; client_no_context_takeover",
          "permessage-deflate; server_max_window_bits",
          "permessage-deflate; server_max_window_bits=",
          "permessage-deflate; server_max_window_bits=8",
          "permessage-deflate; server_max_window_bits=16",
          "permessage-deflate; server_max_window_bits=xyz",
          "permessage-deflate; server_max_window_bits=123",
          "permessage-deflate; server_max_window_bits=12; server_max_window_bits=12",
          "permessage-deflate; client_max_window_bits",
          "permessage-deflate; client_max_window_bits=7",
          "permessage-deflate; client_max_window_bits=xyz",
          "permessage-deflate; client_max_window_bits=12; client_max_window_bits=12",
          "permessage-deflate; unknown",
          "other-extension",
        }) {
      INFO(header);
      REQUIRE_THROWS_AS(
        transport::WebSocketHandshake::NegotiateClientExtensions(ExtensionResponse(header)),
        transport::TransportError
      );
   }

   auto const bits = transport::WebSocketHandshake::NegotiateClientExtensions(
     ExtensionResponse("permessage-deflate; server_max_window_bits=12; client_max_window_bits=11")
   );
   REQUIRE(bits.enabled_);
   REQUIRE(bits.server_max_window_bits_ == 12);
   REQUIRE(bits.client_max_window_bits_ == 11);

   auto const valueless = transport::WebSocketHandshake::NegotiateClientExtensions(
     ExtensionResponse("permessage-deflate; server_no_context_takeover; client_no_context_takeover")
   );
   REQUIRE(valueless.enabled_);
}
#endif
