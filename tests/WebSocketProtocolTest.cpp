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

#include <jspronet/websocket/WebSocketProtocol.h>
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/websocket/WebSocketHandshake.h>
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <string>

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
#   include <jspronet/core/Error.h>
#endif

using namespace std::string_literals;

TEST_CASE(
  "WebSocket handshake validates the request and produces the RFC response",
  "[transport]"
) {
   transport::HttpRequestParser parser;
   auto const                   request =
     "GET /chat HTTP/1.1\r\nHost: server.example.com\r\nUpgrade: websocket\r\n"
     "Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
     "Sec-WebSocket-Version: 13\r\n\r\n"s;
   REQUIRE(parser.Feed(std::span<char const>{request}) == request.size());
   REQUIRE(parser.Complete());
   REQUIRE(
     transport::WebSocketHandshake::Accept(parser.Request())
     == "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
   );

   auto invalid = parser.Request();
   invalid.headers_.emplace_back("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
   REQUIRE_THROWS_AS(transport::WebSocketHandshake::Accept(invalid), std::runtime_error);
   invalid                    = parser.Request();
   invalid.headers_[3].second = "dGhlIHNhbXBsZSBub25jZR==";
   REQUIRE_THROWS_AS(transport::WebSocketHandshake::Accept(invalid), std::runtime_error);
   invalid         = parser.Request();
   invalid.method_ = transport::Method::POST;
   REQUIRE_THROWS_AS(transport::WebSocketHandshake::Accept(invalid), std::runtime_error);
}

TEST_CASE("WebSocket framing handles fragmented input and control frames", "[transport]") {
   transport::WebSocketProtocol protocol;
   auto const                   hello = "\x81\x85\x01\x02\x03\x04\x69\x67\x6f\x68\x6e"s;
   auto const                   first = protocol.Feed(std::span<char const>{hello}.first(4));
   REQUIRE(first.empty());
   auto const second = protocol.Feed(std::span<char const>{hello}.subspan(4));
   REQUIRE(second.size() == 1);
   REQUIRE(second[0] == "hello");

   auto const ping = "\x89\x81\x01\x02\x03\x04\x71"s;
   REQUIRE(protocol.Feed(std::span<char const>{ping}).empty());
   REQUIRE(protocol.TakeOutput() == "\x8a\x01\x70"s);

   protocol.QueueText("world");
   REQUIRE(protocol.TakeOutput() == "\x81\x05world"s);
   REQUIRE(protocol.WantsInput());

   auto const close = "\x88\x82\x01\x02\x03\x04\x02\xea"s;
   REQUIRE(protocol.Feed(std::span<char const>{close}).empty());
   REQUIRE_FALSE(protocol.WantsInput());
   REQUIRE(protocol.TakeOutput() == "\x88\x02\x03\xe8"s);
}

TEST_CASE("WebSocket handshake rejects incomplete and invalid upgrades", "[transport]") {
   transport::HttpRequest request;
   request.method_  = transport::Method::GET;
   request.major_   = 1;
   request.minor_   = 1;
   request.headers_ = {
     {"Host", "server.example.com"},
     {"Connection", "keep-alive, Upgrade"},
     {"Upgrade", "websocket"},
     {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
     {"Sec-WebSocket-Version", "13"}
   };

   SECTION("missing required header") {
      request.headers_.erase(request.headers_.begin() + 1);
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Incomplete WebSocket upgrade"
      );
   }
   SECTION("missing host") {
      request.headers_.erase(request.headers_.begin());
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Incomplete WebSocket upgrade"
      );
   }
   SECTION("missing version") {
      request.headers_.pop_back();
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Incomplete WebSocket upgrade"
      );
   }
   SECTION("matching tokens in repeated headers") {
      request.headers_.emplace_back("Connection", "close");
      request.headers_.emplace_back("Upgrade", "h2c");
      request.headers_[0].second = "\tserver.example.com ";
      REQUIRE(transport::WebSocketHandshake::Accept(request).starts_with("HTTP/1.1 101 "));
   }
   SECTION("case-insensitive header names must match fully") {
      request.headers_.emplace_back("hOst-extra", "ignored");
      request.headers_[1].second = ", UPgrade, keep-alive";
      request.headers_[2].second = " WebSocket\t";
      REQUIRE(transport::WebSocketHandshake::Accept(request).starts_with("HTTP/1.1 101 "));
   }
   SECTION("connection header lacks upgrade token") {
      request.headers_[1].second = "keep-alive, close";
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Incomplete WebSocket upgrade"
      );
   }
   SECTION("upgrade header lacks websocket token") {
      request.headers_[2].second = "h2c";
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Incomplete WebSocket upgrade"
      );
   }
   SECTION("empty host") {
      request.headers_[0].second = " \t";
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Invalid WebSocket Host header"
      );
   }
   SECTION("duplicate host") {
      request.headers_.emplace_back("host", "another.example.com");
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Invalid WebSocket Host header"
      );
   }
   SECTION("unsupported version") {
      request.headers_[4].second = "12";
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Invalid WebSocket version"
      );
   }
   SECTION("duplicate version") {
      request.headers_.emplace_back("sec-websocket-version", "13");
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Invalid WebSocket version"
      );
   }
   SECTION("invalid base64 key") {
      request.headers_[3].second = "!GhlIHNhbXBsZSBub25jZQ==";
      REQUIRE_THROWS_WITH(transport::WebSocketHandshake::Accept(request), "Invalid WebSocket key");
   }
   SECTION("invalid key length") {
      request.headers_[3].second = "short";
      REQUIRE_THROWS_WITH(transport::WebSocketHandshake::Accept(request), "Invalid WebSocket key");
   }
   SECTION("missing key") {
      request.headers_.erase(request.headers_.begin() + 3);
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "Incomplete WebSocket upgrade"
      );
   }
   SECTION("incorrect HTTP version") {
      request.minor_ = 0;
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "WebSocket upgrade requires HTTP/1.1 GET"
      );
   }
   SECTION("incorrect HTTP major version") {
      request.major_ = 2;
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::Accept(request), "WebSocket upgrade requires HTTP/1.1 GET"
      );
   }
   SECTION("invalid base64 padding") {
      request.headers_[3].second = "dGhlIHNhbXBsZSBub25jZQ=A";
      REQUIRE_THROWS_WITH(transport::WebSocketHandshake::Accept(request), "Invalid WebSocket key");
   }
}

TEST_CASE("WebSocket framing refuses input and writes after close", "[transport]") {
   transport::WebSocketProtocol protocol;
   auto const                   close = "\x88\x80\x01\x02\x03\x04"s;
   REQUIRE(protocol.Feed(std::span<char const>{close}).empty());
   REQUIRE(protocol.TakeOutput() == "\x88\x00"s);
   REQUIRE_FALSE(protocol.WantsInput());
   REQUIRE_THROWS_AS(protocol.Feed(std::span<char const>{close}), std::logic_error);
   REQUIRE_THROWS_AS(protocol.QueueText("late"), std::runtime_error);
}

TEST_CASE("WebSocket framing moves without losing its context", "[transport]") {
   // The framing object is movable so it can live in whatever container a caller picks. A move that
   // duplicated the wslay context instead of transferring it would double-free on destruction, and
   // one that dropped it would leave the moved-to value unusable - so both operations are exercised
   // and the moved-to object has to still frame correctly.
   transport::WebSocketProtocol original;
   original.QueueText("moved");
   auto const expected = original.TakeOutput();
   REQUIRE_FALSE(expected.empty());

   transport::WebSocketProtocol moved{std::move(original)};
   REQUIRE(moved.WantsInput());
   moved.QueueText("after");
   REQUIRE_FALSE(moved.TakeOutput().empty());

   transport::WebSocketProtocol assigned{};
   assigned = std::move(moved);
   REQUIRE(assigned.WantsInput());
   assigned.QueueText("again");
   REQUIRE_FALSE(assigned.TakeOutput().empty());
}

TEST_CASE("WebSocket framing rejects unmasked client frames", "[transport]") {
   transport::WebSocketProtocol protocol;
   auto const                   invalid = "\x81\x01x"s;
   (void)protocol.Feed(std::span<char const>{invalid});
   REQUIRE_FALSE(protocol.WantsInput());
   REQUIRE_FALSE(protocol.TakeOutput().empty());
}

TEST_CASE(
  "WebSocket framing reassembles fragmented messages and rejects invalid text",
  "[transport]"
) {
   transport::WebSocketProtocol protocol;
   auto const                   fragments = "\x01\x82\x01\x02\x03\x04\x69\x67"
                                            "\x80\x83\x01\x02\x03\x04\x6d\x6e\x6c"s;
   auto const                   messages  = protocol.Feed(std::span<char const>{fragments});
   REQUIRE(messages.size() == 1);
   REQUIRE(messages[0] == "hello");

   transport::WebSocketProtocol invalid;
   auto const                   malformed = "\x81\x81\x01\x02\x03\x04\xfe"s;
   REQUIRE(invalid.Feed(std::span<char const>{malformed}).empty());
   REQUIRE_FALSE(invalid.WantsInput());
   REQUIRE_FALSE(invalid.TakeOutput().empty());
}

TEST_CASE("WebSocket framing rejects oversized client messages", "[transport]") {
   transport::WebSocketProtocol protocol;
   auto const header = "\x82\xff\x00\x00\x00\x00\x01\x00\x00\x01\x01\x02\x03\x04\x01"s;
   REQUIRE(protocol.Feed(std::span<char const>{header}).empty());
   REQUIRE_FALSE(protocol.WantsInput());
   REQUIRE(protocol.TakeOutput() == "\x88\x02\x03\xf1"s);
}

TEST_CASE("WebSocket framing reports the frame type of every message", "[transport]") {
   // A relay forwards an opaque payload and has to preserve the frame type: re-sending binary bytes
   // as a text frame makes the peer reject the message (or, worse, silently corrupt it). The type
   // is therefore reported per message, not per call: one `Feed` can legitimately return a text and
   // a binary message at once.
   transport::WebSocketProtocol protocol;

   // One text frame ("hi") followed by one binary frame (0x00 0xff), both masked.
   auto const frames = "\x81\x82\x01\x02\x03\x04\x69\x6b"s   // text "hi"
                       "\x82\x82\x01\x02\x03\x04\x01\xfd"s;  // binary {0x00, 0xff}

   auto const messages = protocol.Feed(std::span<char const>{frames});
   REQUIRE(messages.size() == 2);
   REQUIRE(messages[0] == "hi");
   REQUIRE(messages[1] == "\x00\xff"s);

   auto const& types = protocol.MessageTypes();
   REQUIRE(types.size() == 2);
   REQUIRE_FALSE(types[0]);
   REQUIRE(types[1]);

   // The flags describe the last call only, like `TakeOutput` describes the last `Feed`.
   REQUIRE(protocol.Feed(std::span<char const>{}).empty());
   REQUIRE(protocol.MessageTypes().empty());
}

TEST_CASE("A binary message is queued as a binary frame", "[transport]") {
   // The outgoing side has to match: `QueueBinary` must produce opcode 0x2, and must not reject
   // bytes that are not valid UTF-8 - that is the whole point of the binary frame type.
   for (auto const opcode : {std::uint8_t{0x81}, std::uint8_t{0x82}}) {
      transport::WebSocketProtocol protocol;
      if (opcode == 0x81) {
         protocol.QueueText("x");
      } else {
         protocol.QueueBinary(std::string_view{"\x00\xff\xfe", 3});
      }

      auto const frame = protocol.TakeOutput();
      REQUIRE_FALSE(frame.empty());
      REQUIRE(static_cast<std::uint8_t>(frame[0]) == opcode);
   }
}
TEST_CASE("WebSocket framing accepts binary data and reports peer closure", "[transport]") {
   transport::WebSocketProtocol protocol;
   auto const                   binary   = "\x82\x83\x01\x02\x03\x04\x01\xfd\x62"s;
   auto const                   messages = protocol.Feed(std::span<char const>{binary});
   REQUIRE(messages.size() == 1);
   REQUIRE(messages[0] == "\x00\xff\x61"s);
   REQUIRE(protocol.TakeOutput().empty());

   auto const pong = "\x8a\x80\x01\x02\x03\x04"s;
   REQUIRE(protocol.Feed(std::span<char const>{pong}).empty());
   REQUIRE(protocol.WantsInput());
   REQUIRE(protocol.TakeOutput().empty());
}

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
TEST_CASE("WebSocket handshake negotiates permessage-deflate", "[transport][deflate]") {
   transport::HttpRequest request;
   request.method_  = transport::Method::GET;
   request.major_   = 1;
   request.minor_   = 1;
   request.headers_ = {
     {"Host", "server.example.com"},
     {"Connection", "Upgrade"},
     {"Upgrade", "websocket"},
     {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
     {"Sec-WebSocket-Version", "13"},
     {"Sec-WebSocket-Extensions", "permessage-deflate"}
   };

   auto const accepted = transport::WebSocketHandshake::AcceptWithExtensions(request);
   REQUIRE(accepted.deflate_.enabled_);
   REQUIRE(accepted.deflate_.client_no_context_takeover_);
   REQUIRE(accepted.deflate_.server_no_context_takeover_);
   REQUIRE(
     accepted.response_.find(
       "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; "
       "server_no_context_takeover\r\n"
     )
     != std::string::npos
   );

   // A window-size limit in the offer is echoed and honoured.
   request.headers_.back().second = "permessage-deflate; server_max_window_bits=12";
   auto const limited             = transport::WebSocketHandshake::AcceptWithExtensions(request);
   REQUIRE(limited.deflate_.enabled_);
   REQUIRE(limited.deflate_.server_max_window_bits_ == 12);
   REQUIRE(
     limited.response_.find(
       "Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=12; "
       "client_no_context_takeover; server_no_context_takeover\r\n"
     )
     != std::string::npos
   );

   // Unknown parameters or other extensions are declined; the upgrade still succeeds without it.
   for (auto const* offer :
        {"permessage-deflate; unknown",
         "permessage-deflate; server_max_window_bits=7",
         "other-extension; x=1"}) {
      request.headers_.back().second = offer;
      auto const declined            = transport::WebSocketHandshake::AcceptWithExtensions(request);
      REQUIRE_FALSE(declined.deflate_.enabled_);
      REQUIRE(declined.response_.find("Sec-WebSocket-Extensions") == std::string::npos);
   }

   // A list containing one valid offer accepts it and ignores the rest.
   request.headers_.back().second = "other-extension; x=1, permessage-deflate";
   auto const listed              = transport::WebSocketHandshake::AcceptWithExtensions(request);
   REQUIRE(listed.deflate_.enabled_);
   REQUIRE(
     listed.response_.find("Sec-WebSocket-Extensions: permessage-deflate") != std::string::npos
   );

   transport::HttpResponseMessage response{};
   response.status_code_ = 101;
   response.headers_     = {
     {"Sec-WebSocket-Extensions",
      "permessage-deflate; client_no_context_takeover; server_no_context_takeover"}
   };
   auto const client = transport::WebSocketHandshake::NegotiateClientExtensions(response);
   REQUIRE(client.enabled_);
   REQUIRE(client.client_no_context_takeover_);
   REQUIRE(client.server_no_context_takeover_);

   response.headers_.back().second = "permessage-deflate";
   REQUIRE(transport::WebSocketHandshake::NegotiateClientExtensions(response).enabled_);

   response.headers_.back().second = "permessage-deflate; bogus";
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::NegotiateClientExtensions(response), transport::TransportError
   );
   response.headers_.back().second = "unsupported-extension";
   REQUIRE_THROWS_AS(
     transport::WebSocketHandshake::NegotiateClientExtensions(response), transport::TransportError
   );
}

TEST_CASE("WebSocket framing compresses and decompresses messages", "[transport][deflate]") {
   transport::WebSocketDeflate const config{
     .enabled_                    = true,
     .client_no_context_takeover_ = true,
     .server_no_context_takeover_ = true,
   };

   transport::WebSocketProtocol server{transport::WebSocketProtocol::Role::SERVER};
   transport::WebSocketProtocol client{transport::WebSocketProtocol::Role::CLIENT};
   server.EnableDeflate(config);
   client.EnableDeflate(config);

   auto const payload = "hello permessage-deflate " + std::string(4096, 'a');

   // Client -> server: the client masks and sets RSV1.
   client.QueueText(payload);
   auto const client_frame = client.TakeOutput();
   REQUIRE((static_cast<std::uint8_t>(client_frame[0]) & 0x40) != 0);
   REQUIRE(client_frame.size() < payload.size());
   auto const received_by_server = server.Feed(std::span<char const>{client_frame});
   REQUIRE(received_by_server.size() == 1);
   REQUIRE(received_by_server[0] == payload);

   // Server -> client, binary frame.
   server.QueueBinary(payload);
   auto const server_frame = server.TakeOutput();
   REQUIRE((static_cast<std::uint8_t>(server_frame[0]) & 0x40) != 0);
   REQUIRE((static_cast<std::uint8_t>(server_frame[0]) & 0x0f) == 0x02);
   auto const received_by_client = client.Feed(std::span<char const>{server_frame});
   REQUIRE(received_by_client.size() == 1);
   REQUIRE(received_by_client[0] == payload);
   REQUIRE(client.MessageTypes().size() == 1);
   REQUIRE(client.MessageTypes()[0]);

   // Several consecutive messages keep working with no context takeover.
   for (int i = 0; i < 3; ++i) {
      auto const text =
        "message " + std::to_string(i) + std::string(static_cast<std::size_t>(i * 100), 'x');
      server.QueueText(text);
      auto const frame = server.TakeOutput();
      auto const out   = client.Feed(std::span<char const>{frame});
      REQUIRE(out.size() == 1);
      REQUIRE(out[0] == text);
   }

   // A payload that is not valid DEFLATE is rejected rather than passed through.
   // 0xc1: FIN + RSV1 + text, 0x02: one-byte payload (unmasked, from server to client role).
   auto const bad = "\xc1\x02\xff\xff"s;
   REQUIRE_THROWS_AS(client.Feed(std::span<char const>{bad}), std::runtime_error);
}
#endif
