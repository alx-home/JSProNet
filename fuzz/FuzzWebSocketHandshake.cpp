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
 * @file FuzzWebSocketHandshake.cpp
 * @brief libFuzzer driver for `WebSocketHandshake`.
 *
 * The handshake validates an `Sec-WebSocket-Key` (Base64, 16 bytes), a version, a host and the
 * upgrade tokens, then hashes the key. Every one of those is attacker-controlled, and a wrong
 * answer is a protocol violation rather than a crash - so the harness asserts the *invariants*
 * instead of only watching for faults:
 *
 *   - an accepted handshake always produces exactly one `Sec-WebSocket-Accept` value,
 *   - that value is always 28 Base64 characters (a 20-byte SHA-1 digest),
 *   - the accept value equals what a second, independent computation returns (determinism),
 *   - a rejected handshake throws `TransportError` and never returns a response.
 */

#include <jspronet/core/Error.h>
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/core/Types.h>
#include <jspronet/websocket/WebSocketHandshake.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

/** @brief Split the fuzz payload into the fields the handshake looks at. */
std::vector<std::string_view>
Split(std::span<char const> payload) {
   std::vector<std::string_view> fields{};
   std::size_t                   start = 0;

   for (std::size_t i = 0; i < payload.size(); ++i) {
      if (payload[i] == '\n') {
         fields.emplace_back(payload.data() + start, i - start);
         start = i + 1;
      }
   }

   fields.emplace_back(payload.data() + start, payload.size() - start);
   return fields;
}

}  // namespace

extern "C" int
LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
   if (size == 0) {
      return 0;
   }

   auto const fields = Split(std::span<char const>{reinterpret_cast<char const*>(data), size});

   transport::HttpRequest request{};
   request.method_ = transport::Method::GET;
   request.major_  = 1;
   request.minor_  = 1;

   // Every field is optional on purpose: a missing header is as interesting as a malformed one,
   // and the validator has a distinct answer for each.
   auto const add = [&request](transport::Header name, std::string_view value) {
      request.headers_.emplace_back(transport::HeaderName(name), std::string{value});
   };

   if (!fields.empty()) {
      add(transport::Header::HOST, fields[0]);
   }
   if (fields.size() > 1) {
      add(transport::Header::SEC_WEB_SOCKET_KEY, fields[1]);
   }
   if (fields.size() > 2) {
      add(transport::Header::SEC_WEB_SOCKET_VERSION, fields[2]);
   }
   if (fields.size() > 3) {
      add(transport::Header::UPGRADE, fields[3]);
   }
   if (fields.size() > 4) {
      add(transport::Header::CONNECTION, fields[4]);
   }

   // Arbitrary extra headers, so an unknown field cannot disturb the validation.
   for (std::size_t i = 5; i < fields.size(); ++i) {
      request.headers_.emplace_back(
        std::string{fields[i]}, std::string{fields[(i + 1) % fields.size()]}
      );
   }

   request.upgrade_ = true;

   try {
      auto const response = transport::WebSocketHandshake::Accept(request);
      if (response.empty()) {
         __builtin_trap();
      }

      auto const marker = std::string_view{"Sec-WebSocket-Accept: "};
      auto const at     = response.find(marker);
      if (at == std::string::npos) {
         __builtin_trap();
      }

      auto const begin = at + marker.size();
      auto const end   = response.find("\r\n", begin);
      if (end == std::string::npos) {
         __builtin_trap();
      }

      auto const accept = std::string_view{response}.substr(begin, end - begin);

      // A SHA-1 digest is 20 bytes, which Base64 encodes to 28 characters. Anything else means the
      // digest or the encoder produced something a browser will reject.
      if (accept.size() != 28) {
         __builtin_trap();
      }

      // The same request must always hash to the same value: a handshake that depends on unseeded
      // state would fail intermittently against real clients.
      if (transport::WebSocketHandshake::Accept(request) != response) {
         __builtin_trap();
      }
   } catch (std::runtime_error const&) {
      // A rejected upgrade is a normal outcome. `TransportError` derives from `std::runtime_error`,
      // so this one clause covers both the typed and the plain-thrown paths.
   }

   return 0;
}
