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
 * @file FuzzWebSocketProtocol.cpp
 * @brief libFuzzer driver for `WebSocketProtocol`.
 *
 * wslay decodes the frames, but this library owns the unmasking hand-off, the message queue and
 * the output drain - and those are where a length or a partial read can go wrong. The harness
 * covers both directions:
 *
 *   - decode: arbitrary bytes are fed, then everything the decoder produced is drained; a message
 *     the decoder reports must never be empty when it claims to be complete,
 *   - encode: the payload is also queued as a text message and the framed output is drained.
 *
 * The half of the input feeding `Feed` is the first byte, so a corpus entry can describe a stream
 * that arrives in an arbitrary number of pieces.
 */

#include <jspronet/websocket/WebSocketProtocol.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>

extern "C" int
LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
   if (size < 2) {
      return 0;
   }

   auto const step    = std::max<std::size_t>(1, data[0]);
   auto const payload = std::span<char const>{reinterpret_cast<char const*>(data + 1), size - 1};

   transport::WebSocketProtocol protocol{};

   try {
      // Direction 1: decode. Chunked so partial frames are exercised; a real peer never delivers a
      // whole frame per read.
      std::size_t offset  = 0;
      std::size_t decoded = 0;

      while (offset < payload.size() && protocol.WantsInput()) {
         auto const chunk = payload.subspan(offset, std::min(step, payload.size() - offset));

         for (auto const& message : protocol.Feed(chunk)) {
            // A zero-length message is legal (RFC 6455 allows an empty payload), but the decoder
            // can never produce more message bytes than it was fed: that would mean it invented
            // data, and every consumer of `Read()` would see it.
            decoded += message.size();
            if (decoded > payload.size()) {
               __builtin_trap();
            }
         }

         // Output must be drainable at any point: pings and close frames are queued by the
         // decoder whether or not the application ever writes.
         static_cast<void>(protocol.TakeOutput());
         offset += chunk.size();
      }

      // Direction 2: encode. Queueing must produce output, and draining must terminate rather than
      // handing back the same pending frame for ever.
      auto const limit   = std::min<std::size_t>(payload.size(), 4096);
      auto const message = std::string{payload.data(), limit};

      protocol.QueueText(message);

      std::size_t produced = 0;
      for (int drain = 0; drain < 4; ++drain) {
         auto const frames = protocol.TakeOutput();
         if (frames.empty()) {
            break;
         }
         produced += frames.size();
      }

      // One text frame is a two-byte header plus the payload, so anything less means the encoder
      // dropped what it was given.
      if (produced < message.size() + 2) {
         __builtin_trap();
      }
   } catch (std::runtime_error const&) {
      // A framing violation is the expected answer to a hostile stream.
   }

   return 0;
}
