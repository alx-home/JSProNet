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
 * @file FuzzHttpRequestParser.cpp
 * @brief libFuzzer driver for `HttpRequestParser`.
 *
 * llhttp is fuzzed upstream; this covers the glue around it - the limit accounting, the
 * `Expect: 100-continue` window, the retained body and the keep-alive decision - because those are
 * this library's code rather than the parser's.
 *
 * The first byte of the input selects how the payload is delivered, so one corpus entry exercises
 * both the "one big read" and the "one byte at a time" shapes:
 *
 *   0        one `Feed` with the whole payload
 *   1..32    `Feed` in chunks of that many bytes
 *   33..255  `Feed` one byte per call
 */

#include <jspronet/core/Error.h>
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/core/Types.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

extern "C" int
LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
   if (size < 2) {
      return 0;
   }

   auto const mode    = data[0];
   auto const payload = std::span<char const>{reinterpret_cast<char const*>(data + 1), size - 1};

   // Small limits on purpose: an over-limit request is a rejection path worth exercising, and a
   // large limit would make the fuzzer spend its budget filling buffers instead of parsing.
   transport::Limits limits{};
   limits.header_bytes_  = 2 * 1024;
   limits.body_bytes_    = 4 * 1024;
   limits.trailer_bytes_ = 512;

   transport::HttpRequestParser parser{limits};

   auto const step = mode == 0 ? payload.size() : (mode <= 32 ? mode : 1);

   try {
      std::size_t offset = 0;

      while (offset < payload.size()) {
         auto const chunk = payload.subspan(offset, std::min(step, payload.size() - offset));

         // `Feed` returns the bytes it consumed. Zero would mean a parser that neither consumed nor
         // threw, which is the one outcome a caller cannot recover from, so the harness turns it
         // into a finding instead of spinning.
         auto const consumed = parser.Feed(chunk);
         if (consumed == 0) {
            __builtin_trap();
         }

         offset += consumed;

         // Read everything the parser exposes mid-stream: a getter that faults, or one that reads
         // memory the parser has already reused, only shows up if it is called at an inconvenient
         // moment.
         if (parser.HeaderBlockComplete()) {
            static_cast<void>(parser.Headers().Get(transport::Header::EXPECT));
            static_cast<void>(parser.Headers().WantsKeepAlive());
            static_cast<void>(parser.Headers().upgrade_);
         }

         if (parser.Complete()) {
            auto const& request = parser.Request();
            static_cast<void>(request.Get(transport::Header::CONTENT_LENGTH));
            static_cast<void>(request.WantsKeepAlive());
            static_cast<void>(request.body_.size());
            static_cast<void>(request.remaining_.size());
            return 0;
         }
      }
   } catch (transport::TransportError const&) {
      // An invalid or oversized request is a normal outcome, not a failure.
   } catch (std::runtime_error const&) {
   } catch (std::logic_error const&) {
   }

   return 0;
}
