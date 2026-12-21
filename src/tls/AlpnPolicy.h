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

#include <jspronet/core/Error.h>

#include <algorithm>
#include <string>
#include <vector>

namespace transport::detail {

/**
 * @brief Reject ALPN protocol lists a server engine cannot honour.
 *
 * @param protocols Configured ALPN protocol names, in server preference order.
 *
 * @throws TransportError with `ErrorCode::TLS` when the list advertises HTTP/2 over TLS (`h2`) in
 *         a build without `JSPRONET_HTTP2=ON`, or contains the cleartext-only `h2c` token that
 *         RFC 9113 3.2 forbids in ALPN.
 */
inline void
ValidateServerAlpn(std::vector<std::string> const& protocols) noexcept(false) {
#if !defined(JSPRONET_HAS_HTTP2) || !JSPRONET_HAS_HTTP2
   if (std::ranges::find(protocols, "h2") != protocols.end()) {
      throw TransportError{
        ErrorCode::TLS, "ALPN protocol 'h2' requires a build with JSPRONET_HTTP2=ON"
      };
   }
#endif
   if (std::ranges::find(protocols, "h2c") != protocols.end()) {
      throw TransportError{
        ErrorCode::TLS,
        "ALPN protocol 'h2c' is reserved for cleartext HTTP/2 and must not be advertised"
      };
   }
}

}  // namespace transport::detail
