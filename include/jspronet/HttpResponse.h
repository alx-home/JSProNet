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

#include <string>
#include <utility>
#include <vector>

namespace transport {

/**
 * @brief HTTP response to serialize back to the peer.
 *
 * Collected by the caller and sent as a single buffer by `Serialize()`.
 */
struct HttpResponse {
   /** @brief Status line text, for example `200 OK`. */
   std::string status_{"200 OK"};
   /** @brief Response headers, in output order. */
   std::vector<std::pair<std::string, std::string>> headers_{};
   /** @brief Response body. */
   std::string body_{};
   /** @brief Whether to emit a `Content-Length` header computed from `body_`. */
   bool include_content_length_{true};

   /**
    * @brief Serialize an HTTP/1.1 response, counting body bytes rather than characters.
    *
    * @return The complete response, header block included, in one allocation.
    *
    * @throws std::invalid_argument if the status line or a header name or value contains a CR, LF
    *         or (for header names) a colon.
    * @throws std::bad_alloc if the response buffer cannot be allocated.
    */
   [[nodiscard]] std::string Serialize() const noexcept(false);
};

}  // namespace transport
