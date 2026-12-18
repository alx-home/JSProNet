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

#include <jspronet/http/HttpRequestParser.h>

#include <string>

namespace transport {

/**
 * @brief Serialize an HTTP/1.1 request for sending over a client connection.
 *
 * The request is always written as HTTP/1.1 with a single header block and the body appended.
 * Header names and values are validated so CR/LF cannot inject extra headers. When the caller did
 * not supply `Content-Length` or `Transfer-Encoding`, a `Content-Length` for `request.body_` is
 * added for methods that can carry a body (or whenever the body is non-empty).
 *
 * @param request Request to serialize.
 * @param include_content_length Whether to synthesize `Content-Length` when absent.
 *
 * @return Complete request bytes.
 *
 * @throws std::invalid_argument for invalid method, target or header characters.
 */
[[nodiscard]] std::string
SerializeHttpRequest(HttpRequest const& request, bool include_content_length = true) noexcept(false);

}  // namespace transport
