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

#include "AsyncSocket.h"
#include "HttpRequestParser.h"

#include <memory>

namespace transport {

/**
 * @brief Reads one HTTP request from an asynchronous socket.
 */
class HttpRequestReader {
public:
   /** @brief Read one request, preserving bytes after its headers. Rejects on EOF or parse error.
    */
   static WPromise<HttpRequest> Read(std::shared_ptr<AsyncSocket> socket);

private:
   /** @brief Keep the socket and incremental parser alive across read suspensions. */
   static Promise<HttpRequest> ReadImpl(std::shared_ptr<AsyncSocket> socket);
};

}  // namespace transport
