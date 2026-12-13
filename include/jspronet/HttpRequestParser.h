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

#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace transport {

/**
 * @brief HTTP request as parsed from the wire.
 *
 * Owned by the reader and handed to the caller once `HttpRequestParser` reports completion.
 */
struct HttpRequest {
   /** @brief Request method, for example `GET`. */
   std::string method_{};
   /** @brief Request target, for example `/index.html`. */
   std::string target_{};
   /** @brief Major HTTP version. */
   unsigned major_{};
   /** @brief Minor HTTP version. */
   unsigned minor_{};
   /** @brief Whether the request asks for a protocol upgrade. */
   bool upgrade_{};
   /** @brief Header fields, in receive order. */
   std::vector<std::pair<std::string, std::string>> headers_{};
   /** @brief Bytes that follow the header block, handed to the upgraded protocol. */
   std::string remaining_{};
};

/**
 * @brief Incremental HTTP/1.1 request parser fed with raw socket bytes.
 */
class HttpRequestParser {
public:
   /** @brief Construct a parser for one HTTP request. */
   HttpRequestParser();
   /** @brief Destroy the parser and its state. */
   ~HttpRequestParser();
   /** @brief Parsers cannot be copied. */
   HttpRequestParser(HttpRequestParser const&) = delete;
   /** @brief Parsers cannot be copy-assigned. */
   HttpRequestParser& operator=(HttpRequestParser const&) = delete;

   /**
    * @brief Parse input until the request is complete or the input is exhausted.
    *
    * @param input Bytes received from the peer.
    *
    * @return Number of bytes consumed; remaining bytes belong to the next protocol.
    *
    * @throws std::runtime_error for malformed or oversized requests.
    */
   [[nodiscard]] std::size_t Feed(std::span<char const> input);

   /** @brief Return whether a complete request has been parsed. */
   [[nodiscard]] bool Complete() const;

   /**
    * @brief Return the parsed request.
    *
    * @return Request metadata and headers.
    *
    * @throws std::logic_error if the request is incomplete.
    */
   [[nodiscard]] HttpRequest const& Request() const;

private:
   class Impl;
   std::unique_ptr<Impl> impl_{};
};

}  // namespace transport
