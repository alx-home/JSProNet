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

#if !defined(JSPRONET_HAS_HTTP2)
/** @brief Whether this build provides the HTTP/2 client. */
#   define JSPRONET_HAS_HTTP2 0
#endif

#if JSPRONET_HAS_HTTP2

#   include <jspronet/core/AsyncSocket.h>
#   include <jspronet/core/Config.h>
#   include <jspronet/core/Types.h>

#   include <promise/promise.h>

#   include <cstdint>
#   include <memory>
#   include <optional>
#   include <string>
#   include <utility>
#   include <vector>

namespace transport {

/** @brief One HTTP/2 request submitted over a client connection. */
struct Http2ClientRequest {
   Method                                           method_{Method::GET};
   std::string                                      method_raw_{};
   std::string                                      scheme_{"http"};
   std::string                                      authority_{};
   std::string                                      path_{"/"};
   std::vector<std::pair<std::string, std::string>> headers_{};
   std::string                                      body_{};
};

/** @brief HTTP/2 response collected from HEADERS and DATA frames. */
struct Http2ClientResponse {
   std::uint16_t                                    status_code_{};
   std::optional<Status>                            status_{};
   std::vector<std::pair<std::string, std::string>> headers_{};
   std::string                                      body_{};
};

/**
 * @brief Multiplexed HTTP/2 client connection driven by nghttp2.
 *
 * A background read loop feeds the socket into nghttp2 and writes all queued frames. Requests may
 * be submitted concurrently; each returns a promise settled when its stream closes.
 */
class Http2ClientConnection : public std::enable_shared_from_this<Http2ClientConnection> {
public:
   /** @brief Create a client connection over an already-established socket. */
   [[nodiscard]] static std::shared_ptr<Http2ClientConnection> Create(
     std::shared_ptr<AsyncSocket> socket,
     Limits                       limits   = Limits::Default(),
     Timeouts                     timeouts = Timeouts::Default()
   );

   ~Http2ClientConnection();
   Http2ClientConnection(Http2ClientConnection const&)            = delete;
   Http2ClientConnection& operator=(Http2ClientConnection const&) = delete;
   Http2ClientConnection(Http2ClientConnection&&)                 = delete;
   Http2ClientConnection& operator=(Http2ClientConnection&&)      = delete;

   /** @brief Submit one request; resolves when its response stream ends. */
   [[nodiscard]] Promise<Http2ClientResponse> Request(Http2ClientRequest request);

   /** @brief Stop the connection and reject pending requests. */
   void Close();

   /**
    * @brief Block until the background HTTP/2 read loop has fully exited.
    *
    * Call after `Close()`. `HttpClient::Stop()` calls it so the poller can be destroyed safely as
    * soon as `Stop()` returns. Do not call it from a completion-pool worker: the read loop needs a
    * pool worker to unwind.
    */
   void WaitClosed();

   /** @brief Whether the connection has stopped accepting new streams. */
   [[nodiscard]] bool Closed() const noexcept;

private:
   class Impl;
   explicit Http2ClientConnection(std::shared_ptr<Impl> impl);
   std::shared_ptr<Impl> impl_{};
};

}  // namespace transport

#endif  // JSPRONET_HAS_HTTP2
