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

#include <jspronet/client/ClientTls.h>
#include <jspronet/core/Config.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/client/Url.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace transport {

/** @brief Options for dialing a WebSocket endpoint. */
struct WebSocketClientOptions {
   /** @brief Size limits for the stream. */
   Limits limits_{Limits::Local()};
   /** @brief Handshake and stream deadlines. */
   Timeouts timeouts_{Timeouts::Default()};
   /** @brief TLS engine used for `wss://`; the default refuses secure URLs. */
   std::shared_ptr<IClientTlsEngine> tls_{MakeNullClientTlsEngine()};
   /** @brief Extra handshake headers, such as `Origin` or `Sec-WebSocket-Protocol`. */
   std::vector<std::pair<std::string, std::string>> headers_{};
   /** @brief Offer `permessage-deflate` during the upgrade and use it when accepted. */
   bool permessage_deflate_{true};
   /** @brief Budget for one TCP connect attempt. */
   Duration connect_timeout_{DEFAULT_CONNECT_TIMEOUT};
};

/** @brief Convenience facade that dials `ws://`/`wss://` and returns a connected WebSocket stream.
 */
class WebSocketClient {
public:
   /**
    * @brief Dial and upgrade a WebSocket connection.
    *
    * @param readiness Poller used for TCP/TLS and stream I/O; must outlive the stream.
    * @param url `ws://` or `wss://` URL.
    * @param options TLS engine, headers, limits and deadlines.
    *
    * @return Promise resolved with a client-role `WebSocketStream`.
    */
   [[nodiscard]] static Promise<std::shared_ptr<WebSocketStream>>
   Connect(SocketReadiness& readiness, Url url, WebSocketClientOptions options = {});
};

}  // namespace transport
