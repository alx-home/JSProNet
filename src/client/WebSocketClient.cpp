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

#include <jspronet/client/WebSocketClient.h>

#include <jspronet/core/Error.h>
#include <jspronet/client/TcpConnector.h>
#include <jspronet/core/Transport.h>

#include <utility>

namespace transport {
namespace {

Promise<std::shared_ptr<WebSocketStream>>
ConnectImpl(SocketReadiness& readiness, Url url, WebSocketClientOptions options) {
   if (!url.WebSocket()) {
      throw TransportError{ErrorCode::INVALID_URL, "URL scheme is not ws or wss"};
   }
   if (url.Secure() && (!options.tls_ || !options.tls_->Secured())) {
      throw TransportError{ErrorCode::TLS, "wss requires a client TLS engine"};
   }

   auto handle =
     co_await TcpConnector::Connect(readiness, url.host_, url.port_, options.connect_timeout_);

   std::shared_ptr<ITransport> transport =
     PlainTransport::Adopt(readiness, handle, options.limits_, options.timeouts_);
   if (url.Secure()) {
      ClientTlsParams params{
        .server_name_    = url.host_,
        .alpn_protocols_ = {"http/1.1"},
      };
      auto secured = co_await options.tls_->Wrap(
        std::move(params), std::move(transport), options.limits_, options.timeouts_
      );
      if (!secured.transport_) {
         throw TransportError{ErrorCode::TLS, "Client TLS engine returned no transport"};
      }
      transport = std::move(secured.transport_);
   }

   auto socket = AsyncSocket::Wrap(std::move(transport), handle);
   co_return co_await WebSocketStream::Connect(
     std::move(socket),
     url.HostHeader(),
     url.target_,
     std::move(options.headers_),
     options.limits_,
     options.timeouts_,
     options.permessage_deflate_
   );
}

}  // namespace

WPromise<std::shared_ptr<WebSocketStream>>
WebSocketClient::Connect(SocketReadiness& readiness, Url url, WebSocketClientOptions options) {
   return WPromise<std::shared_ptr<WebSocketStream>>{
     [&readiness, url = std::move(url), options = std::move(options)]() mutable {
        return ConnectImpl(readiness, std::move(url), std::move(options));
     }
   };
}

}  // namespace transport
