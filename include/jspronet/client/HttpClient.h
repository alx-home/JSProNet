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
#include <jspronet/core/Types.h>
#include <jspronet/client/Url.h>

#include <promise/promise.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace transport {

/** @brief Default pool cap: parked keep-alive connections kept per origin. */
constexpr std::size_t DEFAULT_MAX_CONNECTIONS_PER_ORIGIN = 8;
/** @brief Default limit on redirects followed by one request. */
constexpr std::size_t DEFAULT_MAX_REDIRECTS = 10;

/** @brief Configuration shared by requests sent through one `HttpClient`. */
struct HttpClientConfig {
   /** @brief Size limits applied per connection and response. */
   Limits limits_{Limits::Default()};
   /** @brief Deadlines applied to phases and the overall request read. */
   Timeouts timeouts_{Timeouts::Default()};
   /** @brief TLS engine used for `https://`; the default refuses secure URLs. */
   std::shared_ptr<IClientTlsEngine> tls_{MakeNullClientTlsEngine()};
   /** @brief Headers added to every request unless overridden by the request. */
   std::vector<std::pair<std::string, std::string>> default_headers_{};
   /** @brief Cap on pooled idle HTTP/1.1 connections per origin. */
   std::size_t max_connections_per_origin_{DEFAULT_MAX_CONNECTIONS_PER_ORIGIN};
   /** @brief Maximum redirects followed by one `Send`. */
   std::size_t max_redirects_{DEFAULT_MAX_REDIRECTS};
   /** @brief Whether to follow 3xx redirects automatically. */
   bool follow_redirects_{true};
   /** @brief Whether to advertise and decode gzip/brotli response bodies. */
   bool enable_compression_{true};
   /**
    * @brief Whether HTTPS origins may negotiate HTTP/2 through ALPN.
    *
    * When true and built with `JSPRONET_HTTP2=ON`, HTTPS connections offer `h2` followed by
    * `http/1.1`, multiplex over HTTP/2 when the server selects `h2`, and stay on HTTP/1.1 when it
    * selects `http/1.1`. Without HTTP/2 or when false, only `http/1.1` is offered.
    */
   bool enable_http2_{true};
   /**
    * @brief Use cleartext HTTP/2 prior knowledge for `http://` requests.
    *
    * Requests fail with `ErrorCode::UNSUPPORTED` when the build has no HTTP/2 support.
    */
   bool prior_knowledge_http2_{false};
   /** @brief Budget for each TCP connect attempt. */
   Duration connect_timeout_{DEFAULT_CONNECT_TIMEOUT};
};

/** @brief One request sent through `HttpClient`. */
struct HttpClientRequest {
   /** @brief Request method. */
   Method method_{Method::GET};
   /** @brief Raw method token used when `method_` is `Method::UNKNOWN`. */
   std::string method_raw_{};
   /** @brief Absolute HTTP/HTTPS URL. */
   Url url_{};
   /** @brief Per-request headers, overriding defaults of the same name. */
   std::vector<std::pair<std::string, std::string>> headers_{};
   /** @brief Request body. */
   std::string body_{};
   /** @brief Use cleartext HTTP/2 prior knowledge for this request. */
   bool prior_knowledge_http2_{false};
};

/** @brief Final response returned by `HttpClient`. */
struct HttpClientResponse {
   /** @brief Numeric status code. */
   std::uint16_t status_code_{};
   /** @brief Named status when known. */
   std::optional<Status> status_{};
   /** @brief Reason phrase (HTTP/1.1) or canonical phrase. */
   std::string status_text_{};
   /** @brief Response headers. */
   std::vector<std::pair<std::string, std::string>> headers_{};
   /** @brief Decoded response body. */
   std::string body_{};
   /** @brief URL that produced this response after redirects. */
   Url final_url_{};
   /** @brief Negotiated protocol: `http/1.1` or `h2`. */
   std::string protocol_{"http/1.1"};
   /** @brief Number of redirects followed. */
   std::size_t redirect_count_{};

   /** @brief Case-insensitive lookup of a known header. */
   [[nodiscard]] std::optional<std::string_view> Get(Header header) const noexcept {
      return Get(HeaderName(header));
   }

   /** @brief Case-insensitive lookup of any header. */
   [[nodiscard]] std::optional<std::string_view> Get(std::string_view name) const noexcept {
      for (auto const& [field, value] : headers_) {
         if (EqualsAsciiNoCase(field, name)) {
            return std::string_view{value};
         }
      }
      return std::nullopt;
   }
};

/**
 * @brief Coroutine HTTP client for HTTP/1.1 and (when built) HTTP/2.
 *
 * Supports keep-alive pooling for HTTP/1.1, multiplexed HTTP/2 connections, redirects, response
 * decompression (when compiled in), and a pluggable client TLS engine. Requests are independent and
 * safe to issue concurrently; `Stop()` closes every pooled and active connection.
 */
class HttpClient {
public:
   /**
    * @brief Create a client bound to a readiness poller.
    *
    * @param readiness Poller used for all client I/O; must outlive the client and its requests.
    * @param config Pooling, TLS, redirect and limit configuration.
    */
   explicit HttpClient(SocketReadiness& readiness, HttpClientConfig config = {});
   /** @brief Stop the client and release every pooled and active connection. */
   ~HttpClient();

   HttpClient(HttpClient const&)            = delete;
   HttpClient& operator=(HttpClient const&) = delete;
   HttpClient(HttpClient&&)                 = delete;
   HttpClient& operator=(HttpClient&&)      = delete;

   /** @brief Send a request, following redirects according to the configuration. */
   [[nodiscard]] Promise<HttpClientResponse> Send(HttpClientRequest request);

   /** @brief Convenience GET request. */
   [[nodiscard]] Promise<HttpClientResponse> Get(Url url);

   /** @brief Convenience POST request with a body and optional content type. */
   [[nodiscard]] Promise<HttpClientResponse>
   Post(Url url, std::string body, std::string content_type = "application/octet-stream");

   /** @brief Stop the client and close all pooled and active connections. */
   void Stop() noexcept;

   /** @brief Whether `Stop()` has been called. */
   [[nodiscard]] bool Stopped() const noexcept;

private:
   class Impl;
   std::shared_ptr<Impl> impl_;
};

}  // namespace transport
