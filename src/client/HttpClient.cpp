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

#include <jspronet/client/HttpClient.h>

#include <jspronet/core/AsyncSocket.h>
#include <jspronet/http/Compression.h>
#include <jspronet/core/Error.h>
#include <jspronet/client/Http2Client.h>
#include <jspronet/http/HttpRequestSerializer.h>
#include <jspronet/http/HttpResponseParser.h>
#include <jspronet/client/TcpConnector.h>
#include <jspronet/core/Transport.h>

#include <promise/Mutex.h>

#include <algorithm>
#include <atomic>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

namespace transport {
namespace {

/** @brief `301 Moved Permanently`: redirects may change a POST into a GET. */
constexpr std::uint16_t HTTP_MOVED_PERMANENTLY = 301;
/** @brief `302 Found`: redirects may change a POST into a GET. */
constexpr std::uint16_t HTTP_FOUND = 302;
/** @brief `303 See Other`: always redirects to a GET. */
constexpr std::uint16_t HTTP_SEE_OTHER = 303;
/** @brief `307 Temporary Redirect`: the method and body are preserved. */
constexpr std::uint16_t HTTP_TEMPORARY_REDIRECT = 307;
/** @brief `308 Permanent Redirect`: the method and body are preserved. */
constexpr std::uint16_t HTTP_PERMANENT_REDIRECT = 308;
/** @brief `408 Request Timeout`: a reused idle connection was closed by the server. */
constexpr std::uint16_t HTTP_REQUEST_TIMEOUT = 408;

bool
HasHeader(std::vector<std::pair<std::string, std::string>> const& headers, std::string_view name) {
   return std::ranges::any_of(headers, [name](auto const& header) {
      return EqualsAsciiNoCase(header.first, name);
   });
}

void
SetHeader(
  std::vector<std::pair<std::string, std::string>>& headers,
  std::string                                       name,
  std::string                                       value
) {
   for (auto& [field, current] : headers) {
      if (EqualsAsciiNoCase(field, name)) {
         current = std::move(value);
         return;
      }
   }
   headers.emplace_back(std::move(name), std::move(value));
}

void
EraseHeader(std::vector<std::pair<std::string, std::string>>& headers, std::string_view name) {
   std::erase_if(headers, [name](auto const& header) {
      return EqualsAsciiNoCase(header.first, name);
   });
}

bool
IsRedirect(std::uint16_t code) noexcept {
   return code == HTTP_MOVED_PERMANENTLY || code == HTTP_FOUND || code == HTTP_SEE_OTHER
          || code == HTTP_TEMPORARY_REDIRECT || code == HTTP_PERMANENT_REDIRECT;
}

bool
Idempotent(Method method) noexcept {
   return method == Method::GET || method == Method::HEAD || method == Method::OPTIONS
          || method == Method::TRACE || method == Method::PUT || method == Method::DEL;
}

bool
TokenPresent(std::string_view value, std::string_view token) noexcept {
   while (!value.empty()) {
      auto const comma = value.find(',');
      auto       part  = value.substr(0, comma);
      while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) {
         part.remove_prefix(1);
      }
      while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) {
         part.remove_suffix(1);
      }
      if (EqualsAsciiNoCase(part, token)) {
         return true;
      }
      if (comma == std::string_view::npos) {
         break;
      }
      value.remove_prefix(comma + 1);
   }
   return false;
}

std::string
AvailableAcceptEncoding() {
   std::string result{};
   if (CompressionSupport::Gzip()) {
      result.append("gzip");
   }
   if (CompressionSupport::Brotli()) {
      if (!result.empty()) {
         result.append(", ");
      }
      result.append("br");
   }
   return result;
}

bool
IsCredentialHeader(std::string_view name) noexcept {
   return EqualsAsciiNoCase(name, "authorization") || EqualsAsciiNoCase(name, "cookie");
}

bool
IsFramingHeader(std::string_view name) noexcept {
   return EqualsAsciiNoCase(name, "transfer-encoding") || EqualsAsciiNoCase(name, "content-length");
}

void
AddEffectiveHeader(
  std::vector<std::pair<std::string, std::string>>& headers,
  std::string                                       name,
  std::string                                       value,
  bool                                              strip_credentials
) {
   if ((strip_credentials && IsCredentialHeader(name)) || IsFramingHeader(name)) {
      return;
   }

   SetHeader(headers, std::move(name), std::move(value));
}

std::string_view
TrimWhitespace(std::string_view value) noexcept {
   while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
      value.remove_prefix(1);
   }

   while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
      value.remove_suffix(1);
   }

   return value;
}

std::optional<Encoding>
CodingFromName(std::string_view value) noexcept {
   if (EqualsAsciiNoCase(value, "gzip") || EqualsAsciiNoCase(value, "x-gzip")) {
      return Encoding::GZIP;
   }

   if (EqualsAsciiNoCase(value, "br")) {
      return Encoding::BROTLI;
   }

   return std::nullopt;
}

bool
RequestsClose(HttpRequest const& raw) noexcept {
   for (auto const& [name, value] : raw.headers_) {
      if (EqualsAsciiNoCase(name, "connection") && TokenPresent(value, "close")) {
         return true;
      }
   }

   return false;
}

Promise<HttpResponseMessage>
ReadHttp1MessageImpl(
  AsyncSocket&    socket,
  Limits const&   limits,
  Timeouts const& timeouts,
  bool            head_request,
  bool&           had_leftover
) {
   had_leftover = false;
   HttpResponseParser parser{limits, head_request};
   if (timeouts.request_ > Duration::zero()) {
      socket.SetReadDeadline(timeouts.request_);
   }

   try {
      for (;;) {
         auto input = co_await socket.Read();
         if (input.empty()) {
            parser.Finish();
            break;
         }

         auto const consumed = parser.Feed(input);
         if (parser.Complete()) {
            had_leftover = consumed < input.size();
            break;
         }
      }

      socket.SetReadDeadline(Duration::zero());
   } catch (...) {
      socket.SetReadDeadline(Duration::zero());
      throw;
   }

   if (!parser.Complete()) {
      throw TransportError{ErrorCode::INVALID_HTTP, "Incomplete HTTP response"};
   }

   co_return parser.Response();
}

Promise<HttpResponseMessage>
ReadHttp1Message(
  AsyncSocket&    socket,
  Limits const&   limits,
  Timeouts const& timeouts,
  bool            head_request,
  bool&           had_leftover
) {
   return Promise<HttpResponseMessage>{
     [&socket, &limits, &timeouts, head_request, &had_leftover]() {
        return ReadHttp1MessageImpl(socket, limits, timeouts, head_request, had_leftover);
     }
   };
}

bool
RedirectsToGet(std::uint16_t status, Method method) noexcept {
   if (status == HTTP_SEE_OTHER && method != Method::HEAD) {
      return true;
   }

   return (status == HTTP_MOVED_PERMANENTLY || status == HTTP_FOUND) && method == Method::POST;
}

bool
HasLocation(HttpClientResponse const& response) noexcept {
   auto const location = response.Get(Header::LOCATION);
   return location && !location->empty();
}

Url
RedirectTarget(HttpClientRequest const& request, HttpClientResponse const& response) {
   auto const location = response.Get(Header::LOCATION);
   if (!location.has_value() || location.value().empty()) {
      throw TransportError{ErrorCode::INVALID_URL, "Redirect is missing a Location header"};
   }

   auto const next = Url::Resolve(request.url_, location.value());
   if (next.scheme_ != UrlScheme::HTTP && next.scheme_ != UrlScheme::HTTPS) {
      throw TransportError{ErrorCode::INVALID_URL, "Redirect to unsupported scheme"};
   }

   return next;
}

void
ApplyRedirect(
  HttpClientRequest& request,
  Url const&         next,
  std::uint16_t      status,
  bool&              strip_credentials
) {
   auto const previous_origin = request.url_.Origin();
   if (RedirectsToGet(status, request.method_)) {
      request.method_raw_.clear();
      request.method_ = Method::GET;
      request.body_.clear();
      EraseHeader(request.headers_, "content-length");
      EraseHeader(request.headers_, "transfer-encoding");
      EraseHeader(request.headers_, "content-type");
   }

   if (next.Origin() != previous_origin) {
      strip_credentials = true;
      EraseHeader(request.headers_, "authorization");
      EraseHeader(request.headers_, "cookie");
   }

   EraseHeader(request.headers_, "host");
   request.url_ = next;
}

}  // namespace

class HttpClient::Impl : public std::enable_shared_from_this<HttpClient::Impl> {
public:
   struct Http1Connection {
      std::shared_ptr<AsyncSocket> socket_{};
   };

   struct Dialed {
      std::shared_ptr<AsyncSocket> socket_{};
      std::string                  alpn_{};
   };

   struct H1Result {
      HttpClientResponse response_{};
      bool               keep_alive_{};
   };

   Impl(SocketReadiness& readiness, HttpClientConfig config)
      : readiness_(readiness)
      , config_(std::move(config)) {}

   ~Impl() { Stop(); }

   Impl(Impl const&)            = delete;
   Impl& operator=(Impl const&) = delete;
   Impl(Impl&&)                 = delete;
   Impl& operator=(Impl&&)      = delete;

   Promise<HttpClientResponse> Send(HttpClientRequest request) {
      return Promise<HttpClientResponse>{[self    = shared_from_this(),
                                          request = std::move(request)]() mutable {
         return self->SendRequestImpl(std::move(request));
      }};
   }

   void Stop() noexcept;

   bool Stopped() const noexcept { return stopped_.load(std::memory_order_acquire); }

private:
   std::string OriginKey(Url const& url) const { return url.Origin(); }

   std::vector<std::pair<std::string, std::string>>
   EffectiveHeaders(HttpClientRequest const& request, bool strip_credentials) const;

   void ApplyDecoding(HttpClientResponse& response) const;

   Promise<Dialed> Dial(Url url, std::vector<std::string> alpn) {
      return Promise<Dialed>{
        [self = shared_from_this(), url = std::move(url), alpn = std::move(alpn)]() mutable {
           return self->DialImpl(std::move(url), std::move(alpn));
        }
      };
   }

   Promise<Dialed> DialImpl(Url url, std::vector<std::string> alpn);

   std::shared_ptr<Http1Connection> TakeIdleH1(std::string const& origin) {
      std::scoped_lock lock{mutex_};
      auto const       it = idle_h1_.find(origin);
      if (it == idle_h1_.end() || it->second.empty()) {
         return nullptr;
      }
      auto connection = std::move(it->second.back());
      it->second.pop_back();
      return connection;
   }

   void ReturnIdleH1(std::string const& origin, std::shared_ptr<Http1Connection> connection);

   std::shared_ptr<promise::Mutex> OriginMutex(std::string const& origin) {
      std::scoped_lock lock{mutex_};
      auto&            pointer = origin_mutex_[origin];
      if (!pointer) {
         pointer = std::make_shared<promise::Mutex>();
      }
      return pointer;
   }

#if JSPRONET_HAS_HTTP2
   std::shared_ptr<Http2ClientConnection> FindOpenH2(std::string const& origin);

   void AddH2(std::string const& origin, std::shared_ptr<Http2ClientConnection> connection) {
      bool close = false;
      {
         std::scoped_lock lock{mutex_};
         if (stopped_.load(std::memory_order_acquire)) {
            close = true;
         } else {
            h2_[origin].push_back(connection);
         }
      }
      if (close) {
         connection->Close();
      }
   }

   Promise<std::shared_ptr<Http2ClientConnection>> DialH2(Url url) {
      return Promise<std::shared_ptr<Http2ClientConnection>>{[self = shared_from_this(),
                                                              url  = std::move(url)]() mutable {
         return self->DialH2Impl(std::move(url));
      }};
   }

   Promise<std::shared_ptr<Http2ClientConnection>> DialH2Impl(Url url) {
      bool const secure = url.Secure();
      auto alpn = secure ? std::vector<std::string>{"h2", "http/1.1"} : std::vector<std::string>{};
      auto dialed = co_await Dial(std::move(url), std::move(alpn));

      if (secure && dialed.alpn_ != "h2") {
         dialed.socket_->Stop();
         throw TransportError{ErrorCode::HTTP2, "Server did not negotiate HTTP/2 through ALPN"};
      }

      co_return Http2ClientConnection::Create(
        std::move(dialed.socket_), config_.limits_, config_.timeouts_
      );
   }

   Promise<std::shared_ptr<Http2ClientConnection>>
   GetOrCreateH2Prior(Url const& url, std::string const& origin) {
      // Copied before the task is built so the lambda capture moves (noexcept) instead of
      // copying, which would let an allocation failure escape the task construction.
      Url         url_copy    = url;
      std::string origin_copy = origin;
      return Promise<std::shared_ptr<Http2ClientConnection>>{
        [self = shared_from_this(), url = std::move(url_copy), origin = std::move(origin_copy)]() {
           return self->GetOrCreateH2PriorImpl(url, origin);
        }
      };
   }

   Promise<std::shared_ptr<Http2ClientConnection>>
   GetOrCreateH2PriorImpl(Url const& url, std::string const& origin) {
      auto origin_mutex = OriginMutex(origin);
      co_await origin_mutex->Lock();
      std::exception_ptr                     failure{};
      std::shared_ptr<Http2ClientConnection> connection{};
      try {
         if (auto existing = FindOpenH2(origin)) {
            connection = std::move(existing);
         } else {
            connection = co_await DialH2(url);
            AddH2(origin, connection);
         }
      } catch (...) {
         failure = std::current_exception();
      }
      origin_mutex->UnLock();
      if (failure) {
         std::rethrow_exception(failure);
      }
      co_return connection;
   }

   Http2ClientRequest
   BuildH2Request(HttpClientRequest const& request, bool strip_credentials) const {
      Http2ClientRequest output{};
      output.method_     = request.method_;
      output.method_raw_ = request.method_raw_;
      output.scheme_     = std::string{UrlSchemeName(request.url_.scheme_)};
      output.authority_  = request.url_.HostHeader();
      output.path_       = request.url_.target_;
      output.headers_    = EffectiveHeaders(request, strip_credentials);
      output.body_       = request.body_;
      return output;
   }

   HttpClientResponse FromH2(Http2ClientResponse message, Url const& url) const {
      HttpClientResponse response{};
      response.status_code_ = message.status_code_;
      response.status_      = message.status_;
      if (message.status_) {
         response.status_text_ = std::string{ReasonPhrase(*message.status_)};
      }
      response.headers_   = std::move(message.headers_);
      response.body_      = std::move(message.body_);
      response.final_url_ = url;
      response.protocol_  = "h2";
      ApplyDecoding(response);
      return response;
   }

   Promise<HttpClientResponse> SendHttp2WithRetry(
     Url                                    url,
     HttpClientRequest                      request,
     bool                                   strip_credentials,
     std::shared_ptr<Http2ClientConnection> connection,
     std::string                            origin
   ) {
      return Promise<HttpClientResponse>{[self    = shared_from_this(),
                                          url     = std::move(url),
                                          request = std::move(request),
                                          strip_credentials,
                                          connection = std::move(connection),
                                          origin     = std::move(origin)]() mutable {
         return self->SendHttp2WithRetryImpl(
           std::move(url),
           std::move(request),
           strip_credentials,
           std::move(connection),
           std::move(origin)
         );
      }};
   }

   Promise<HttpClientResponse> SendHttp2WithRetryImpl(
     Url                                    url,
     HttpClientRequest                      request,
     bool                                   strip_credentials,
     std::shared_ptr<Http2ClientConnection> connection,
     std::string                            origin
   );
#endif

   Promise<H1Result> ExchangeHttp1(
     std::shared_ptr<Http1Connection> connection,
     HttpClientRequest const&         request,
     bool                             strip_credentials
   ) {
      return Promise<H1Result>{[self       = shared_from_this(),
                                connection = std::move(connection),
                                request    = request,
                                strip_credentials]() mutable {
         return self->ExchangeHttp1Impl(
           std::move(connection), std::move(request), strip_credentials
         );
      }};
   }

   Promise<H1Result> ExchangeHttp1Impl(
     std::shared_ptr<Http1Connection> connection,
     HttpClientRequest                request,
     bool                             strip_credentials
   ) {
      HttpRequest raw{};
      raw.method_     = request.method_;
      raw.method_raw_ = request.method_raw_;
      raw.target_     = request.url_.target_;
      raw.major_      = 1;
      raw.minor_      = 1;
      raw.headers_    = EffectiveHeaders(request, strip_credentials);
      raw.body_       = request.body_;

      bool const request_close = RequestsClose(raw);
      auto const wire          = SerializeHttpRequest(raw);
      try {
         co_await connection->socket_->Write(wire);

         bool       had_leftover = false;
         auto const message      = co_await ReadHttp1Message(
           *connection->socket_,
           config_.limits_,
           config_.timeouts_,
           request.method_ == Method::HEAD,
           had_leftover
         );

         HttpClientResponse response{};
         response.status_code_ = message.status_code_;
         response.status_      = message.status_;
         response.status_text_ = message.status_text_;
         response.headers_     = message.headers_;
         response.body_        = message.body_;
         response.final_url_   = request.url_;
         response.protocol_    = "http/1.1";
         ApplyDecoding(response);

         bool const keep_alive =
           message.WantsKeepAlive() && !request_close && !had_leftover && !Stopped();
         co_return H1Result{.response_ = std::move(response), .keep_alive_ = keep_alive};
      } catch (...) {
         connection->socket_->Stop();
         throw;
      }
   }

   Promise<HttpClientResponse> SendHttp1OnExisting(
     std::shared_ptr<Http1Connection> connection,
     Url                              url,
     HttpClientRequest                request,
     bool                             strip_credentials,
     bool                             reused,
     std::string const&               origin
   ) {
      return Promise<HttpClientResponse>{[self       = shared_from_this(),
                                          connection = std::move(connection),
                                          url        = std::move(url),
                                          request    = std::move(request),
                                          strip_credentials,
                                          reused,
                                          origin = std::string{origin}]() mutable {
         return self->SendHttp1OnExistingImpl(
           std::move(connection),
           std::move(url),
           std::move(request),
           strip_credentials,
           reused,
           std::move(origin)
         );
      }};
   }

   Promise<HttpClientResponse> SendHttp1OnExistingImpl(
     std::shared_ptr<Http1Connection> connection,
     Url                              url,
     HttpClientRequest                request,
     bool                             strip_credentials,
     bool                             reused,
     std::string                      origin
   );

   Promise<HttpClientResponse>
   SendHttp1(Url url, HttpClientRequest request, bool strip_credentials, bool allow_idle) {
      return Promise<HttpClientResponse>{[self    = shared_from_this(),
                                          url     = std::move(url),
                                          request = std::move(request),
                                          strip_credentials,
                                          allow_idle]() mutable {
         return self->SendHttp1Impl(
           std::move(url), std::move(request), strip_credentials, allow_idle
         );
      }};
   }

   Promise<HttpClientResponse>
   SendHttp1Impl(Url url, HttpClientRequest request, bool strip_credentials, bool allow_idle) {
      auto const origin = OriginKey(url);
      if (allow_idle) {
         if (auto connection = TakeIdleH1(origin)) {
            co_return co_await SendHttp1OnExisting(
              std::move(connection), url, request, strip_credentials, true, origin
            );
         }
      }

      auto dialed         = co_await Dial(url, {"http/1.1"});
      auto connection     = std::make_shared<Http1Connection>();
      connection->socket_ = std::move(dialed.socket_);
      co_return co_await SendHttp1OnExisting(
        std::move(connection), url, request, strip_credentials, false, origin
      );
   }

   Promise<HttpClientResponse>
   SendSingle(Url url, HttpClientRequest request, bool strip_credentials) {
      return Promise<HttpClientResponse>{[self    = shared_from_this(),
                                          url     = std::move(url),
                                          request = std::move(request),
                                          strip_credentials]() mutable {
         return self->SendSingleImpl(std::move(url), std::move(request), strip_credentials);
      }};
   }

   Promise<HttpClientResponse>
   SendSingleImpl(Url url, HttpClientRequest request, bool strip_credentials);

   Promise<HttpClientResponse> SendRequestImpl(HttpClientRequest request);

   SocketReadiness&                                                    readiness_;
   HttpClientConfig                                                    config_;
   std::atomic<bool>                                                   stopped_{false};
   std::mutex                                                          mutex_;
   std::vector<std::shared_ptr<AsyncSocket>>                           sockets_{};
   std::map<std::string, std::deque<std::shared_ptr<Http1Connection>>> idle_h1_{};
   std::map<std::string, std::shared_ptr<promise::Mutex>>              origin_mutex_{};
#if JSPRONET_HAS_HTTP2
   std::map<std::string, std::vector<std::shared_ptr<Http2ClientConnection>>> h2_{};
#endif
};

void
HttpClient::Impl::Stop() noexcept {
   if (stopped_.exchange(true, std::memory_order_acq_rel)) {
      return;
   }

   // Collecting handles into vectors allocates, so the whole teardown is guarded: under memory
   // exhaustion the remaining handles are still released as the containers are destroyed and the
   // already stopped flag keeps every later operation from starting.
   try {
      std::vector<std::shared_ptr<AsyncSocket>> sockets{};
#if JSPRONET_HAS_HTTP2
      std::vector<std::shared_ptr<Http2ClientConnection>> h2s{};
#endif
      {
         std::scoped_lock lock{mutex_};
         for (auto& [origin, queue] : idle_h1_) {
            for (auto& connection : queue) {
               if (connection && connection->socket_) {
                  sockets.push_back(connection->socket_);
               }
            }
         }

         idle_h1_.clear();

#if JSPRONET_HAS_HTTP2
         for (auto& [origin, connections] : h2_) {
            for (auto& connection : connections) {
               if (connection) {
                  h2s.push_back(connection);
               }
            }
         }
         h2_.clear();
#endif

         sockets.insert(sockets.end(), sockets_.begin(), sockets_.end());
         sockets_.clear();
      }

#if JSPRONET_HAS_HTTP2
      for (auto& connection : h2s) {
         connection->Close();
      }

      for (auto& connection : h2s) {
         connection->WaitClosed();
      }

#endif
      for (auto& socket : sockets) {
         socket->Stop();
      }
   } catch (...) {
      static_cast<void>(0);
   }
}

auto
HttpClient::Impl::EffectiveHeaders(HttpClientRequest const& request, bool strip_credentials) const
  -> std::vector<std::pair<std::string, std::string>> {
   std::vector<std::pair<std::string, std::string>> headers{};
   for (auto const& [name, value] : config_.default_headers_) {
      AddEffectiveHeader(headers, name, value, strip_credentials);
   }

   for (auto const& [name, value] : request.headers_) {
      AddEffectiveHeader(headers, name, value, strip_credentials);
   }

   if (!HasHeader(headers, "host")) {
      SetHeader(headers, "Host", request.url_.HostHeader());
   }

   if (config_.enable_compression_ && !HasHeader(headers, "accept-encoding")) {
      auto const encodings = AvailableAcceptEncoding();
      if (!encodings.empty()) {
         SetHeader(headers, "Accept-Encoding", encodings);
      }
   }

   return headers;
}

void
HttpClient::Impl::ApplyDecoding(HttpClientResponse& response) const {
   auto const encoding = response.Get(Header::CONTENT_ENCODING);
   if (!config_.enable_compression_ || response.body_.empty() || !encoding) {
      return;
   }

   auto const coding = CodingFromName(TrimWhitespace(*encoding));
   if (!coding) {
      return;
   }

   response.body_ = DecodeBody(*coding, response.body_);
   EraseHeader(response.headers_, "content-encoding");
   EraseHeader(response.headers_, "content-length");
}

auto
HttpClient::Impl::DialImpl(Url url, std::vector<std::string> alpn) -> Promise<Dialed> {
   if (Stopped()) {
      throw TransportError{ErrorCode::STOPPED, "HTTP client is stopped"};
   }

   if (url.Secure() && (!config_.tls_ || !config_.tls_->Secured())) {
      throw TransportError{ErrorCode::TLS, "https requires a client TLS engine"};
   }

   auto handle =
     co_await TcpConnector::Connect(readiness_, url.host_, url.port_, config_.connect_timeout_);

   std::shared_ptr<ITransport> transport =
     PlainTransport::Adopt(readiness_, handle, config_.limits_, config_.timeouts_);

   std::string selected{};
   try {
      if (url.Secure()) {
         ClientTlsParams params{
           .server_name_    = url.host_,
           .alpn_protocols_ = std::move(alpn),
         };

         // The inner transport is passed by copy: if `Wrap` throws, the catch below still owns a
         // live handle to stop instead of a moved-from pointer.
         auto secured = co_await config_.tls_->Wrap(
           std::move(params), transport, config_.limits_, config_.timeouts_
         );

         if (!secured.transport_) {
            throw TransportError{ErrorCode::TLS, "Client TLS engine returned no transport"};
         }

         transport = std::move(secured.transport_);
         selected  = std::move(secured.negotiated_alpn_);
      } else {
         selected = "http/1.1";
      }
   } catch (...) {
      if (transport) {
         transport->Stop();
      }

      throw;
   }

   auto socket = AsyncSocket::Wrap(std::move(transport), handle);
   {
      std::scoped_lock lock{mutex_};
      if (stopped_.load(std::memory_order_acquire)) {
         socket->Stop();
         throw TransportError{ErrorCode::STOPPED, "HTTP client is stopped"};
      }

      sockets_.push_back(socket);
   }

   co_return Dialed{.socket_ = std::move(socket), .alpn_ = std::move(selected)};
}

void
HttpClient::Impl::ReturnIdleH1(
  std::string const&               origin,
  std::shared_ptr<Http1Connection> connection
) {
   std::shared_ptr<Http1Connection> to_close{};
   {
      std::scoped_lock lock{mutex_};
      auto&            queue = idle_h1_[origin];

      if (
        stopped_.load(std::memory_order_acquire)
        || queue.size() >= config_.max_connections_per_origin_
      ) {
         to_close = std::move(connection);
      } else {
         queue.push_back(std::move(connection));
      }
   }

   if (to_close && to_close->socket_) {
      to_close->socket_->Stop();
   }
}

#if JSPRONET_HAS_HTTP2
auto
HttpClient::Impl::FindOpenH2(std::string const& origin) -> std::shared_ptr<Http2ClientConnection> {
   std::scoped_lock lock{mutex_};
   auto const       it = h2_.find(origin);
   if (it == h2_.end()) {
      return nullptr;
   }

   for (auto& connection : it->second) {
      if (connection && !connection->Closed()) {
         return connection;
      }
   }

   h2_.erase(it);
   return nullptr;
}

auto
HttpClient::Impl::SendHttp2WithRetryImpl(
  Url                                    url,
  HttpClientRequest                      request,
  bool                                   strip_credentials,
  std::shared_ptr<Http2ClientConnection> connection,
  std::string                            origin
) -> Promise<HttpClientResponse> {
   auto h2_request = BuildH2Request(request, strip_credentials);

   for (int attempt = 0; attempt < 2; ++attempt) {
      std::exception_ptr failure{};
      bool               retry = false;

      try {
         auto reply = co_await connection->Request(h2_request);
         co_return FromH2(std::move(reply), url);
      } catch (...) {
         failure = std::current_exception();
         retry   = attempt == 0 && connection->Closed() && !Stopped();
      }

      if (!retry) {
         std::rethrow_exception(failure);
      }

      auto fresh = co_await DialH2(url);
      connection = fresh;
      AddH2(origin, fresh);
   }

   throw TransportError{ErrorCode::HTTP2, "HTTP/2 request failed"};
}
#endif

Promise<HttpClientResponse>
HttpClient::Impl::SendHttp1OnExistingImpl(
  std::shared_ptr<Http1Connection> connection,
  Url                              url,
  HttpClientRequest                request,
  bool                             strip_credentials,
  bool                             reused,
  std::string                      origin
) {
   std::exception_ptr failure{};
   try {
      auto result = co_await ExchangeHttp1(connection, request, strip_credentials);
      if (
        reused && result.response_.status_code_ == HTTP_REQUEST_TIMEOUT
        && Idempotent(request.method_) && !Stopped()
      ) {
         // A server that answered a reused idle connection with 408 has usually already
         // discarded it; retry the idempotent request on a fresh connection.
         connection->socket_->Stop();
         co_return co_await SendHttp1(std::move(url), std::move(request), strip_credentials, false);
      }

      if (result.keep_alive_) {
         ReturnIdleH1(origin, connection);
      } else {
         connection->socket_->Stop();
      }

      co_return std::move(result.response_);
   } catch (...) {
      connection->socket_->Stop();
      failure = std::current_exception();
   }

   if (reused && Idempotent(request.method_) && !Stopped()) {
      co_return co_await SendHttp1(std::move(url), std::move(request), strip_credentials, false);
   }

   std::rethrow_exception(failure);
}

Promise<HttpClientResponse>
HttpClient::Impl::SendSingleImpl(Url url, HttpClientRequest request, bool strip_credentials) {
   if (Stopped()) {
      throw TransportError{ErrorCode::STOPPED, "HTTP client is stopped"};
   }
   if (url.scheme_ != UrlScheme::HTTP && url.scheme_ != UrlScheme::HTTPS) {
      throw TransportError{ErrorCode::INVALID_URL, "HttpClient requires http or https URL"};
   }

   bool const prior_h2 = request.prior_knowledge_http2_ || config_.prior_knowledge_http2_;

#if JSPRONET_HAS_HTTP2
   auto const origin = OriginKey(url);
   if (prior_h2) {
      auto connection = co_await GetOrCreateH2Prior(url, origin);
      co_return co_await SendHttp2WithRetry(
        url, std::move(request), strip_credentials, std::move(connection), origin
      );
   }

   if (url.Secure() && config_.enable_http2_) {
      auto origin_mutex = OriginMutex(origin);
      co_await origin_mutex->Lock();

      std::shared_ptr<Http2ClientConnection> h2{};
      std::shared_ptr<Http1Connection>       h1{};
      bool                                   h1_reused = false;
      std::exception_ptr                     failure{};
      try {
         h2 = FindOpenH2(origin);
         if (!h2) {
            h1 = TakeIdleH1(origin);
            if (h1) {
               h1_reused = true;
            } else {
               auto dialed = co_await Dial(url, {"h2", "http/1.1"});
               if (dialed.alpn_ == "h2") {
                  h2 = Http2ClientConnection::Create(
                    std::move(dialed.socket_), config_.limits_, config_.timeouts_
                  );
                  AddH2(origin, h2);
               } else {
                  h1          = std::make_shared<Http1Connection>();
                  h1->socket_ = std::move(dialed.socket_);
               }
            }
         }
      } catch (...) {
         failure = std::current_exception();
      }
      origin_mutex->UnLock();
      if (failure) {
         std::rethrow_exception(failure);
      }

      if (h2) {
         co_return co_await SendHttp2WithRetry(
           url, std::move(request), strip_credentials, std::move(h2), origin
         );
      }
      co_return co_await SendHttp1OnExisting(
        std::move(h1), url, std::move(request), strip_credentials, h1_reused, origin
      );
   }
#else
   if (prior_h2) {
      throw TransportError{ErrorCode::UNSUPPORTED, "HTTP/2 client is not enabled in this build"};
   }
#endif

   co_return co_await SendHttp1(url, std::move(request), strip_credentials, true);
}

Promise<HttpClientResponse>
HttpClient::Impl::SendRequestImpl(HttpClientRequest request) {
   bool        strip_credentials = false;
   std::size_t redirects         = 0;

   for (;;) {
      auto response = co_await SendSingle(request.url_, request, strip_credentials);

      if (!config_.follow_redirects_ || !IsRedirect(response.status_code_)) {
         response.redirect_count_ = redirects;
         response.final_url_      = request.url_;
         co_return response;
      }

      if (!HasLocation(response)) {
         response.redirect_count_ = redirects;
         response.final_url_      = request.url_;
         co_return response;
      }

      if (redirects >= config_.max_redirects_) {
         throw TransportError{ErrorCode::TOO_MANY_REDIRECTS, "HTTP redirect limit exceeded"};
      }

      auto const next = RedirectTarget(request, response);
      ApplyRedirect(request, next, response.status_code_, strip_credentials);
      ++redirects;
   }
}

HttpClient::HttpClient(SocketReadiness& readiness, HttpClientConfig config)
   : impl_(std::make_shared<Impl>(readiness, std::move(config))) {}

HttpClient::~HttpClient() {
   if (impl_) {
      impl_->Stop();
   }
}

Promise<HttpClientResponse>
HttpClient::Send(HttpClientRequest request) {
   return impl_->Send(std::move(request));
}

Promise<HttpClientResponse>
HttpClient::Get(Url url) {
   HttpClientRequest request{};
   request.method_ = Method::GET;
   request.url_    = std::move(url);
   return Send(std::move(request));
}

Promise<HttpClientResponse>
HttpClient::Post(Url url, std::string body, std::string content_type) {
   HttpClientRequest request{};
   request.method_ = Method::POST;
   request.url_    = std::move(url);
   request.body_   = std::move(body);
   if (!content_type.empty()) {
      request.headers_.emplace_back("Content-Type", std::move(content_type));
   }
   return Send(std::move(request));
}

void
HttpClient::Stop() noexcept {
   if (impl_) {
      impl_->Stop();
   }
}

bool
HttpClient::Stopped() const noexcept {
   return !impl_ || impl_->Stopped();
}

}  // namespace transport
