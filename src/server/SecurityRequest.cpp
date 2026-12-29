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

#include "SecurityDetail.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <string>
#include <utility>
#include <vector>

namespace transport {
namespace {

std::vector<std::string_view>
SplitForwarded(std::string_view forwarded) {
   std::vector<std::string_view> entries{};
   auto                          remaining = forwarded;
   while (!remaining.empty()) {
      auto const comma = remaining.find(',');
      auto const entry = detail::Trim(remaining.substr(0, comma));
      if (!entry.empty()) {
         entries.push_back(entry);
      }

      if (comma == std::string_view::npos) {
         break;
      }

      remaining.remove_prefix(comma + 1);
   }

   return entries;
}

std::string
FallbackClient(std::string_view peer, std::string_view fallback) {
   return peer.empty() ? std::string{fallback} : std::string{peer};
}

}  // namespace

using detail::AllowsOriginlessUpgrade;
using detail::AsciiIEquals;
using detail::CookieValue;
using detail::IsIpLiteral;
using detail::IsLoopbackOrigin;
using detail::IsLoopbackPeerText;
using detail::NormalizeClientAddress;
using detail::OriginMatchesHost;

namespace {

bool
ListedOrigin(std::string_view origin, std::vector<std::string> const& listed) {
   return std::ranges::any_of(listed, [&origin](std::string const& allowed) {
      return AsciiIEquals(origin, allowed);
   });
}

bool
IsLocalLoopbackOrigin(
  std::string_view origin,
  bool             local_exposure,
  bool             explicit_origins
) noexcept {
   return local_exposure && !explicit_origins && IsLoopbackOrigin(origin);
}

}  // namespace

bool
SecurityPolicy::OriginAllowed(HttpRequest const& request) const noexcept {
   return OriginAllowedForPeer(request, {});
}

bool
SecurityPolicy::OriginAllowedForPeer(
  HttpRequest const& request,
  std::string_view   peer
) const noexcept {
   auto const origin = request.Get("Origin");
   if (!origin || origin->empty()) {
      // In the LAN profile an Origin-less upgrade cannot be attributed to a page served by this
      // listener, so only loopback peers may use that non-browser path by default.
      return AllowsOriginlessUpgrade(options_, peer);
   }

   try {
      bool const listed = ListedOrigin(*origin, allowed_origins_);
      if (listed) {
         return true;
      }

      bool const loopback_listed = LoopbackListedOrigin(*origin, peer);
      if (loopback_listed) {
         return true;
      }

      bool const lan_allowed = AllowedLanOrigin(request, *origin, peer);
      if (lan_allowed) {
         return true;
      }

      // A loopback-only server is reachable only from this machine; accepting any loopback origin
      // keeps local development servers on other ports working while refusing every web page
      // hosted elsewhere. An explicit origin list replaces the shortcut.
      bool const local_loopback =
        IsLocalLoopbackOrigin(*origin, options_.exposure_ == Exposure::LOCAL, explicit_origins_);
      if (local_loopback) {
         return true;
      }

      return false;
   } catch (...) {
      return false;
   }
}

bool
SecurityPolicy::LoopbackListedOrigin(
  std::string_view origin,
  std::string_view peer
) const noexcept {
   return IsLoopbackPeerText(peer) && ListedOrigin(origin, options_.loopback_origins_);
}

bool
SecurityPolicy::AllowedLanOrigin(
  HttpRequest const& request,
  std::string_view   origin,
  std::string_view   peer
) const {
   if ((options_.exposure_ != Exposure::LAN) || !options_.allow_lan_origins_) {
      return false;
   }

   // A browser page served by this listener connects back to the authority it was loaded from.
   // The Host header has already passed the authority allow-list in the transport; checking it
   // here as well keeps direct policy users at the same security boundary. Unrelated origins
   // from `allowed_hosts_` are deliberately not accepted: only this exact request authority is.
   if (OriginMatchesHost(request, options_.allowed_hosts_)) {
      return true;
   }

   // A loopback page in the LAN profile may use another local port. Remote peers cannot claim a
   // loopback address.
   return IsLoopbackPeerText(peer) && IsLoopbackOrigin(origin);
}

bool
SecurityPolicy::EvaluateCredentials(
  HttpRequest const& request,
  std::string_view   peer,
  Authorization&     result
) const {
   bool const header_ok = HeaderMatches(request, peer);
   bool const bearer_ok = BearerMatches(request);
   bool const query_ok  = QueryMatches(request);
   bool const cookie_ok = CookieMatches(request);

   result.credential_presented_ = header_ok || bearer_ok || query_ok || cookie_ok;
   result.cookie_valid_         = cookie_ok;
   return result.credential_presented_;
}

SecurityPolicy::Authorization
SecurityPolicy::AllowRequest(Authorization result) const noexcept {
   requests_allowed_.fetch_add(1, std::memory_order_relaxed);
   result.allowed_ = true;
   result.status_  = Status::OK;
   return result;
}

SecurityPolicy::Authorization
SecurityPolicy::RefuseOrigin(Authorization result, char const* reason) const {
   origin_refusals_.fetch_add(1, std::memory_order_relaxed);
   result.allowed_ = false;
   result.status_  = Status::FORBIDDEN;
   result.reason_  = reason;
   return result;
}

SecurityPolicy::Authorization
SecurityPolicy::RefuseUnauthorized(
  Authorization      result,
  HttpRequest const& request,
  std::string_view   peer
) const {
   auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
   RecordAuthFailure(ClientKey(request, peer));
   result.allowed_ = false;
   result.status_  = Status::UNAUTHORIZED;
   result.reason_  = "Unauthorized";
   return result;
}

bool
SecurityPolicy::RejectUpgradeOrigin(
  HttpRequest const& request,
  bool               has_origin,
  std::string_view   peer,
  Authorization&     result
) const {
   if (!has_origin) {
      if (AllowsOriginlessUpgrade(options_, peer)) {
         return false;
      }

      result = RefuseOrigin(std::move(result), "Origin required");
      return true;
   }

   if (OriginAllowedForPeer(request, peer)) {
      return false;
   }

   result = RefuseOrigin(std::move(result), "Forbidden origin");
   return true;
}

bool
SecurityPolicy::OriginlessLocalClient(HttpRequest const& request, bool has_origin) const {
   if (has_origin || !options_.allow_originless_upgrades_) {
      return false;
   }

   return !AnyCredentialPresented(request);
}

SecurityPolicy::Authorization
SecurityPolicy::Authorize(
  HttpRequest const& request,
  std::string_view   peer,
  bool               upgrade
) const noexcept(false) {
   Authorization result{};
   bool const    any_credential_ok = EvaluateCredentials(request, peer, result);

   auto const origin     = request.Get("Origin");
   bool const has_origin = origin && !origin->empty();

   if (upgrade && RejectUpgradeOrigin(request, has_origin, peer, result)) {
      return result;
   }

   return ResolveAuthorization(
     std::move(result), request, peer, any_credential_ok, has_origin, upgrade
   );
}

bool
SecurityPolicy::AllowsPublicLanUpgrade(HttpRequest const& request, bool has_origin) const {
   return (options_.exposure_ == Exposure::LAN) && has_origin && !AnyCredentialPresented(request);
}

SecurityPolicy::Authorization
SecurityPolicy::ResolveAuthorization(
  Authorization      result,
  HttpRequest const& request,
  std::string_view   peer,
  bool               any_credential_ok,
  bool               has_origin,
  bool               upgrade
) const {
   if (RequiresSecret()) {
      if (!any_credential_ok) {
         return RefuseUnauthorized(std::move(result), request, peer);
      }

      return AllowRequest(std::move(result));
   }

   if (upgrade && !any_credential_ok) {
      // In LAN, browser upgrades are admitted by the accepted-origin check and are deliberately
      // public, just like the HTTP pages they come from. Originless loopback clients retain the
      // originless-client rule below, and an invalid credential is still refused rather than
      // ignored.
      if (
        !AllowsPublicLanUpgrade(request, has_origin) && !OriginlessLocalClient(request, has_origin)
      ) {
         return RefuseUnauthorized(std::move(result), request, peer);
      }
   }

   return AllowRequest(std::move(result));
}

std::string
SecurityPolicy::ForwardedClientKey(HttpRequest const& request, std::string_view peer) const {
   auto const forwarded = request.Get("X-Forwarded-For");
   if (!forwarded) {
      return FallbackClient(peer, "unknown");
   }

   // Walk from the right: the entries appended by the nearest trusted proxies are the last ones.
   // A client-supplied prefix sits on the left and is ignored.
   auto const entries = SplitForwarded(*forwarded);
   auto const hops    = std::max<std::size_t>(1, options_.trusted_proxy_hops_);
   if (entries.size() < hops) {
      return FallbackClient(peer, "proxy");
   }

   auto const selected = entries.at(entries.size() - hops);
   if (!IsIpLiteral(selected)) {
      return FallbackClient(peer, "proxy");
   }

   return NormalizeClientAddress(selected);
}

std::string
SecurityPolicy::ClientKey(HttpRequest const& request, std::string_view peer) const {
   if (options_.exposure_ == Exposure::REVERSE_PROXY && !options_.trusted_proxies_.empty()) {
      if (!IsTrustedProxy(peer)) {
         return peer.empty() ? std::string{"unknown"} : NormalizeClientAddress(peer);
      }

      return ForwardedClientKey(request, peer);
   }

   return peer.empty() ? std::string{"unknown"} : NormalizeClientAddress(peer);
}

SecurityPolicy::RateDecision
SecurityPolicy::CheckRate(std::string_view key) const {
   return CheckRate(key, Clock::now());
}

void
SecurityPolicy::EvictOldestBucketLocked() const {
   auto oldest = buckets_.begin();
   for (auto candidate = std::next(buckets_.begin()); candidate != buckets_.end(); ++candidate) {
      if (candidate->second.updated_ < oldest->second.updated_) {
         oldest = candidate;
      }
   }

   buckets_.erase(oldest);
}

SecurityPolicy::RateDecision
SecurityPolicy::CheckRate(std::string_view key, Clock::time_point now) const {
   auto const capacity = static_cast<double>(options_.request_burst_);
   auto const rate     = static_cast<double>(options_.requests_per_second_);
   if (capacity <= 0.0 || rate <= 0.0) {
      return {.allowed_ = true, .retry_after_s_ = 0};
   }

   std::scoped_lock lock{rate_mutex_};

   auto it = buckets_.find(std::string{key});
   if (it == buckets_.end()) {
      if (buckets_.size() >= options_.max_rate_limit_clients_ && !buckets_.empty()) {
         EvictOldestBucketLocked();
      }

      it = buckets_.emplace(std::string{key}, Bucket{.tokens_ = capacity, .updated_ = now}).first;
   }

   auto&      bucket  = it->second;
   auto const elapsed = std::chrono::duration<double>(now - bucket.updated_).count();
   if (elapsed > 0.0) {
      bucket.tokens_  = std::min(capacity, bucket.tokens_ + elapsed * rate);
      bucket.updated_ = now;
   }

   if (bucket.tokens_ >= 1.0) {
      bucket.tokens_ -= 1.0;
      return {.allowed_ = true, .retry_after_s_ = 0};
   }

   auto const missing = 1.0 - bucket.tokens_;
   auto const seconds = std::max(1.0, missing / rate);
   return {.allowed_ = false, .retry_after_s_ = static_cast<std::uint32_t>(std::ceil(seconds))};
}

std::optional<HttpResponse>
SecurityPolicy::Guard(HttpRequest const& request, std::string_view peer, bool upgrade) {
   auto finalize = [](HttpResponse response) -> std::optional<HttpResponse> {
      return response;
   };

   auto const client = ClientKey(request, peer);

   if (IsBanned(client)) {
      banned_refusals_.fetch_add(1, std::memory_order_relaxed);
      auto response = HttpResponse::Text(Status::FORBIDDEN, "Forbidden");
      if (upgrade) {
         response.SetHeader("Connection", "close");
      }

      return finalize(std::move(response));
   }

   auto const client_rate = CheckRate(client);
   if (!client_rate.allowed_) {
      rate_limited_.fetch_add(1, std::memory_order_relaxed);
      auto response = HttpResponse::Text(Status::TOO_MANY_REQUESTS, "Too Many Requests");
      response.SetHeader(
        "Retry-After", std::to_string(std::max<std::uint32_t>(1, client_rate.retry_after_s_))
      );

      return finalize(std::move(response));
   }

   if (upgrade) {
      auto const upgrade_rate = CheckRate(client + "|upgrade");
      if (!upgrade_rate.allowed_) {
         rate_limited_.fetch_add(1, std::memory_order_relaxed);
         auto response = HttpResponse::Text(Status::TOO_MANY_REQUESTS, "Too Many Requests");

         response.SetHeader(
           "Retry-After", std::to_string(std::max<std::uint32_t>(1, upgrade_rate.retry_after_s_))
         );
         response.SetHeader("Connection", "close");

         return finalize(std::move(response));
      }
   }

   auto const authorization = Authorize(request, peer, upgrade);
   if (!authorization.allowed_) {
      auto response = HttpResponse::Text(authorization.status_, authorization.reason_);
      if (authorization.status_ == Status::UNAUTHORIZED) {
         response.SetHeader("WWW-Authenticate", R"(Bearer realm="jspronet")");
      }

      if (upgrade) {
         response.SetHeader("Connection", "close");
      }

      return finalize(std::move(response));
   }

   return std::nullopt;
}

void
SecurityPolicy::Filter(HttpRequest const& request, HttpResponse& response, std::string_view peer) {
   try {
      auto const request_id = RequestId(request);

      if (options_.issue_session_cookies_ && response.status_ == Status::OK) {
         auto const existing     = CookieValue(request, options_.session_cookie_name_);
         bool const valid_cookie = existing && ValidateSession(*existing);

         if (!valid_cookie) {
            bool const mint =
              options_.exposure_ == Exposure::LOCAL || SecretFromRequest(request, peer).has_value();

            if (mint) {
               response.SetHeader("Set-Cookie", SessionCookie(IssueSession()));
            }
         }
      }

      Harden(response, request_id, options_.no_store_);
   } catch (...) {
      Harden(response, {}, options_.no_store_);
   }
}

ServerConfig::RequestGuard
SecurityPolicy::MakeRequestGuard() {
   return [this](HttpRequest const& request, std::string_view peer, bool upgrade) {
      return Guard(request, peer, upgrade);
   };
}

ServerConfig::ResponseFilter
SecurityPolicy::MakeResponseFilter() {
   return [this](HttpRequest const& request, HttpResponse& response, std::string_view peer) {
      Filter(request, response, peer);
   };
}

}  // namespace transport
