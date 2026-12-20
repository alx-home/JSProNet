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

#include <chrono>
#include <string>
#include <utility>

namespace transport {

using detail::AsciiIEquals;
using detail::BearerToken;
using detail::CookieValue;
using detail::IgnoreException;
using detail::MIN_SECRET_LENGTH;
using detail::QueryValue;

bool
SecurityPolicy::CheckSecret(std::string_view candidate) const noexcept {
   if (candidate.empty()) {
      return false;
   }

   try {
      std::scoped_lock lock{secret_mutex_};
      bool             matched = !secret_.empty() && ConstantTimeEquals(candidate, secret_);
      for (auto const& previous : previous_secrets_) {
         matched = (!previous.empty() && ConstantTimeEquals(candidate, previous)) || matched;
      }

      return matched;
   } catch (...) {
      return false;
   }
}

void
SecurityPolicy::RotateSecret(std::string newSecret) noexcept(false) {
   if (newSecret.size() < MIN_SECRET_LENGTH) {
      throw std::invalid_argument(
        "SecurityPolicy::RotateSecret requires at least " + std::to_string(MIN_SECRET_LENGTH)
        + " characters"
      );
   }

   std::scoped_lock lock{secret_mutex_};
   if (!secret_.empty()) {
      if (previous_secrets_.size() >= 1) {
         previous_secrets_.erase(previous_secrets_.begin());
      }

      previous_secrets_.push_back(secret_);
   }

   secret_ = std::move(newSecret);
   secrets_rotated_.fetch_add(1, std::memory_order_relaxed);
}

std::size_t
SecurityPolicy::ActiveSecretCount() const noexcept {
   std::scoped_lock lock{secret_mutex_};
   return 1 + previous_secrets_.size();
}

bool
SecurityPolicy::IsTrustedProxy(std::string_view peer) const noexcept {
   if (peer.empty() || options_.trusted_proxies_.empty()) {
      return false;
   }

   return std::ranges::any_of(options_.trusted_proxies_, [peer](std::string const& candidate) {
      return AsciiIEquals(candidate, peer);
   });
}

bool
SecurityPolicy::HeaderCredentialAllowed(
  std::string_view peer,
  bool             require_trusted_proxy
) const noexcept {
   return !require_trusted_proxy || options_.exposure_ != Exposure::REVERSE_PROXY
          || IsTrustedProxy(peer);
}

bool
SecurityPolicy::CredentialMatches(std::optional<std::string_view> const& candidate) const noexcept {
   return candidate && !candidate->empty() && CheckSecret(*candidate);
}

bool
SecurityPolicy::HeaderMatches(HttpRequest const& request, std::string_view peer) const noexcept {
   return HeaderCredentialAllowed(peer, true)
          && CredentialMatches(request.Get(options_.secret_header_));
}

bool
SecurityPolicy::BearerMatches(HttpRequest const& request) const noexcept {
   return CredentialMatches(BearerToken(request));
}

bool
SecurityPolicy::QueryMatches(HttpRequest const& request) const {
   auto const query = QueryValue(request.target_, options_.token_query_param_);
   return query && !query->empty() && CheckSecret(*query);
}

bool
SecurityPolicy::CookieMatches(HttpRequest const& request) const {
   auto const cookie = CookieValue(request, options_.session_cookie_name_);
   return cookie && ValidateSession(*cookie);
}

bool
SecurityPolicy::AnyCredentialPresented(HttpRequest const& request) const {
   return request.Get(options_.secret_header_).has_value() || BearerToken(request).has_value()
          || QueryValue(request.target_, options_.token_query_param_).has_value()
          || CookieValue(request, options_.session_cookie_name_).has_value();
}

std::optional<std::string>
SecurityPolicy::ValidCredential(
  HttpRequest const& request,
  std::string_view   peer,
  bool               require_trusted_proxy
) const {
   auto const header = request.Get(options_.secret_header_);
   if (
     HeaderCredentialAllowed(peer, require_trusted_proxy) && CredentialMatches(header)
     && header.has_value()
   ) {
      return std::string{header.value()};
   }

   auto const bearer = BearerToken(request);
   if (CredentialMatches(bearer) && bearer.has_value()) {
      return std::string{bearer.value()};
   }

   auto const query = QueryValue(request.target_, options_.token_query_param_);
   if (query.has_value() && !query.value().empty() && CheckSecret(query.value())) {
      return query;
   }

   return std::nullopt;
}

std::optional<std::string>
SecurityPolicy::SecretFromRequest(HttpRequest const& request, std::string_view peer) const {
   return ValidCredential(request, peer, true);
}

bool
SecurityPolicy::HasValidSecret(HttpRequest const& request) const noexcept {
   try {
      return ValidCredential(request, {}, false).has_value();
   } catch (...) {
      return false;
   }
}

void
SecurityPolicy::Ban(std::string_view client, std::chrono::seconds duration) {
   if (client.empty() || duration.count() <= 0) {
      return;
   }

   auto const       now = Clock::now();
   std::scoped_lock lock{ban_mutex_};
   PurgeExpiredBans(now);

   if (bans_.size() >= options_.max_banned_clients_ && !bans_.contains(std::string{client})) {
      auto oldest = bans_.begin();

      for (auto it = std::next(bans_.begin()); it != bans_.end(); ++it) {
         if (it->second < oldest->second) {
            oldest = it;
         }
      }

      if (oldest != bans_.end()) {
         bans_.erase(oldest);
      }
   }

   bans_.insert_or_assign(std::string{client}, now + duration);
   auth_failures_.erase(std::string{client});
}

void
SecurityPolicy::Unban(std::string_view client) noexcept {
   try {
      std::scoped_lock lock{ban_mutex_};

      bans_.erase(std::string{client});
      auth_failures_.erase(std::string{client});
   } catch (...) {
      IgnoreException();
   }
}

bool
SecurityPolicy::IsBanned(std::string_view client) const {
   return IsBanned(client, Clock::now());
}

bool
SecurityPolicy::IsBanned(std::string_view client, Clock::time_point now) const {
   std::scoped_lock lock{ban_mutex_};
   auto const       it = bans_.find(std::string{client});
   if (it == bans_.end()) {
      return false;
   }

   if (it->second <= now) {
      bans_.erase(it);
      return false;
   }

   return true;
}

std::size_t
SecurityPolicy::BannedCount() const noexcept {
   try {
      std::scoped_lock lock{ban_mutex_};
      return bans_.size();
   } catch (...) {
      return 0;
   }
}

void
SecurityPolicy::PurgeExpiredBans(Clock::time_point now) const noexcept {
   for (auto it = bans_.begin(); it != bans_.end();) {
      if (it->second <= now) {
         it = bans_.erase(it);
      } else {
         ++it;
      }
   }

   for (auto it = auth_failures_.begin(); it != auth_failures_.end();) {
      if (it->second.window_start_ + options_.auto_ban_window_ <= now) {
         it = auth_failures_.erase(it);
      } else {
         ++it;
      }
   }
}

void
SecurityPolicy::RecordAuthFailure(std::string_view client) const noexcept {
   auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
   if (options_.auto_ban_threshold_ == 0 || client.empty()) {
      return;
   }

   try {
      auto const       now = Clock::now();
      std::scoped_lock lock{ban_mutex_};
      PurgeExpiredBans(now);

      auto& window = auth_failures_[std::string{client}];
      if (window.count_ == 0) {
         window.window_start_ = now;
      }

      ++window.count_;
      if (window.count_ >= options_.auto_ban_threshold_) {
         // Bans are written directly: `Ban()` takes the same mutex.
         bans_.insert_or_assign(std::string{client}, now + options_.auto_ban_duration_);
         auth_failures_.erase(std::string{client});
      }
   } catch (...) {
      IgnoreException();
   }
}

SecurityPolicy::Stats
SecurityPolicy::GetStats() const noexcept {
   Stats stats{};
   stats.requests_allowed_ = requests_allowed_.load(std::memory_order_relaxed);
   stats.auth_failures_    = auth_failures_total_.load(std::memory_order_relaxed);
   stats.origin_refusals_  = origin_refusals_.load(std::memory_order_relaxed);
   stats.rate_limited_     = rate_limited_.load(std::memory_order_relaxed);
   stats.banned_refusals_  = banned_refusals_.load(std::memory_order_relaxed);
   stats.secrets_rotated_  = secrets_rotated_.load(std::memory_order_relaxed);
   stats.active_sessions_  = SessionCount();
   stats.banned_clients_   = BannedCount();
   return stats;
}

}  // namespace transport
