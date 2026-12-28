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

#include <jspronet/core/SocketPlatform.h>
#include <jspronet/server/Server.h>

#ifdef _WIN32
#   include <ws2tcpip.h>
#   include <bcrypt.h>
#else
#   include <arpa/inet.h>
#   include <openssl/rand.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace transport {

using detail::AsciiIEquals;
using detail::DeriveOrigins;
using detail::IsLoopbackBind;
using detail::MIN_SECRET_LENGTH;
using detail::PercentDecoded;
using detail::Trim;
using detail::ValidHeaderName;
using detail::ValidTokenName;

namespace {

constexpr std::size_t  HEX_CHARS_PER_BYTE = 2;
constexpr std::size_t  HEX_NIBBLE_BITS    = 4;
constexpr std::uint8_t HEX_NIBBLE_MASK    = 0x0f;
constexpr std::uint8_t IPV4_FAMILY        = 4;
constexpr std::uint8_t IPV6_FAMILY        = 6;
constexpr std::size_t  LOCAL_TOKEN_BYTES  = 32;

constexpr std::size_t HEADER_LIMIT_BYTES      = std::size_t{8} * security_defaults::KIB;
constexpr std::size_t BODY_LIMIT_BYTES        = std::size_t{64} * security_defaults::KIB;
constexpr std::size_t TRAILER_LIMIT_BYTES     = std::size_t{4} * security_defaults::KIB;
constexpr std::size_t MESSAGE_LIMIT_BYTES     = security_defaults::MIB;
constexpr std::size_t READ_BUFFER_LIMIT_BYTES = std::size_t{8} * security_defaults::KIB;

constexpr Duration HEADER_TIMEOUT{5'000};
constexpr Duration BODY_TIMEOUT{10'000};
constexpr Duration WRITE_STALL_TIMEOUT{10'000};
constexpr Duration IDLE_TIMEOUT{30'000};
constexpr Duration REQUEST_TIMEOUT{60'000};

constexpr std::size_t MAX_CONNECTIONS        = 256;
constexpr std::size_t MAX_CONNECTIONS_PEER   = 64;
constexpr Duration    ACCEPT_BACKOFF         = Duration{250};
constexpr Duration    ACCEPT_BACKOFF_INITIAL = Duration{5};
constexpr std::size_t MAX_PENDING_REFUSALS   = 64;

}  // namespace

std::string
HexEncode(std::span<std::uint8_t const> bytes) {
   constexpr std::string_view HEX{"0123456789abcdef"};

   std::string encoded{};
   encoded.resize(bytes.size() * HEX_CHARS_PER_BYTE);

   std::size_t index = 0;
   for (auto const byte : bytes) {
      auto const high = static_cast<std::size_t>(
        (byte >> HEX_NIBBLE_BITS) & static_cast<std::uint8_t>(HEX_NIBBLE_MASK)
      );
      auto const low = static_cast<std::size_t>(byte & HEX_NIBBLE_MASK);

      encoded.at(index * HEX_CHARS_PER_BYTE)     = HEX.at(high);
      encoded.at(index * HEX_CHARS_PER_BYTE + 1) = HEX.at(low);

      ++index;
   }

   return encoded;
}

bool
ConstantTimeEquals(std::string_view left, std::string_view right) noexcept {
   auto const maximum = std::max(left.size(), right.size());
   auto       diff    = static_cast<unsigned int>(left.size() ^ right.size());

   for (std::size_t i = 0; i < maximum; ++i) {
      auto const l = i < left.size() ? static_cast<unsigned char>(left.at(i)) : 0u;
      auto const r = i < right.size() ? static_cast<unsigned char>(right.at(i)) : 0u;
      diff |= static_cast<unsigned int>(l ^ r);
   }

   return diff == 0;
}

std::string
RandomTokenHex(std::size_t bytes) noexcept(false) {
   if (bytes == 0) {
      return {};
   }

   std::vector<unsigned char> buffer(bytes);

#ifdef _WIN32
   auto const status = BCryptGenRandom(
     nullptr, buffer.data(), static_cast<ULONG>(buffer.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG
   );

   if (status != 0) {
      throw std::runtime_error("BCryptGenRandom failed with status " + std::to_string(status));
   }
#else
   if (RAND_bytes(buffer.data(), static_cast<int>(buffer.size())) != 1) {
      throw std::runtime_error("RAND_bytes failed to produce random bytes");
   }
#endif

   return HexEncode(buffer);
}

std::string
FormatPeerAddress(PeerKey const& peer) {
   if (peer.family_ == IPV4_FAMILY) {
      std::array<char, INET_ADDRSTRLEN> text{};
      if (inet_ntop(AF_INET, peer.address_.data(), text.data(), text.size()) != nullptr) {
         return text.data();
      }

      return {};
   }

   if (peer.family_ == IPV6_FAMILY) {
      std::array<char, INET6_ADDRSTRLEN> text{};
      if (inet_ntop(AF_INET6, peer.address_.data(), text.data(), text.size()) == nullptr) {
         return {};
      }

      auto formatted = std::string{text.data()};
      if (peer.scope_id_ != 0) {
         formatted += "%" + std::to_string(peer.scope_id_);
      }

      return formatted;
   }

   return {};
}

std::string
RedactTarget(std::string_view target) {
   auto const question = target.find('?');
   if (question == std::string_view::npos) {
      return std::string{target};
   }

   std::string result{target.substr(0, question + 1)};
   auto        query = target.substr(question + 1);
   bool        first = true;

   while (!query.empty()) {
      auto const separator = query.find('&');
      auto const pair      = query.substr(0, separator);
      auto const equal     = pair.find('=');

      if (!first) {
         result.push_back('&');
      }
      first = false;

      if (equal == std::string_view::npos) {
         result += pair;
      } else {
         auto const key = pair.substr(0, equal);
         result += key;
         result.push_back('=');

         if (AsciiIEquals(PercentDecoded(key).value_or(std::string{}), "token")) {
            result += "[redacted]";
         } else {
            result += pair.substr(equal + 1);
         }
      }

      if (separator == std::string_view::npos) {
         break;
      }

      query.remove_prefix(separator + 1);
   }

   return result;
}

std::string_view
ExposureName(Exposure exposure) noexcept {
   switch (exposure) {
      case Exposure::LOCAL:
         return "local";
      case Exposure::LAN:
         return "lan";
      case Exposure::REVERSE_PROXY:
         return "proxy";
      case Exposure::DIRECT:
         return "direct";
   }

   return "local";
}

std::optional<Exposure>
ParseExposure(std::string_view name) noexcept {
   auto const trimmed = Trim(name);
   if (trimmed.empty() || AsciiIEquals(trimmed, "local")) {
      return Exposure::LOCAL;
   }

   if (AsciiIEquals(trimmed, "lan") || AsciiIEquals(trimmed, "local-network")) {
      return Exposure::LAN;
   }

   if (
     AsciiIEquals(trimmed, "proxy") || AsciiIEquals(trimmed, "reverse-proxy")
     || AsciiIEquals(trimmed, "reverseproxy")
   ) {
      return Exposure::REVERSE_PROXY;
   }

   if (AsciiIEquals(trimmed, "direct")) {
      return Exposure::DIRECT;
   }

   return std::nullopt;
}

Limits
HardenedLimits() noexcept {
   Limits limits{
     .header_bytes_      = HEADER_LIMIT_BYTES,
     .body_bytes_        = BODY_LIMIT_BYTES,
     .trailer_bytes_     = TRAILER_LIMIT_BYTES,
     .ws_message_bytes_  = MESSAGE_LIMIT_BYTES,
     .ws_output_bytes_   = MESSAGE_LIMIT_BYTES,
     .read_buffer_bytes_ = READ_BUFFER_LIMIT_BYTES,
   };

   return limits;
}

Timeouts
HardenedTimeouts() noexcept {
   Timeouts timeouts{
     .header_      = HEADER_TIMEOUT,
     .body_        = BODY_TIMEOUT,
     .write_stall_ = WRITE_STALL_TIMEOUT,
     .idle_        = IDLE_TIMEOUT,
     .request_     = REQUEST_TIMEOUT,
   };

   return timeouts;
}

ConnectionPolicy
HardenedPolicy() noexcept {
   ConnectionPolicy policy{
     .max_connections_        = MAX_CONNECTIONS,
     .max_per_peer_           = MAX_CONNECTIONS_PEER,
     .accept_backoff_         = ACCEPT_BACKOFF,
     .accept_backoff_initial_ = ACCEPT_BACKOFF_INITIAL,
     .shed_with_503_          = true,
     .max_pending_refusals_   = MAX_PENDING_REFUSALS,
     .keep_alive_             = true,
   };

   return policy;
}

namespace {

void
ValidateOptionNames(SecurityOptions const& options) {
   if (!ValidHeaderName(options.secret_header_)) {
      throw std::invalid_argument("SecurityOptions::secret_header_ is not a valid header name");
   }

   if (!ValidTokenName(options.token_query_param_)) {
      throw std::invalid_argument("SecurityOptions::token_query_param_ is not a valid query name");
   }

   if (!ValidTokenName(options.session_cookie_name_)) {
      throw std::invalid_argument(
        "SecurityOptions::session_cookie_name_ is not a valid cookie name"
      );
   }
}

void
PrepareLocalOptions(SecurityOptions& options) {
   if (options.bind_address_.empty()) {
      options.bind_address_ = "127.0.0.1";
   }

   if (!IsLoopbackBind(options.bind_address_)) {
      throw std::invalid_argument("Local exposure must bind a loopback address (127.0.0.1 or ::1)");
   }

   if (options.allowed_hosts_.empty()) {
      options.allowed_hosts_ = {"localhost", "127.0.0.1"};
   }
}

void
PrepareLanOptions(SecurityOptions& options) {
   if (options.bind_address_.empty()) {
      options.bind_address_ = "0.0.0.0";
   }

   // LAN is intentionally reachable from other devices, but never only on a loopback address: a
   // misconfigured loopback bind would silently defeat the profile's purpose.
   if (IsLoopbackBind(options.bind_address_)) {
      throw std::invalid_argument(
        "LAN exposure must bind a non-loopback address (0.0.0.0 or an interface address)"
      );
   }

   if (options.allowed_hosts_.empty()) {
      options.allowed_hosts_ = LocalAllowedHosts();
   }

   // Forwarded headers are only meaningful behind a trusted proxy.
   options.trusted_proxies_.clear();
}

void
PrepareProxyOptions(SecurityOptions& options) {
   if (options.bind_address_.empty()) {
      options.bind_address_ = "127.0.0.1";
   }

   if (!IsLoopbackBind(options.bind_address_)) {
      throw std::invalid_argument(
        "ReverseProxy exposure must bind a loopback address behind the proxy"
      );
   }

   if (options.shared_secret_.size() < MIN_SECRET_LENGTH) {
      throw std::invalid_argument(
        "ReverseProxy exposure requires a shared_secret_ of at least "
        + std::to_string(MIN_SECRET_LENGTH) + " characters"
      );
   }

   if (options.allowed_hosts_.empty()) {
      throw std::invalid_argument(
        "ReverseProxy exposure requires allowed_hosts_ (the public authorities of the proxy)"
      );
   }

   if (options.trusted_proxies_.empty()) {
      options.trusted_proxies_ = {"127.0.0.1", "::1"};
   }
}

void
PrepareDirectOptions(SecurityOptions& options) {
   if (options.bind_address_.empty()) {
      options.bind_address_ = "0.0.0.0";
   }

   if (options.shared_secret_.size() < MIN_SECRET_LENGTH) {
      throw std::invalid_argument(
        "Direct exposure requires a shared_secret_ of at least " + std::to_string(MIN_SECRET_LENGTH)
        + " characters"
      );
   }

   if (options.allowed_hosts_.empty()) {
      throw std::invalid_argument(
        "Direct exposure requires allowed_hosts_ (the authorities this server answers to)"
      );
   }

   if (!options.tls_ || !options.tls_->Secured()) {
      throw std::invalid_argument(
        "Direct exposure requires a secured TLS engine in SecurityOptions::tls_; cleartext "
        "direct exposure is refused"
      );
   }

   // Forwarded headers are never trusted without a proxy in front.
   options.trusted_proxies_.clear();
}

void
PrepareExposureOptions(SecurityOptions& options) {
   switch (options.exposure_) {
      case Exposure::LOCAL:
         PrepareLocalOptions(options);
         break;

      case Exposure::LAN:
         PrepareLanOptions(options);
         break;

      case Exposure::REVERSE_PROXY:
         PrepareProxyOptions(options);
         break;

      case Exposure::DIRECT:
         PrepareDirectOptions(options);
         break;
   }
}

void
ClampNumericOptions(SecurityOptions& options) {
   if (options.request_burst_ == 0) {
      options.request_burst_ = 1;
   }

   if (options.max_rate_limit_clients_ == 0) {
      options.max_rate_limit_clients_ = 1;
   }

   if (options.session_ttl_.count() <= 0) {
      options.session_ttl_ = security_defaults::SESSION_TTL;
   }

   if (options.trusted_proxy_hops_ == 0) {
      options.trusted_proxy_hops_ = 1;
   }

   if (options.max_banned_clients_ == 0) {
      options.max_banned_clients_ = 1;
   }
}

std::vector<std::string>
ResolveAllowedOrigins(SecurityOptions const& options, bool explicit_origins) {
   if (explicit_origins) {
      return options.allowed_origins_;
   }

   switch (options.exposure_) {
      case Exposure::LOCAL:
         return DeriveOrigins(options.allowed_hosts_, options.port_, false);
      case Exposure::LAN:
         // Same-origin browser requests are matched against the request authority at runtime, so
         // deriving an origins list from every allowed host would additionally accept those
         // unrelated origins from any peer. Only explicitly allowed origins are accepted globally.
         return {};
      case Exposure::REVERSE_PROXY: {
         auto origins = DeriveOrigins(options.allowed_hosts_, 0, true);
         for (auto& origin : DeriveOrigins(options.allowed_hosts_, 0, false)) {
            origins.emplace_back(std::move(origin));
         }
         return origins;
      }
      case Exposure::DIRECT:
         return DeriveOrigins(options.allowed_hosts_, options.port_, true);
   }

   return {};
}

SecurityOptions
NormalizeOptions(SecurityOptions options) {
   ValidateOptionNames(options);
   PrepareExposureOptions(options);
   ClampNumericOptions(options);
   return options;
}

}  // namespace

SecurityPolicy::SecurityPolicy(
  SecurityOptions                options,
  std::shared_ptr<ISessionStore> session_store
)
   : options_{NormalizeOptions(std::move(options))}
   , local_token_{RandomTokenHex(LOCAL_TOKEN_BYTES)}
   , secret_{options_.exposure_ == Exposure::LOCAL ? local_token_ : options_.shared_secret_}
   , explicit_origins_{!options_.allowed_origins_.empty()}
   , allowed_origins_{ResolveAllowedOrigins(options_, explicit_origins_)}
   , session_store_{
       session_store ? std::move(session_store)
                     : std::make_shared<InMemorySessionStore>(detail::MAX_SESSIONS)
     } {
   if (options_.log_access_ && !options_.log_file_.empty()) {
      file_sink_ = std::make_shared<RotatingLogSink>(
        options_.log_file_, options_.log_max_bytes_, options_.log_max_files_
      );
      auto const       sink = file_sink_;
      std::scoped_lock lock{log_mutex_};
      log_sink_ = [sink](std::string_view line) {
         sink->Write(line);
      };
   }
}

std::shared_ptr<SecurityPolicy>
Secure(
  ServerConfig&                  config,
  SecurityOptions                options,
  std::shared_ptr<ISessionStore> session_store
) noexcept(false) {
   auto policy = std::make_shared<SecurityPolicy>(std::move(options), std::move(session_store));

   auto const& settled = policy->Options();
   if (settled.tls_) {
      config.tls_ = settled.tls_;
   }

   if (settled.exposure_ == Exposure::DIRECT && (!config.tls_ || !config.tls_->Secured())) {
      throw std::invalid_argument(
        "Direct exposure requires a secured TLS engine (SecurityOptions::tls_ or "
        "ServerConfig::tls_)"
      );
   }

   config.port_           = settled.port_;
   config.listen_address_ = settled.bind_address_;

   if (settled.exposure_ == Exposure::LAN) {
      // A trusted local network is not an internet-facing endpoint: keep the regular transport
      // budgets, which allow larger transfers and tolerate slower local devices than the hardened
      // presets intended for public listeners.
      config.limits_   = Limits::Default();
      config.timeouts_ = Timeouts::Default();
      config.policy_   = ConnectionPolicy::Default();
   } else {
      config.limits_   = HardenedLimits();
      config.timeouts_ = HardenedTimeouts();
      config.policy_   = HardenedPolicy();
   }

   config.allowed_hosts_   = settled.allowed_hosts_;
   config.allowed_origins_ = policy->AllowedOrigins();

   // When the deployment promises that every upgrade carries an Origin, let the transport enforce
   // the list as well. Otherwise the policy enforces the same explicit list (plus the originless
   // client cases) before the handshake. LAN always delegates to the policy: its same-origin check
   // depends on the request Host and on the bound port, which are not fixed when `Secure` runs.
   config.require_same_origin_ =
     (settled.exposure_ != Exposure::LAN) && !settled.allow_originless_upgrades_;

#if JSPRONET_HAS_HTTP2
   // Cleartext HTTP/2 (h2c) belongs in front of the application, on the TLS-terminating proxy.
   // `DIRECT` serves HTTP/2 over TLS through ALPN `h2` (offered by the TLS engine), which does not
   // depend on the cleartext preface sniffing controlled by `http2_`.
   config.http2_ = false;
#endif

   auto const shared = policy;
   config.request_guard_ =
     [shared](HttpRequest const& request, std::string_view peer, bool upgrade) {
        return shared->Guard(request, peer, upgrade);
     };

   config.response_filter_ =
     [shared](HttpRequest const& request, HttpResponse& response, std::string_view peer) {
        shared->Filter(request, response, peer);
     };

   config.access_log_ = [shared](ExchangeResult const& result, HttpRequest const& request) {
      shared->LogAccess(result, request, result.peer_);
   };

   return policy;
}

}  // namespace transport
