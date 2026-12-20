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

#include <jspronet/server/Security.h>

#include <jspronet/core/SocketPlatform.h>

#ifdef _WIN32
#   include <ws2tcpip.h>
#   include <bcrypt.h>
#else
#   include <arpa/inet.h>
#   include <openssl/rand.h>
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <stdexcept>
#include <utility>

namespace transport {
namespace {

constexpr std::string_view CONTENT_SECURITY_POLICY =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; "
  "worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; "
  "form-action 'none'";

constexpr std::string_view PERMISSIONS_POLICY_VALUE =
  "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), "
  "payment=(), usb=()";

constexpr std::size_t MIN_SECRET_LENGTH   = 16;
constexpr std::size_t MAX_SESSIONS        = 4096;
constexpr std::size_t SESSION_ID_BYTES    = 32;
constexpr std::size_t SESSION_ID_HEX_SIZE = SESSION_ID_BYTES * 2;

bool
AsciiIEquals(std::string_view left, std::string_view right) noexcept {
   if (left.size() != right.size()) {
      return false;
   }

   for (std::size_t i = 0; i < left.size(); ++i) {
      auto const l = static_cast<unsigned char>(left[i]);
      auto const r = static_cast<unsigned char>(right[i]);
      if (std::tolower(l) != std::tolower(r)) {
         return false;
      }
   }

   return true;
}

std::string_view
Trim(std::string_view text) noexcept {
   while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())) != 0) {
      text.remove_prefix(1);
   }

   while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())) != 0) {
      text.remove_suffix(1);
   }

   return text;
}

std::optional<std::string>
PercentDecoded(std::string_view text) {
   auto const hex = [](char character) -> int {
      if (character >= '0' && character <= '9') {
         return character - '0';
      }

      if (character >= 'a' && character <= 'f') {
         return character - 'a' + 10;
      }

      if (character >= 'A' && character <= 'F') {
         return character - 'A' + 10;
      }

      return -1;
   };

   std::string decoded{};
   decoded.reserve(text.size());

   for (std::size_t i = 0; i < text.size(); ++i) {
      auto const character = text[i];
      if (character == '%' && i + 2 < text.size()) {
         auto const high = hex(text[i + 1]);
         auto const low  = hex(text[i + 2]);
         if (high >= 0 && low >= 0) {
            decoded.push_back(static_cast<char>((high << 4) | low));
            i += 2;
            continue;
         }
      }

      if (character == '+') {
         decoded.push_back(' ');
      } else {
         decoded.push_back(character);
      }
   }

   return decoded;
}

std::optional<std::string>
QueryValue(std::string_view target, std::string_view wanted) {
   auto const question = target.find('?');
   if (question == std::string_view::npos) {
      return std::nullopt;
   }

   auto query = target.substr(question + 1);
   if (auto const fragment = query.find('#'); fragment != std::string_view::npos) {
      query = query.substr(0, fragment);
   }

   while (!query.empty()) {
      auto const separator = query.find('&');
      auto const pair      = query.substr(0, separator);
      auto const equal     = pair.find('=');
      auto const key       = pair.substr(0, equal);

      if (auto const decoded = PercentDecoded(key); decoded && AsciiIEquals(*decoded, wanted)) {
         if (equal == std::string_view::npos) {
            return std::string{};
         }

         return PercentDecoded(pair.substr(equal + 1)).value_or(std::string{});
      }

      if (separator == std::string_view::npos) {
         break;
      }

      query.remove_prefix(separator + 1);
   }

   return std::nullopt;
}

std::optional<std::string>
CookieValue(HttpRequest const& request, std::string_view wanted) {
   for (auto const& [field, value] : request.headers_) {
      if (!AsciiIEquals(field, "Cookie")) {
         continue;
      }

      auto text = std::string_view{value};
      while (!text.empty()) {
         auto const separator = text.find(';');
         auto const part      = text.substr(0, separator);
         auto const equal     = part.find('=');

         if (equal != std::string_view::npos) {
            auto const key        = Trim(part.substr(0, equal));
            auto const value_part = Trim(part.substr(equal + 1));
            if (key == wanted) {
               return std::string{value_part};
            }
         }

         if (separator == std::string_view::npos) {
            break;
         }

         text.remove_prefix(separator + 1);
      }
   }

   return std::nullopt;
}

std::optional<std::string_view>
BearerToken(HttpRequest const& request) noexcept {
   auto const header = request.Get("Authorization");
   if (!header) {
      return std::nullopt;
   }

   constexpr std::string_view PREFIX{"Bearer "};
   if (header->size() <= PREFIX.size() || !AsciiIEquals(header->substr(0, PREFIX.size()), PREFIX)) {
      return std::nullopt;
   }

   return Trim(header->substr(PREFIX.size()));
}

bool
IsLoopbackBind(std::string_view address) noexcept {
   return address == "127.0.0.1" || address == "::1";
}

bool
IsLoopbackOrigin(std::string_view origin) noexcept {
   auto const scheme_end = origin.find("://");
   if (scheme_end == std::string_view::npos) {
      return false;
   }

   auto const scheme = origin.substr(0, scheme_end);
   if (!AsciiIEquals(scheme, "http") && !AsciiIEquals(scheme, "https")) {
      return false;
   }

   auto authority = origin.substr(scheme_end + 3);
   if (auto const slash = authority.find('/'); slash != std::string_view::npos) {
      authority = authority.substr(0, slash);
   }

   if (authority.empty()) {
      return false;
   }

   if (authority.front() == '[') {
      auto const close = authority.find(']');
      if (close == std::string_view::npos) {
         return false;
      }

      return AsciiIEquals(authority.substr(1, close - 1), "::1");
   }

   auto const colon = authority.find(':');
   auto const host  = colon == std::string_view::npos ? authority : authority.substr(0, colon);
   return AsciiIEquals(host, "localhost") || AsciiIEquals(host, "127.0.0.1");
}

bool
IsIpLiteral(std::string_view candidate) noexcept {
   if (candidate.empty() || candidate.size() > 64) {
      return false;
   }

   std::string const text{candidate};
   in_addr           v4{};
   if (inet_pton(AF_INET, text.c_str(), &v4) == 1) {
      return true;
   }

   in6_addr v6{};
   return inet_pton(AF_INET6, text.c_str(), &v6) == 1;
}

/** @brief Aggregate IPv6 clients to their /64 prefix; leave IPv4 addresses untouched. */
std::string
NormalizeClientAddress(std::string_view candidate) {
   std::string const text{candidate};
   in6_addr          v6{};
   if (text.find(':') == std::string::npos || inet_pton(AF_INET6, text.c_str(), &v6) != 1) {
      return text;
   }

   // IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is reported as the IPv4 address it carries.
   static constexpr std::array<std::uint8_t, 12> MAPPED_PREFIX{
     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
   };
   if (std::equal(MAPPED_PREFIX.begin(), MAPPED_PREFIX.end(), std::begin(v6.s6_addr))) {
      std::array<char, INET_ADDRSTRLEN> text4{};
      if (inet_ntop(AF_INET, &v6.s6_addr[12], text4.data(), text4.size()) != nullptr) {
         return text4.data();
      }
   }

   std::array<std::uint8_t, 16> masked{};
   std::copy_n(v6.s6_addr, 8, masked.begin());
   std::array<char, INET6_ADDRSTRLEN> text6{};
   if (inet_ntop(AF_INET6, masked.data(), text6.data(), text6.size()) == nullptr) {
      return text;
   }

   return std::string{text6.data()} + "/64";
}

std::string
JsonEscape(std::string_view text) {
   std::string escaped{};
   escaped.reserve(text.size() + 8);

   for (auto const character : text) {
      auto const c = static_cast<unsigned char>(character);
      switch (c) {
         case '"':
            escaped += "\\\"";
            break;
         case '\\':
            escaped += "\\\\";
            break;
         case '\n':
            escaped += "\\n";
            break;
         case '\r':
            escaped += "\\r";
            break;
         case '\t':
            escaped += "\\t";
            break;
         default:
            if (c < 0x20) {
               constexpr std::string_view HEX{"0123456789abcdef"};

               escaped += "\\u00";
               escaped.push_back(HEX[(c >> 4) & 0x0f]);
               escaped.push_back(HEX[c & 0x0f]);
            } else {
               escaped.push_back(character);
            }
            break;
      }
   }

   return escaped;
}

std::vector<std::string>
DeriveOrigins(std::vector<std::string> const& hosts, std::uint16_t port, bool tls) {
   std::vector<std::string> origins{};
   auto const               scheme = tls ? "https://" : "http://";

   for (auto const& host : hosts) {
      if (host.empty()) {
         continue;
      }

      auto authority = host;
      if (authority.find(':') != std::string::npos && authority.front() != '[') {
         authority = "[" + authority + "]";
      }

      auto origin = std::string{scheme} + authority;
      if (port != 0) {
         origin += ":" + std::to_string(port);
      }

      origins.emplace_back(std::move(origin));
   }

   return origins;
}

bool
ValidHeaderName(std::string_view name) noexcept {
   if (name.empty()) {
      return false;
   }

   return std::ranges::all_of(name, [](char character) {
      auto const c = static_cast<unsigned char>(character);
      return std::isalnum(c) != 0 || c == '-' || c == '_';
   });
}

bool
ValidTokenName(std::string_view name) noexcept {
   if (name.empty() || name.size() > 64) {
      return false;
   }

   return std::ranges::all_of(name, [](char character) {
      auto const c = static_cast<unsigned char>(character);
      return std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.';
   });
}

}  // namespace

std::string
HexEncode(std::span<std::uint8_t const> bytes) {
   constexpr std::string_view HEX{"0123456789abcdef"};

   std::string encoded{};
   encoded.resize(bytes.size() * 2);

   for (std::size_t i = 0; i < bytes.size(); ++i) {
      encoded[i * 2]     = HEX[(bytes[i] >> 4) & 0x0f];
      encoded[i * 2 + 1] = HEX[bytes[i] & 0x0f];
   }

   return encoded;
}

bool
ConstantTimeEquals(std::string_view left, std::string_view right) noexcept {
   auto const maximum = std::max(left.size(), right.size());
   auto       diff    = static_cast<unsigned int>(left.size() ^ right.size());

   for (std::size_t i = 0; i < maximum; ++i) {
      auto const l = i < left.size() ? static_cast<unsigned char>(left[i]) : 0u;
      auto const r = i < right.size() ? static_cast<unsigned char>(right[i]) : 0u;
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
   if (peer.family_ == 4) {
      std::array<char, INET_ADDRSTRLEN> text{};
      if (inet_ntop(AF_INET, peer.address_.data(), text.data(), text.size()) != nullptr) {
         return text.data();
      }

      return {};
   }

   if (peer.family_ == 6) {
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
     .header_bytes_      = 8 * 1024,
     .body_bytes_        = 64 * 1024,
     .trailer_bytes_     = 4 * 1024,
     .ws_message_bytes_  = 1024 * 1024,
     .ws_output_bytes_   = 1024 * 1024,
     .read_buffer_bytes_ = 8 * 1024,
   };

   return limits;
}

Timeouts
HardenedTimeouts() noexcept {
   Timeouts timeouts{
     .header_      = Duration{5'000},
     .body_        = Duration{10'000},
     .write_stall_ = Duration{10'000},
     .idle_        = Duration{30'000},
     .request_     = Duration{60'000},
   };

   return timeouts;
}

ConnectionPolicy
HardenedPolicy() noexcept {
   ConnectionPolicy policy{
     .max_connections_        = 256,
     .max_per_peer_           = 64,
     .accept_backoff_         = Duration{250},
     .accept_backoff_initial_ = Duration{5},
     .shed_with_503_          = true,
     .max_pending_refusals_   = 64,
     .keep_alive_             = true,
   };

   return policy;
}

RotatingLogSink::RotatingLogSink(
  std::string path,
  std::size_t max_bytes,
  std::size_t max_files
) noexcept(false)
   : path_{std::move(path)}
   , max_bytes_{max_bytes}
   , max_files_{max_files} {
   if (path_.empty()) {
      throw std::invalid_argument("RotatingLogSink requires a file path");
   }

   std::error_code error{};
   auto const      parent = std::filesystem::path{path_}.parent_path();
   if (!parent.empty()) {
      std::filesystem::create_directories(parent, error);
   }

   file_.open(path_, std::ios::app | std::ios::binary);
   healthy_ = file_.is_open();
   if (healthy_) {
      auto const existing = std::filesystem::file_size(path_, error);
      size_               = error ? 0 : static_cast<std::size_t>(existing);
   }
}

RotatingLogSink::~RotatingLogSink() {
   std::scoped_lock lock{mutex_};
   if (file_.is_open()) {
      file_.flush();
      file_.close();
   }
}

bool
RotatingLogSink::RotateLocked() noexcept {
   file_.flush();
   file_.close();

   std::error_code error{};
   if (max_files_ > 0) {
      auto const oldest = path_ + "." + std::to_string(max_files_);
      std::filesystem::remove(oldest, error);

      for (std::size_t index = max_files_; index > 1; --index) {
         auto const target = path_ + "." + std::to_string(index);
         auto const source = path_ + "." + std::to_string(index - 1);
         error.clear();
         std::filesystem::remove(target, error);
         if (std::filesystem::exists(source, error)) {
            std::filesystem::rename(source, target, error);
         }
      }

      error.clear();
      std::filesystem::remove(path_ + ".1", error);
      std::filesystem::rename(path_, path_ + ".1", error);
   } else {
      std::filesystem::remove(path_, error);
   }

   file_.open(path_, std::ios::app | std::ios::binary);
   size_ = 0;
   if (!file_.is_open()) {
      healthy_ = false;
      return false;
   }

   healthy_ = true;
   ++rotations_;
   return true;
}

void
RotatingLogSink::Write(std::string_view line) noexcept {
   std::scoped_lock lock{mutex_};
   if (!healthy_) {
      return;
   }

   auto const needed = line.size() + 1;
   if (max_bytes_ > 0 && size_ > 0 && size_ + needed > max_bytes_) {
      if (!RotateLocked()) {
         return;
      }
   }

   file_.write(line.data(), static_cast<std::streamsize>(line.size()));
   file_.put('\n');
   if (!file_.good()) {
      healthy_ = false;
      return;
   }

   size_ += needed;
   file_.flush();
}

void
RotatingLogSink::Flush() noexcept {
   std::scoped_lock lock{mutex_};
   if (file_.is_open()) {
      file_.flush();
   }
}

std::size_t
RotatingLogSink::Rotations() const noexcept {
   std::scoped_lock lock{mutex_};
   return rotations_;
}

bool
RotatingLogSink::Healthy() const noexcept {
   std::scoped_lock lock{mutex_};
   return healthy_;
}

InMemorySessionStore::InMemorySessionStore(std::size_t max_entries) noexcept
   : max_entries_{max_entries == 0 ? 1 : max_entries} {}

bool
InMemorySessionStore::Insert(std::string_view id, SessionRecord const& record) {
   std::scoped_lock lock{mutex_};
   return entries_.emplace(std::string{id}, record).second;
}

std::optional<SessionRecord>
InMemorySessionStore::Find(std::string_view id) const {
   std::scoped_lock lock{mutex_};
   auto const       it = entries_.find(std::string{id});
   if (it == entries_.end()) {
      return std::nullopt;
   }

   return it->second;
}

void
InMemorySessionStore::Update(std::string_view id, SessionRecord const& record) {
   std::scoped_lock lock{mutex_};
   entries_.insert_or_assign(std::string{id}, record);
}

void
InMemorySessionStore::Erase(std::string_view id) {
   std::scoped_lock lock{mutex_};
   entries_.erase(std::string{id});
}

void
InMemorySessionStore::Clear() {
   std::scoped_lock lock{mutex_};
   entries_.clear();
}

std::size_t
InMemorySessionStore::Count() const {
   std::scoped_lock lock{mutex_};
   return entries_.size();
}

void
InMemorySessionStore::PurgeExpired(std::int64_t now_ms, std::size_t max_entries) {
   std::scoped_lock lock{mutex_};
   for (auto it = entries_.begin(); it != entries_.end();) {
      if (it->second.expires_ms_ <= now_ms) {
         it = entries_.erase(it);
      } else {
         ++it;
      }
   }

   // Evict the sessions expiring soonest until the ceiling is met.
   while (entries_.size() > max_entries) {
      auto oldest = entries_.begin();
      for (auto candidate = std::next(entries_.begin()); candidate != entries_.end(); ++candidate) {
         if (candidate->second.expires_ms_ < oldest->second.expires_ms_) {
            oldest = candidate;
         }
      }

      entries_.erase(oldest);
   }
}

std::int64_t
SecurityPolicy::ToEpochMs(Clock::time_point point) const noexcept {
   auto const wall_now = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::system_clock::now().time_since_epoch()
   )
                           .count();
   auto const delta =
     std::chrono::duration_cast<std::chrono::milliseconds>(point - Clock::now()).count();
   return wall_now + delta;
}

SecurityPolicy::SecurityPolicy(
  SecurityOptions                options,
  std::shared_ptr<ISessionStore> session_store
) noexcept(false) {
   local_token_      = RandomTokenHex(32);
   explicit_origins_ = !options.allowed_origins_.empty();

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

   switch (options.exposure_) {
      case Exposure::LOCAL:
         if (options.bind_address_.empty()) {
            options.bind_address_ = "127.0.0.1";
         }

         if (!IsLoopbackBind(options.bind_address_)) {
            throw std::invalid_argument(
              "Local exposure must bind a loopback address (127.0.0.1 or ::1)"
            );
         }

         if (options.allowed_hosts_.empty()) {
            options.allowed_hosts_ = {"localhost", "127.0.0.1"};
         }

         break;

      case Exposure::REVERSE_PROXY:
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

         break;

      case Exposure::DIRECT:
         if (options.bind_address_.empty()) {
            options.bind_address_ = "0.0.0.0";
         }

         if (options.shared_secret_.size() < MIN_SECRET_LENGTH) {
            throw std::invalid_argument(
              "Direct exposure requires a shared_secret_ of at least "
              + std::to_string(MIN_SECRET_LENGTH) + " characters"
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
         break;
   }

   if (options.request_burst_ == 0) {
      options.request_burst_ = 1;
   }

   if (options.max_rate_limit_clients_ == 0) {
      options.max_rate_limit_clients_ = 1;
   }

   if (options.session_ttl_.count() <= 0) {
      options.session_ttl_ = std::chrono::seconds{12 * 60 * 60};
   }

   if (options.trusted_proxy_hops_ == 0) {
      options.trusted_proxy_hops_ = 1;
   }

   if (options.max_banned_clients_ == 0) {
      options.max_banned_clients_ = 1;
   }

   options_       = std::move(options);
   secret_        = options_.exposure_ == Exposure::LOCAL ? local_token_ : options_.shared_secret_;
   session_store_ = session_store ? std::move(session_store)
                                  : std::make_shared<InMemorySessionStore>(MAX_SESSIONS);

   if (!explicit_origins_) {
      switch (options_.exposure_) {
         case Exposure::LOCAL:
            allowed_origins_ = DeriveOrigins(options_.allowed_hosts_, options_.port_, false);
            break;

         case Exposure::REVERSE_PROXY:
            allowed_origins_ = DeriveOrigins(options_.allowed_hosts_, 0, true);
            for (auto& origin : DeriveOrigins(options_.allowed_hosts_, 0, false)) {
               allowed_origins_.emplace_back(std::move(origin));
            }
            break;

         case Exposure::DIRECT:
            allowed_origins_ = DeriveOrigins(options_.allowed_hosts_, options_.port_, true);
            break;
      }
   } else {
      allowed_origins_ = options_.allowed_origins_;
   }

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

std::optional<std::string>
SecurityPolicy::SecretFromRequest(HttpRequest const& request, std::string_view peer) const {
   // In REVERSE_PROXY the proxy-injected header only proves anything when it came from a trusted
   // proxy; a direct client reaching the loopback listener could otherwise set it itself.
   if (auto const header = request.Get(options_.secret_header_)) {
      bool const header_allowed =
        options_.exposure_ != Exposure::REVERSE_PROXY || IsTrustedProxy(peer);
      if (header_allowed && !header->empty() && CheckSecret(*header)) {
         return std::string{*header};
      }
   }

   if (auto const bearer = BearerToken(request)) {
      if (!bearer->empty() && CheckSecret(*bearer)) {
         return std::string{*bearer};
      }
   }

   if (auto const query = QueryValue(request.target_, options_.token_query_param_)) {
      if (!query->empty() && CheckSecret(*query)) {
         return *query;
      }
   }

   return std::nullopt;
}

bool
SecurityPolicy::HasValidSecret(HttpRequest const& request) const noexcept {
   try {
      if (auto const header = request.Get(options_.secret_header_)) {
         if (!header->empty() && CheckSecret(*header)) {
            return true;
         }
      }

      if (auto const bearer = BearerToken(request)) {
         if (!bearer->empty() && CheckSecret(*bearer)) {
            return true;
         }
      }

      if (auto const query = QueryValue(request.target_, options_.token_query_param_)) {
         if (!query->empty() && CheckSecret(*query)) {
            return true;
         }
      }

      return false;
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

std::string
SecurityPolicy::IssueSession() const noexcept(false) {
   auto const id     = RandomTokenHex(SESSION_ID_BYTES);
   auto const now    = Clock::now();
   auto const now_ms = ToEpochMs(now);
   auto const ttl_ms =
     std::chrono::duration_cast<std::chrono::milliseconds>(options_.session_ttl_).count();

   try {
      session_store_->PurgeExpired(now_ms, MAX_SESSIONS > 0 ? MAX_SESSIONS - 1 : 0);
   } catch (...) {
   }

   if (!session_store_->Insert(
         id, SessionRecord{.created_ms_ = now_ms, .expires_ms_ = now_ms + ttl_ms}
       )) {
      throw std::runtime_error("Session store refused a freshly generated session identifier");
   }

   return id;
}

bool
SecurityPolicy::ValidateSession(std::string_view id) const {
   return ValidateSession(id, Clock::now());
}

bool
SecurityPolicy::ValidateSession(std::string_view id, Clock::time_point now) const {
   if (id.size() != SESSION_ID_HEX_SIZE) {
      return false;
   }

   std::optional<SessionRecord> record{};
   try {
      record = session_store_->Find(id);
   } catch (...) {
      return false;
   }

   if (!record) {
      return false;
   }

   auto const now_ms = ToEpochMs(now);
   auto const ttl_ms =
     std::chrono::duration_cast<std::chrono::milliseconds>(options_.session_ttl_).count();
   auto const absolute_ms =
     std::chrono::duration_cast<std::chrono::milliseconds>(options_.session_absolute_ttl_).count();
   bool const expired = record->expires_ms_ <= now_ms
                        || (absolute_ms > 0 && record->created_ms_ + absolute_ms <= now_ms);
   if (expired) {
      try {
         session_store_->Erase(id);
      } catch (...) {
      }

      return false;
   }

   record->expires_ms_ = now_ms + ttl_ms;
   try {
      session_store_->Update(id, *record);
   } catch (...) {
      return false;
   }

   return true;
}

void
SecurityPolicy::RevokeSession(std::string_view id) noexcept {
   try {
      session_store_->Erase(id);
   } catch (...) {
   }
}

void
SecurityPolicy::RevokeAllSessions() noexcept {
   try {
      session_store_->Clear();
   } catch (...) {
   }
}

std::size_t
SecurityPolicy::SessionCount() const noexcept {
   try {
      return session_store_->Count();
   } catch (...) {
      return 0;
   }
}

bool
SecurityPolicy::OriginAllowed(HttpRequest const& request) const noexcept {
   auto const origin = request.Get("Origin");
   if (!origin || origin->empty()) {
      return options_.allow_originless_upgrades_;
   }

   try {
      if (std::ranges::any_of(allowed_origins_, [&origin](std::string const& allowed) {
             return AsciiIEquals(*origin, allowed);
          })) {
         return true;
      }

      // A loopback-only server is reachable only from this machine; accepting any loopback origin
      // keeps local dev servers on other ports working while refusing every web page hosted
      // elsewhere. An explicit origin list replaces the shortcut.
      return options_.exposure_ == Exposure::LOCAL && !explicit_origins_
             && IsLoopbackOrigin(*origin);
   } catch (...) {
      return false;
   }
}

SecurityPolicy::Authorization
SecurityPolicy::Authorize(
  HttpRequest const& request,
  std::string_view   peer,
  bool               upgrade
) const noexcept(false) {
   Authorization result{};

   bool const header_allowed =
     options_.exposure_ != Exposure::REVERSE_PROXY || IsTrustedProxy(peer);
   auto const header    = header_allowed ? request.Get(options_.secret_header_) : std::nullopt;
   bool const header_ok = header && !header->empty() && CheckSecret(*header);
   auto const bearer    = BearerToken(request);
   bool const bearer_ok = bearer && !bearer->empty() && CheckSecret(*bearer);
   auto const query     = QueryValue(request.target_, options_.token_query_param_);
   bool const query_ok  = query && !query->empty() && CheckSecret(*query);
   auto const cookie    = CookieValue(request, options_.session_cookie_name_);
   bool const cookie_ok = cookie && ValidateSession(*cookie);

   bool const any_credential_ok = header_ok || bearer_ok || query_ok || cookie_ok;
   bool const any_presented =
     header.has_value() || bearer.has_value() || query.has_value() || cookie.has_value();

   result.credential_presented_ = any_credential_ok;
   result.cookie_valid_         = cookie_ok;

   auto const origin     = request.Get("Origin");
   bool const has_origin = origin && !origin->empty();

   if (upgrade) {
      if (has_origin) {
         if (!OriginAllowed(request)) {
            origin_refusals_.fetch_add(1, std::memory_order_relaxed);
            result.allowed_ = false;
            result.status_  = Status::FORBIDDEN;
            result.reason_  = "Forbidden origin";
            return result;
         }
      } else if (!options_.allow_originless_upgrades_) {
         result.allowed_ = false;
         result.status_  = Status::FORBIDDEN;
         result.reason_  = "Origin required";
         return result;
      }
   }

   if (RequiresSecret()) {
      if (!any_credential_ok) {
         auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
         RecordAuthFailure(ClientKey(request, peer));
         result.allowed_ = false;
         result.status_  = Status::UNAUTHORIZED;
         result.reason_  = "Unauthorized";
         return result;
      }

      requests_allowed_.fetch_add(1, std::memory_order_relaxed);
      result.allowed_ = true;
      result.status_  = Status::OK;
      return result;
   }

   // Local profile: the shell is public on loopback so a browser can bootstrap a session cookie.
   // An upgrade needs a valid credential, except the originless non-browser client (simulator
   // panel, native tool) presenting no credential at all. A request that presents a wrong
   // credential is refused rather than silently treated as that client.
   if (upgrade && !any_credential_ok) {
      bool const originless_client =
        !has_origin && options_.allow_originless_upgrades_ && !any_presented;

      if (!originless_client) {
         auth_failures_total_.fetch_add(1, std::memory_order_relaxed);
         RecordAuthFailure(ClientKey(request, peer));
         result.allowed_ = false;
         result.status_  = Status::UNAUTHORIZED;
         result.reason_  = "Unauthorized";
         return result;
      }
   }

   requests_allowed_.fetch_add(1, std::memory_order_relaxed);
   result.allowed_ = true;
   result.status_  = Status::OK;
   return result;
}

std::string
SecurityPolicy::ForwardedClientKey(HttpRequest const& request, std::string_view peer) const {
   auto const forwarded = request.Get("X-Forwarded-For");
   if (!forwarded) {
      return peer.empty() ? std::string{"unknown"} : std::string{peer};
   }

   // Walk from the right: the entries appended by the nearest trusted proxies are the last ones.
   // A client-supplied prefix sits on the left and is ignored.
   std::vector<std::string_view> entries{};
   auto                          remaining = *forwarded;
   while (!remaining.empty()) {
      auto const comma = remaining.find(',');
      auto const entry = Trim(remaining.substr(0, comma));
      if (!entry.empty()) {
         entries.push_back(entry);
      }

      if (comma == std::string_view::npos) {
         break;
      }

      remaining.remove_prefix(comma + 1);
   }

   auto const hops =
     options_.trusted_proxy_hops_ == 0 ? std::size_t{1} : options_.trusted_proxy_hops_;
   if (entries.size() < hops) {
      return peer.empty() ? std::string{"proxy"} : std::string{peer};
   }

   auto const selected = entries[entries.size() - hops];
   if (!IsIpLiteral(selected)) {
      return peer.empty() ? std::string{"proxy"} : std::string{peer};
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
      if (buckets_.size() >= options_.max_rate_limit_clients_) {
         if (!buckets_.empty()) {
            auto oldest = buckets_.begin();
            for (auto candidate = std::next(buckets_.begin()); candidate != buckets_.end();
                 ++candidate) {
               if (candidate->second.updated_ < oldest->second.updated_) {
                  oldest = candidate;
               }
            }

            buckets_.erase(oldest);
         }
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

std::string
SecurityPolicy::RequestId(HttpRequest const& request) const noexcept(false) {
   if (auto const inbound = request.Get("X-Request-Id")) {
      bool const valid = !inbound->empty() && inbound->size() <= 64
                         && std::ranges::all_of(*inbound, [](char character) {
                               auto const c = static_cast<unsigned char>(character);
                               return std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.';
                            });

      if (valid) {
         return std::string{*inbound};
      }
   }

   return RandomTokenHex(16);
}

void
SecurityPolicy::Harden(HttpResponse& response, std::string_view request_id, bool no_store) const {
   response.SetHeader("X-Content-Type-Options", "nosniff");
   response.SetHeader("X-Frame-Options", "DENY");
   response.SetHeader("Referrer-Policy", "no-referrer");
   response.SetHeader(
     "Content-Security-Policy",
     options_.content_security_policy_.empty() ? std::string{CONTENT_SECURITY_POLICY}
                                               : options_.content_security_policy_
   );
   response.SetHeader("Permissions-Policy", std::string{PERMISSIONS_POLICY_VALUE});
   response.SetHeader("Cross-Origin-Opener-Policy", "same-origin");
   response.SetHeader("Cross-Origin-Resource-Policy", "same-origin");

   if (no_store) {
      response.SetHeader("Cache-Control", "no-store");
   }

   if (!request_id.empty()) {
      response.SetHeader("X-Request-Id", std::string{request_id});
   }

   if (IsTls() && !options_.strict_transport_security_.empty()) {
      response.SetHeader("Strict-Transport-Security", options_.strict_transport_security_);
   }
}

std::string
SecurityPolicy::SessionCookie(std::string_view session_id) const {
   std::string cookie = options_.session_cookie_name_ + "=" + std::string{session_id}
                        + "; Path=/; HttpOnly; SameSite=Strict; Max-Age="
                        + std::to_string(options_.session_ttl_.count());
   if (IsTls()) {
      cookie += "; Secure";
   }

   return cookie;
}

std::string_view
SecurityPolicy::ContentSecurityPolicy() noexcept {
   return CONTENT_SECURITY_POLICY;
}

std::string_view
SecurityPolicy::PermissionsPolicy() noexcept {
   return PERMISSIONS_POLICY_VALUE;
}

void
SecurityPolicy::SetAccessLogSink(std::function<void(std::string_view)> sink) {
   std::scoped_lock lock{log_mutex_};
   log_sink_ = std::move(sink);
}

void
SecurityPolicy::LogAccess(
  ExchangeResult const& result,
  HttpRequest const&    request,
  std::string_view      peer
) noexcept {
   if (!options_.log_access_) {
      return;
   }

   try {
      auto const now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::system_clock::now().time_since_epoch()
      )
                         .count();

      auto const method = request.method_ != Method::UNKNOWN
                            ? MethodName(request.method_)
                            : std::string_view{request.method_raw_};

      auto const effective_peer = !peer.empty() ? peer : std::string_view{result.peer_};

      std::string line =
        "{\"ts\":" + std::to_string(now) + R"(,"event":"http_access","method":")"
        + JsonEscape(method) + R"(","target":")" + JsonEscape(RedactTarget(request.target_))
        + R"(","status":)" + std::to_string(ToCode(result.status_))
        + ",\"bytes\":" + std::to_string(result.bytes_)
        + ",\"keep_alive\":" + (result.keep_alive_ ? "true" : "false") + R"(,"client":")"
        + JsonEscape(ClientKey(request, effective_peer)) + "\"}";

      std::scoped_lock lock{log_mutex_};
      if (log_sink_) {
         log_sink_(line);
      } else {
         std::fwrite(line.data(), 1, line.size(), stderr);
         std::fputc('\n', stderr);
      }
   } catch (...) {
   }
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
   static_cast<void>(peer);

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

   config.port_            = settled.port_;
   config.listen_address_  = settled.bind_address_;
   config.limits_          = HardenedLimits();
   config.timeouts_        = HardenedTimeouts();
   config.policy_          = HardenedPolicy();
   config.allowed_hosts_   = settled.allowed_hosts_;
   config.allowed_origins_ = policy->AllowedOrigins();

   // When the deployment promises that every upgrade carries an Origin, let the transport enforce
   // the list as well. Otherwise the policy enforces the same explicit list (plus the originless
   // client cases) before the handshake.
   config.require_same_origin_ = !settled.allow_originless_upgrades_;

#if JSPRONET_HAS_HTTP2
   // Cleartext HTTP/2 (h2c) belongs in front of the application, on the TLS-terminating proxy. Over
   // TLS, HTTP/2 is only reachable when ALPN negotiated `h2`; `DIRECT` keeps it enabled for that.
   config.http2_ = policy->IsTls();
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
