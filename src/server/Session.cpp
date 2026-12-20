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

#include <jspronet/server/Session.h>

#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <span>
#include <vector>

#ifdef _WIN32
#   include <windows.h>
#   include <bcrypt.h>
#else
#   include <climits>
#   include <openssl/rand.h>
#endif

namespace transport {
namespace {

constexpr std::size_t ID_BYTES = 32;

void
FillRandom(std::uint8_t* data, std::size_t size) {
#ifdef _WIN32
   auto const status =
     BCryptGenRandom(nullptr, data, static_cast<ULONG>(size), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
   if (status < 0) {
      throw std::runtime_error("Session identifier generation failed");
   }
#else
   if (size > static_cast<std::size_t>(INT_MAX) || RAND_bytes(data, static_cast<int>(size)) != 1) {
      throw std::runtime_error("Session identifier generation failed");
   }
#endif
}

std::string
Base64Url(std::uint8_t const* bytes, std::size_t size) {
   static constexpr std::string_view ALPHABET =
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
   constexpr std::size_t   SEED_BYTES            = 3;
   constexpr unsigned      SEXTET_BITS           = 6;
   constexpr std::uint32_t SEXTET_MASK           = 63;
   constexpr unsigned      SHIFT_FIRST           = 18;
   constexpr unsigned      SHIFT_SECOND          = 12;
   constexpr unsigned      SHIFT_THIRD           = 6;
   constexpr unsigned      SHIFT_FOURTH          = 8;
   constexpr unsigned      SHIFT_THIRD_SOURCE    = 16;
   constexpr std::uint32_t OUTPUT_BYTES_PER_SEED = 4;

   std::span<std::uint8_t const> const input{bytes, size};
   std::string                         result{};
   result.reserve(((size + SEED_BYTES - 1) / SEED_BYTES) * OUTPUT_BYTES_PER_SEED);

   for (std::size_t i = 0; i < size; i += SEED_BYTES) {
      auto const          remaining = size - i;
      auto const          at        = input.begin() + static_cast<std::ptrdiff_t>(i);
      auto const          first     = static_cast<std::uint32_t>(*at);
      auto const          second    = remaining > 1 ? static_cast<std::uint32_t>(*(at + 1)) : 0U;
      auto const          third     = remaining > 2 ? static_cast<std::uint32_t>(*(at + 2)) : 0U;
      std::uint32_t const value = (first << SHIFT_THIRD_SOURCE) | (second << SHIFT_FOURTH) | third;
      result.push_back(ALPHABET.at((value >> SHIFT_FIRST) & SEXTET_MASK));
      result.push_back(ALPHABET.at((value >> SHIFT_SECOND) & SEXTET_MASK));

      if (remaining > 1) {
         result.push_back(ALPHABET.at((value >> SHIFT_THIRD) & SEXTET_MASK));
      }

      if (remaining > 2) {
         result.push_back(ALPHABET.at(value & SEXTET_MASK));
      }
   }

   return result;
}

std::string
GenerateId() {
   std::vector<std::uint8_t> bytes(ID_BYTES);
   FillRandom(bytes.data(), bytes.size());
   return Base64Url(bytes.data(), bytes.size());
}

}  // namespace

/**
 * @brief Derived helper that exposes the private `Session` constructor to `std::make_shared`.
 *
 * The enabler idiom keeps construction inside a smart pointer: `std::make_shared<SessionEnabler>`
 * allocates the object and its control block together, and the result converts to
 * `std::shared_ptr<Session>` without ever naming `new`.
 */
class SessionEnabler : public Session {
public:
   SessionEnabler(std::string id, std::map<std::string, std::string, std::less<>> values)
      : Session(std::move(id), std::move(values)) {}
};

Session::Session(std::string id, std::map<std::string, std::string, std::less<>> values)
   : id_{std::move(id)}
   , values_{std::move(values)} {}

void
Session::Set(std::string key, std::string value) {
   values_.insert_or_assign(std::move(key), std::move(value));
}

std::optional<std::string_view>
Session::Get(std::string_view key) const noexcept {
   auto const it = values_.find(key);
   if (it == values_.end()) {
      return std::nullopt;
   }

   return std::string_view{it->second};
}

bool
Session::Erase(std::string_view key) {
   auto const it = values_.find(key);
   if (it == values_.end()) {
      return false;
   }

   values_.erase(it);
   return true;
}

void
Session::Clear() noexcept {
   values_.clear();
}

SessionStore::SessionStore(SessionConfig config)
   : config_{std::move(config)} {}

Cookie
SessionStore::MakeCookie(std::string value, std::optional<std::int64_t> max_age) const {
   Cookie cookie{};
   cookie.name_      = config_.cookie_name_;
   cookie.value_     = std::move(value);
   cookie.path_      = config_.cookie_path_;
   cookie.max_age_   = max_age;
   cookie.secure_    = config_.cookie_secure_;
   cookie.http_only_ = true;
   cookie.same_site_ = config_.same_site_;
   return cookie;
}

std::string
SessionStore::NewIdLocked() const {
   for (;;) {
      auto id = GenerateId();
      if (!entries_.contains(id)) {
         return id;
      }
   }
}

void
SessionStore::PurgeLocked(std::chrono::steady_clock::time_point now) {
   for (auto it = entries_.begin(); it != entries_.end();) {
      if (it->second.expires_ <= now) {
         it = entries_.erase(it);
      } else {
         ++it;
      }
   }
}

std::shared_ptr<Session>
SessionStore::Open(std::string_view cookie_header, HttpResponse& response) {
   auto const ttl = config_.ttl_ > Duration::zero()
                      ? config_.ttl_
                      : Duration{std::chrono::milliseconds{3'600'000}};
   auto const now = std::chrono::steady_clock::now();

   std::scoped_lock lock{mutex_};
   PurgeLocked(now);

   if (auto const id = FindCookie(cookie_header, config_.cookie_name_)) {
      auto const it = entries_.find(*id);
      if (it != entries_.end()) {
         it->second.expires_ = now + ttl;
         return std::make_shared<SessionEnabler>(it->first, it->second.values_);
      }
   }

   if (entries_.size() >= config_.max_sessions_ && !entries_.empty()) {
      auto oldest = entries_.begin();
      for (auto it = entries_.begin(); it != entries_.end(); ++it) {
         if (it->second.expires_ < oldest->second.expires_) {
            oldest = it;
         }
      }
      entries_.erase(oldest);
   }

   auto id = NewIdLocked();
   entries_.emplace(id, Entry{now + ttl});
   auto const seconds = std::chrono::duration_cast<std::chrono::seconds>(ttl).count();
   response.AddCookie(MakeCookie(id, static_cast<std::int64_t>(seconds)));
   return std::make_shared<SessionEnabler>(id, std::map<std::string, std::string, std::less<>>{});
}

void
SessionStore::Save(Session const& session) {
   auto const ttl = config_.ttl_ > Duration::zero()
                      ? config_.ttl_
                      : Duration{std::chrono::milliseconds{3'600'000}};
   auto const now = std::chrono::steady_clock::now();

   std::scoped_lock lock{mutex_};
   auto const       it = entries_.find(session.Id());
   if (it == entries_.end()) {
      return;
   }

   it->second.values_  = session.Values();
   it->second.expires_ = now + ttl;
}

void
SessionStore::Destroy(std::string_view cookie_header, HttpResponse& response) {
   if (auto const id = FindCookie(cookie_header, config_.cookie_name_)) {
      std::scoped_lock lock{mutex_};
      entries_.erase(*id);
   }

   response.AddCookie(MakeCookie(std::string{}, 0));
}

std::shared_ptr<Session>
SessionStore::Find(std::string_view cookie_header) const {
   auto const id = FindCookie(cookie_header, config_.cookie_name_);
   if (!id) {
      return nullptr;
   }

   auto const       now = std::chrono::steady_clock::now();
   std::scoped_lock lock{mutex_};
   auto const       it = entries_.find(*id);
   if (it == entries_.end() || it->second.expires_ <= now) {
      return nullptr;
   }

   return std::make_shared<SessionEnabler>(it->first, it->second.values_);
}

void
SessionStore::PurgeExpired() {
   auto const       now = std::chrono::steady_clock::now();
   std::scoped_lock lock{mutex_};
   PurgeLocked(now);
}

std::size_t
SessionStore::Count() const {
   auto const       now = std::chrono::steady_clock::now();
   std::scoped_lock lock{mutex_};
   std::size_t      count = 0;
   for (auto const& [id, entry] : entries_) {
      static_cast<void>(id);
      if (entry.expires_ > now) {
         ++count;
      }
   }

   return count;
}

}  // namespace transport
