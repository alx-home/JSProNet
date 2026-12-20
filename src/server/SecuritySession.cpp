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
#include <stdexcept>
#include <string>

namespace transport {

using detail::IgnoreException;
using detail::MAX_SESSIONS;
using detail::SESSION_ID_BYTES;
using detail::SESSION_ID_HEX_SIZE;

InMemorySessionStore::InMemorySessionStore(std::size_t max_entries)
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
      IgnoreException();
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
         IgnoreException();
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
      IgnoreException();
   }
}

void
SecurityPolicy::RevokeAllSessions() noexcept {
   try {
      session_store_->Clear();
   } catch (...) {
      IgnoreException();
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

}  // namespace transport
