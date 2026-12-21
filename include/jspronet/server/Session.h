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

#include <jspronet/core/Config.h>
#include <jspronet/http/Cookie.h>
#include <jspronet/http/HttpResponse.h>

#include <chrono>
#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace transport {

/**
 * @brief In-memory session data loaded from or bound to a signed-in browser.
 *
 * A session is a plain string-to-string map with a random 256-bit identifier carried in a cookie.
 * Mutations are made on the object returned by `SessionStore::Open` and persisted with
 * `SessionStore::Save`, which lets a handler decide when a request is allowed to change state.
 */
class Session {
public:
   /** @brief Random session identifier; also the value of the session cookie. */
   [[nodiscard]] std::string const& Id() const noexcept { return id_; }

   /** @brief Store a value, replacing any previous one with the same key. */
   void Set(std::string key, std::string value);

   /** @brief Look up a value. */
   [[nodiscard]] std::optional<std::string_view> Get(std::string_view key) const noexcept;

   /** @brief Remove a key; returns whether it was present. */
   bool Erase(std::string_view key);

   /** @brief Remove every key. */
   void Clear() noexcept;

   /** @brief All key/value pairs currently in the session. */
   [[nodiscard]] std::map<std::string, std::string, std::less<>> const& Values() const noexcept {
      return values_;
   }

private:
   friend class SessionStore;
   friend class SessionEnabler;
   Session(std::string id, std::map<std::string, std::string, std::less<>> values);

   std::string                                     id_{};
   std::map<std::string, std::string, std::less<>> values_{};
};

/** @brief Default sliding lifetime of a session: one hour. */
constexpr Duration SESSION_DEFAULT_TTL{std::chrono::milliseconds{3'600'000}};
/** @brief Default upper bound on concurrently stored sessions. */
constexpr std::size_t SESSION_DEFAULT_CAPACITY = 100'000;

/** @brief Settings of a `SessionStore`. */
struct SessionConfig {
   /** @brief Name of the cookie carrying the session identifier. */
   std::string cookie_name_{"jspronet_session"};
   /** @brief `Path` attribute of the session cookie. */
   std::string cookie_path_{"/"};
   /** @brief `Secure` attribute: enable whenever the server is reachable over HTTPS. */
   bool cookie_secure_{false};
   /** @brief `SameSite` attribute of the session cookie. */
   SameSite same_site_{SameSite::LAX};
   /** @brief Sliding lifetime; each `Open` and `Save` extends it by this much. */
   Duration ttl_{SESSION_DEFAULT_TTL};
   /** @brief Upper bound on concurrently stored sessions; the oldest expires first. */
   std::size_t max_sessions_{SESSION_DEFAULT_CAPACITY};
};

/**
 * @brief Thread-safe in-memory session store with random identifiers and expiry.
 *
 * The store does not ship a persistence layer: sessions live in process memory and are lost on
 * restart. Identifiers are 32 bytes from the operating system CSPRNG (`BCryptGenRandom` on Windows,
 * `RAND_bytes` on POSIX), encoded as unpadded URL-safe Base64. Cookies are emitted `HttpOnly` and
 * `SameSite` (default `Lax`); set `SessionConfig::cookie_secure_` when serving over TLS.
 *
 * ```cpp
 * transport::SessionStore sessions;
 * server->OnRequest([&sessions](transport::Server::Request const& request) {
 *    auto response = transport::HttpResponse::Text(transport::Status::OK, "ok");
 *    auto session  = sessions.Open(request.Cookie("jspronet_session").value_or(""), response);
 *    session->Set("user", "alice");
 *    sessions.Save(*session);
 *    return response;
 * });
 * ```
 */
class SessionStore {
public:
   /** @brief Construct an empty store with the given cookie and lifetime settings. */
   explicit SessionStore(SessionConfig config = {});

   /**
    * @brief Load the session named by the request's `Cookie` header, or start a new one.
    *
    * A new session is stored immediately and its `Set-Cookie` header is added to @p response. An
    * existing, unexpired session is returned with its expiry extended; expired or unknown
    * identifiers are replaced by a fresh session.
    *
    * @param cookie_header Value of the request `Cookie` header (empty when absent).
    * @param response Response being built; receives the `Set-Cookie` header for a new session.
    *
    * @return The session to read or modify; persist changes with `Save`.
    */
   [[nodiscard]] std::shared_ptr<Session>
   Open(std::string_view cookie_header, HttpResponse& response);

   /**
    * @brief Persist a session's values and extend its lifetime.
    *
    * Ignored when the session was destroyed or expired in the meantime.
    *
    * @param session Session to store.
    */
   void Save(Session const& session);

   /**
    * @brief Delete the session named by the request and expire its cookie.
    *
    * @param cookie_header Value of the request `Cookie` header.
    * @param response Response being built; receives a cookie with `Max-Age=0`.
    */
   void Destroy(std::string_view cookie_header, HttpResponse& response);

   /**
    * @brief Read a session without creating one.
    *
    * @param cookie_header Value of the request `Cookie` header.
    *
    * @return The session, or `nullptr` when absent or expired.
    */
   [[nodiscard]] std::shared_ptr<Session> Find(std::string_view cookie_header) const;

   /** @brief Remove every expired session. */
   void PurgeExpired();

   /** @brief Number of stored sessions, expired ones excluded. */
   [[nodiscard]] std::size_t Count() const;

   /** @brief Settings this store was built with. */
   [[nodiscard]] SessionConfig const& Config() const noexcept { return config_; }

private:
   struct Entry {
      /**
       * @brief Construct an entry expiring at `expires`.
       *
       * @param expires Time at which the entry stops being valid.
       *
       * @throws std::bad_alloc if the map cannot allocate its header node.
       */
      explicit Entry(std::chrono::steady_clock::time_point expires) noexcept(false)
         : expires_{expires} {}

      std::map<std::string, std::string, std::less<>> values_{};
      std::chrono::steady_clock::time_point           expires_{};
   };

   void        PurgeLocked(std::chrono::steady_clock::time_point now);
   std::string NewIdLocked() const;
   Cookie      MakeCookie(std::string value, std::optional<std::int64_t> max_age) const;

   SessionConfig                          config_{};
   mutable std::mutex                     mutex_{};
   std::unordered_map<std::string, Entry> entries_{};
};

}  // namespace transport
