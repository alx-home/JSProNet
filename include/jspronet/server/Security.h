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

#include <jspronet/core/Acceptor.h>
#include <jspronet/core/Config.h>
#include <jspronet/core/Observability.h>
#include <jspronet/core/Types.h>
#include <jspronet/http/HttpRequestParser.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/server/Server.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace transport {

/*
 * High-level hardening for `ServerConfig`.
 *
 * The transport already enforces protocol-level defences: bounded request lines, bodies, trailers
 * and WebSocket messages; per-phase deadlines; connection and per-peer ceilings; strict `Host`
 * validation; same-origin WebSocket checks; header-injection validation on responses. What it
 * leaves to the application is deployment policy - which of its many knobs to turn for an
 * internet-facing listener, who may call it, how often, and what the responses must tell browsers.
 * This module supplies that policy in one place:
 *
 * - `SecurityOptions` describes a deployment profile (`LOCAL`, `REVERSE_PROXY` or `DIRECT`).
 * - `Secure(config, options)` turns a default `ServerConfig` into a hardened one and installs the
 *   request guard, response filter and access log that enforce the profile.
 * - `SecurityPolicy` holds the runtime state (sessions, rate-limit buckets, options) and can be
 *   driven directly by callers that wire the hooks themselves.
 *
 * Profiles:
 *
 * - `LOCAL` (default): listener bound to loopback, hardened limits and deadlines, browser
 *   WebSocket upgrades restricted to the configured origins (plus any loopback origin, because
 *   the server is loopback-only), session cookies issued to bootstrap browser clients. Non-browser
 *   clients may authenticate with the ephemeral per-instance token (`LocalToken()`).
 * - `REVERSE_PROXY`: listener bound to loopback behind a TLS-terminating reverse proxy. Every
 *   request and upgrade must carry the shared secret (proxy-injected header, bearer token, query
 *   token) or a valid session cookie. `X-Forwarded-For` is honoured only from loopback peers.
 * - `DIRECT`: listener exposed without a proxy. TLS is mandatory (a `Secured()` engine must be
 *   installed), HSTS is advertised, session cookies are marked `Secure`, and the same shared-secret
 *   rules as `REVERSE_PROXY` apply. `X-Forwarded-For` is never trusted.
 */

/** @brief Hex encoding of raw bytes, lowercase. */
[[nodiscard]] std::string HexEncode(std::span<std::uint8_t const> bytes);

/** @brief Comparison whose running time does not depend on where the two inputs differ. */
[[nodiscard]] bool ConstantTimeEquals(std::string_view left, std::string_view right) noexcept;

/**
 * @brief Cryptographically strong random bytes from the operating system, hex encoded.
 *
 * @param bytes Number of random bytes; the returned string has twice that many characters.
 *
 * @throws std::runtime_error when the OS generator fails.
 */
[[nodiscard]] std::string RandomTokenHex(std::size_t bytes) noexcept(false);

/** @brief Render a peer address as text (`1.2.3.4`, `2001:db8::1`, `fe80::1%12`); empty if unset.
 */
[[nodiscard]] std::string FormatPeerAddress(PeerKey const& peer);

/**
 * @brief Replace the value of a `token` query parameter so a target can be logged safely.
 *
 * The parameter name is matched case-insensitively, after percent-decoding.
 */
[[nodiscard]] std::string RedactTarget(std::string_view target);

/** @brief Deployment profile selecting the hardened defaults. */
enum class Exposure : std::uint8_t {
   /** @brief Loopback-only desktop/local service. */
   LOCAL,
   /** @brief Loopback backend behind a TLS-terminating reverse proxy. */
   REVERSE_PROXY,
   /** @brief Public listener terminating TLS itself. */
   DIRECT,
};

/** @brief Profile name (`local`, `proxy`, `direct`). */
[[nodiscard]] std::string_view ExposureName(Exposure exposure) noexcept;

/** @brief Parse a profile name (`local`, `proxy`/`reverse-proxy`, `direct`); `nullopt` otherwise.
 */
[[nodiscard]] std::optional<Exposure> ParseExposure(std::string_view name) noexcept;

/** @brief Size limits for an internet-facing listener (tighter than `Limits::Default()`). */
[[nodiscard]] Limits HardenedLimits() noexcept;

/** @brief Deadlines for an internet-facing listener. */
[[nodiscard]] Timeouts HardenedTimeouts() noexcept;

/** @brief Connection ceiling and shedding policy for an internet-facing listener. */
[[nodiscard]] ConnectionPolicy HardenedPolicy() noexcept;

/**
 * @brief Append-only access-log file with size-based rotation.
 *
 * Lines are written to `path`. When the file would exceed `max_bytes_`, the current file is
 * renamed to `path.1`, older rotations shift up to `path.<max_files_>`, and the oldest is removed.
 * Thread-safe. A failure to open or rotate never throws: `Healthy()` turns false and lines are
 * dropped, so logging cannot take the server down.
 */
class RotatingLogSink {
public:
   /**
    * @param path      Log file path; parent directories are created.
    * @param max_bytes Rotate when a write would take the file past this size (0 disables rotation).
    * @param max_files Number of rotated files kept alongside the active one (0 keeps none).
    */
   explicit RotatingLogSink(
     std::string path,
     std::size_t max_bytes = 10 * 1024 * 1024,
     std::size_t max_files = 5
   ) noexcept(false);
   ~RotatingLogSink();

   RotatingLogSink(RotatingLogSink const&)            = delete;
   RotatingLogSink& operator=(RotatingLogSink const&) = delete;

   /** @brief Append one line (a trailing newline is added). */
   void Write(std::string_view line) noexcept;

   /** @brief Flush buffered data to disk. */
   void Flush() noexcept;

   [[nodiscard]] std::string const& Path() const noexcept { return path_; }
   /** @brief Number of rotations performed since construction. */
   [[nodiscard]] std::size_t Rotations() const noexcept;
   /** @brief Whether the active file is open and accepting writes. */
   [[nodiscard]] bool Healthy() const noexcept;

private:
   bool RotateLocked() noexcept;

   std::string        path_;
   std::string        temporary_;
   std::size_t        max_bytes_{};
   std::size_t        max_files_{};
   mutable std::mutex mutex_;
   std::ofstream      file_{};
   std::size_t        size_{0};
   std::size_t        rotations_{0};
   bool               healthy_{false};
};

/** @brief Persistent record of one authenticated session, in Unix epoch milliseconds. */
struct SessionRecord {
   /** @brief Creation time in milliseconds since the Unix epoch. */
   std::int64_t created_ms_{0};
   /** @brief Expiry time in milliseconds since the Unix epoch (sliding). */
   std::int64_t expires_ms_{0};
};

/**
 * @brief Storage seam for `SecurityPolicy` sessions.
 *
 * The default `InMemorySessionStore` keeps sessions in the process and loses them on restart. An
 * application that runs several server instances behind a load balancer can supply its own
 * implementation backed by a shared store (Redis, SQLite, shared memory, ...) so a session issued
 * by one instance is accepted by every other one. Implementations must be thread-safe; all
 * methods may be called concurrently from handler threads.
 *
 * Timestamps are absolute Unix epoch milliseconds so records can be shared between processes and
 * machines with synchronised clocks.
 */
class ISessionStore {
public:
   virtual ~ISessionStore()                       = default;
   ISessionStore(ISessionStore const&)            = delete;
   ISessionStore& operator=(ISessionStore const&) = delete;

   /**
    * @brief Store a new session record.
    *
    * @return True when inserted; false when an entry with that identifier already exists.
    */
   virtual bool Insert(std::string_view id, SessionRecord const& record) = 0;

   /** @brief Look up a session record, or `std::nullopt` when absent. */
   [[nodiscard]] virtual std::optional<SessionRecord> Find(std::string_view id) const = 0;

   /** @brief Replace (or create) the record of an existing session identifier. */
   virtual void Update(std::string_view id, SessionRecord const& record) = 0;

   /** @brief Remove one session identifier; no-op when absent. */
   virtual void Erase(std::string_view id) = 0;

   /** @brief Remove every session identifier. */
   virtual void Clear() = 0;

   /** @brief Number of stored records (including expired ones not yet purged). */
   [[nodiscard]] virtual std::size_t Count() const = 0;

   /**
    * @brief Remove expired records and enforce a capacity ceiling.
    *
    * Remove every record whose `expires_ms_` is at or before `now_ms`; then, while more than
    * `max_entries` remain, remove the records with the smallest `expires_ms_` first.
    */
   virtual void PurgeExpired(std::int64_t now_ms, std::size_t max_entries) = 0;

protected:
   ISessionStore() = default;
};

/**
 * @brief Default thread-safe in-memory session store used when none is supplied.
 *
 * Bounded by `max_entries_`; expired records and least-recently-expiring sessions are evicted on
 * `PurgeExpired`. Process-local: sessions do not survive a restart and are not shared between
 * instances.
 */
class InMemorySessionStore final : public ISessionStore {
public:
   explicit InMemorySessionStore(std::size_t max_entries = 4096) noexcept;

   bool Insert(std::string_view id, SessionRecord const& record) override;
   [[nodiscard]] std::optional<SessionRecord> Find(std::string_view id) const override;
   void                      Update(std::string_view id, SessionRecord const& record) override;
   void                      Erase(std::string_view id) override;
   void                      Clear() override;
   [[nodiscard]] std::size_t Count() const override;
   void                      PurgeExpired(std::int64_t now_ms, std::size_t max_entries) override;

   [[nodiscard]] std::size_t MaxEntries() const noexcept { return max_entries_; }

private:
   std::size_t                                    max_entries_{4096};
   mutable std::mutex                             mutex_;
   std::unordered_map<std::string, SessionRecord> entries_;
};

/** @brief Deployment options consumed by `SecurityPolicy` and `Secure`. */
struct SecurityOptions {
   /** @brief Profile; defaults to `LOCAL`. */
   Exposure exposure_{Exposure::LOCAL};
   /** @brief Listen address. Empty derives `127.0.0.1` for `LOCAL`/`REVERSE_PROXY`, `0.0.0.0` for
    *  `DIRECT`. `LOCAL` and `REVERSE_PROXY` only accept loopback addresses. */
   std::string bind_address_{};
   /** @brief Authorities (hostnames, no port) the server answers to. Defaults to
    *  `{"localhost", "127.0.0.1"}` for `LOCAL`; required for the other profiles. */
   std::vector<std::string> allowed_hosts_{};
   /** @brief Browser origins accepted on WebSocket upgrades. Empty derives them from
    *  `allowed_hosts_` and the port. */
   std::vector<std::string> allowed_origins_{};
   /** @brief Peers whose `X-Forwarded-For` is honoured. Empty defaults to loopback peers in
    *  `REVERSE_PROXY`; never trusted in `DIRECT` or `LOCAL`. */
   std::vector<std::string> trusted_proxies_{};
   /** @brief Number of trusted proxies that append to `X-Forwarded-For`. The client address is
    *  selected that many hops from the right, so client-supplied entries on the left are ignored.
    *  Defaults to 1 (a single reverse proxy). */
   std::size_t trusted_proxy_hops_{1};
   /** @brief Operator secret. At least 16 characters and required for `REVERSE_PROXY`/`DIRECT`. */
   std::string shared_secret_{};
   /** @brief TLS engine to install. Required (and must report `Secured()`) for `DIRECT`. */
   std::shared_ptr<ITlsEngine> tls_{};
   /** @brief Whether an upgrade request without an `Origin` header is admitted (non-browser
    *  clients such as the simulator panel or native tools). Such clients still need a credential
    *  in the shared-secret profiles. */
   bool allow_originless_upgrades_{true};
   /** @brief Whether successful responses issue a session cookie when the client has none. */
   bool issue_session_cookies_{true};
   /** @brief Header carrying the shared secret. Set by a reverse proxy or a native client. */
   std::string secret_header_{"X-JSProNet-Auth"};
   /** @brief Query parameter carrying the shared secret for clients that cannot set headers. */
   std::string token_query_param_{"token"};
   /** @brief Cookie carrying the session identifier. */
   std::string session_cookie_name_{"jspronet_session"};
   /** @brief Sustained per-client request budget, in requests per second. */
   std::uint32_t requests_per_second_{20};
   /** @brief Per-client burst size, in requests. */
   std::uint32_t request_burst_{40};
   /** @brief Upper bound on tracked rate-limit buckets. */
   std::size_t max_rate_limit_clients_{1024};
   /** @brief Session lifetime; slid forward on every use. */
   std::chrono::seconds session_ttl_{12 * 60 * 60};
   /** @brief Absolute session lifetime, regardless of activity; zero disables the cap. */
   std::chrono::seconds session_absolute_ttl_{24 * 60 * 60};
   /** @brief Override for the `Content-Security-Policy` header; empty keeps the safe default. */
   std::string content_security_policy_{};
   /** @brief `Strict-Transport-Security` value sent by the `DIRECT` profile. */
   std::string strict_transport_security_{"max-age=31536000; includeSubDomains"};
   /** @brief Number of authentication failures within the ban window after which a client is
    *  auto-banned. Zero disables automatic banning. */
   std::size_t auto_ban_threshold_{0};
   /** @brief Duration of an automatic ban. */
   std::chrono::seconds auto_ban_duration_{15 * 60};
   /** @brief Window in which authentication failures are counted for auto-banning. */
   std::chrono::seconds auto_ban_window_{5 * 60};
   /** @brief Upper bound on tracked banned clients. */
   std::size_t max_banned_clients_{1024};
   /** @brief Whether the policy emits structured JSON access log lines. */
   bool log_access_{true};
   /** @brief Optional access-log file path; empty writes to `stderr` or the installed sink. */
   std::string log_file_{};
   /** @brief Rotate the access-log file when a write would exceed this size (0 disables). */
   std::size_t log_max_bytes_{10 * 1024 * 1024};
   /** @brief Number of rotated access-log files kept. */
   std::size_t log_max_files_{5};
   /** @brief Send `Cache-Control: no-store` on every response. */
   bool no_store_{true};
   /** @brief Bound port, used to derive the allowed browser origins. */
   std::uint16_t port_{0};
};

/**
 * @brief Runtime enforcement of a deployment profile: credentials, sessions, rate limits,
 *        response hardening and access logging.
 *
 * All public methods are safe to call from several handler threads at once.
 */
class SecurityPolicy {
public:
   using Clock = std::chrono::steady_clock;

   /**
    * @brief Build the policy, validating and completing the options.
    *
    * @param options       Deployment profile and secrets.
    * @param session_store Session storage; null selects an in-memory store. Supply a shared
    *                      implementation to accept sessions across several instances or across
    *                      restarts.
    *
    * @throws std::invalid_argument when the profile requirements are not met: missing/too short
    *         secret for `REVERSE_PROXY`/`DIRECT`, missing hosts, missing TLS engine for `DIRECT`,
    *         non-loopback bind for `LOCAL`/`REVERSE_PROXY`, or an unknown header/cookie name.
    */
   explicit SecurityPolicy(
     SecurityOptions                options,
     std::shared_ptr<ISessionStore> session_store = nullptr
   ) noexcept(false);

   /** @brief Session store in use. */
   [[nodiscard]] std::shared_ptr<ISessionStore> Sessions() const noexcept { return session_store_; }

   SecurityPolicy(SecurityPolicy const&)            = delete;
   SecurityPolicy& operator=(SecurityPolicy const&) = delete;

   /** @brief Validated, completed options. */
   [[nodiscard]] SecurityOptions const& Options() const noexcept { return options_; }
   [[nodiscard]] Exposure               GetExposure() const noexcept { return options_.exposure_; }
   /** @brief Browser origins accepted on upgrades, derived or explicit. */
   [[nodiscard]] std::vector<std::string> const& AllowedOrigins() const noexcept {
      return allowed_origins_;
   }
   /** @brief Whether responses are protected by TLS (`DIRECT` with a secured engine). */
   [[nodiscard]] bool IsTls() const noexcept {
      return options_.tls_ != nullptr && options_.tls_->Secured();
   }

   /**
    * @brief Reload certificate/key material on the configured TLS engine.
    *
    * @return True when new material was loaded; false when no reloadable engine is configured.
    *
    * @throws std::exception when the reload fails (the previous material stays active).
    */
   bool ReloadTls() noexcept(false) { return options_.tls_ != nullptr && options_.tls_->Reload(); }
   /** @brief Whether every request must present the secret or a session (`REVERSE_PROXY`/`DIRECT`).
    */
   [[nodiscard]] bool RequiresSecret() const noexcept {
      return options_.exposure_ != Exposure::LOCAL;
   }

   /**
    * @brief Ephemeral per-instance token (64 hex characters), generated at construction.
    *
    * In `LOCAL` profile it is the accepted secret; it is never written to logs or responses.
    */
   [[nodiscard]] std::string_view LocalToken() const noexcept { return local_token_; }

   /** @brief Constant-time check against the active secret or any retained previous secret. */
   [[nodiscard]] bool CheckSecret(std::string_view candidate) const noexcept;

   /**
    * @brief Replace the active secret, keeping the previous one accepted until rotated out.
    *
    * At most the current secret plus one previous are accepted, so an operator can roll a proxy
    * and the backend without dropping in-flight clients. Sessions already issued stay valid.
    *
    * @throws std::invalid_argument when `newSecret` is shorter than 16 characters.
    */
   void RotateSecret(std::string newSecret) noexcept(false);
   /** @brief Number of secrets currently accepted (1 normally, 2 right after a rotation). */
   [[nodiscard]] std::size_t ActiveSecretCount() const noexcept;

   /**
    * @brief Whether the request carries a valid shared secret (header, bearer or query token).
    *
    * Advisory helper: it does not apply the trusted-proxy restriction `Authorize` enforces on the
    * proxy-injected header. Use `Authorize` for admission decisions.
    */
   [[nodiscard]] bool HasValidSecret(HttpRequest const& request) const noexcept;

   /** @brief Ban a client key (`ClientKey`) for `duration`. */
   void Ban(std::string_view client, std::chrono::seconds duration);
   /** @brief Remove a client ban, if present. */
   void Unban(std::string_view client) noexcept;
   /** @brief Whether a client key is currently banned. */
   [[nodiscard]] bool IsBanned(std::string_view client) const;
   /** @brief Whether a client key is banned at an explicit time (tests). */
   [[nodiscard]] bool IsBanned(std::string_view client, Clock::time_point now) const;
   /** @brief Number of tracked bans. */
   [[nodiscard]] std::size_t BannedCount() const noexcept;

   /** @brief Security counters for metrics/monitoring. */
   struct Stats {
      std::uint64_t requests_allowed_{};
      std::uint64_t auth_failures_{};
      std::uint64_t origin_refusals_{};
      std::uint64_t rate_limited_{};
      std::uint64_t banned_refusals_{};
      std::uint64_t secrets_rotated_{};
      std::size_t   active_sessions_{};
      std::size_t   banned_clients_{};
   };
   /** @brief Snapshot of the security counters. */
   [[nodiscard]] Stats GetStats() const noexcept;

   /** @brief Issue an opaque session identifier (256-bit, hex). */
   [[nodiscard]] std::string IssueSession() const noexcept(false);
   /** @brief Validate a session identifier, sliding its expiry forward on success. */
   [[nodiscard]] bool ValidateSession(std::string_view id) const;
   /** @brief Validate at an explicit time (tests). */
   [[nodiscard]] bool ValidateSession(std::string_view id, Clock::time_point now) const;
   /** @brief Revoke one session identifier. */
   void RevokeSession(std::string_view id) noexcept;
   /** @brief Revoke every session identifier. */
   void RevokeAllSessions() noexcept;
   /** @brief Number of tracked sessions (including expired ones not yet purged). */
   [[nodiscard]] std::size_t SessionCount() const noexcept;

   /** @brief Outcome of the admission decision for one request. */
   struct Authorization {
      bool        allowed_{false};
      Status      status_{Status::OK};
      std::string reason_{};
      /** @brief A valid credential was presented. */
      bool credential_presented_{false};
      /** @brief The request carried a valid session cookie. */
      bool cookie_valid_{false};
   };

   /**
    * @brief Decide whether a request may proceed, and whether an upgrade's origin is acceptable.
    *
    * @param request Parsed request.
    * @param peer Peer address text (`FormatPeerAddress`); used for direct client identity.
    * @param upgrade True for a WebSocket upgrade.
    */
   [[nodiscard]] Authorization Authorize(
     HttpRequest const& request,
     std::string_view   peer    = {},
     bool               upgrade = false
   ) const noexcept(false);

   /** @brief Whether the request's `Origin` (or its absence) is acceptable for an upgrade. */
   [[nodiscard]] bool OriginAllowed(HttpRequest const& request) const noexcept;

   /**
    * @brief Client identity used for rate limiting and logs.
    *
    * When the peer is in `trusted_proxies_`, the client address is taken `trusted_proxy_hops_`
    * entries from the right of `X-Forwarded-For` (each entry must be an IP literal); otherwise
    * the peer itself. IPv6 addresses are aggregated to their /64 prefix so a single host cannot
    * rotate through its address space to evade limits.
    */
   [[nodiscard]] std::string ClientKey(HttpRequest const& request, std::string_view peer) const;

   /** @brief Outcome of a token-bucket check. */
   struct RateDecision {
      bool          allowed_{true};
      std::uint32_t retry_after_s_{};
   };

   /** @brief Consume one request from the bucket of `key` at the current time. */
   [[nodiscard]] RateDecision CheckRate(std::string_view key) const;
   /** @brief Consume one request from the bucket of `key` at an explicit time (tests). */
   [[nodiscard]] RateDecision CheckRate(std::string_view key, Clock::time_point now) const;

   /** @brief Correlation identifier: the client's well-formed one, otherwise a fresh random one. */
   [[nodiscard]] std::string RequestId(HttpRequest const& request) const noexcept(false);

   /** @brief Append the hardened security headers and the request identifier to `response`. */
   void Harden(HttpResponse& response, std::string_view request_id, bool no_store = true) const;

   /** @brief Serialize the `Set-Cookie` value carrying a session identifier. */
   [[nodiscard]] std::string SessionCookie(std::string_view session_id) const;

   /** @brief Content-Security-Policy sent on every response. */
   [[nodiscard]] static std::string_view ContentSecurityPolicy() noexcept;
   /** @brief Permissions-Policy sent on every response. */
   [[nodiscard]] static std::string_view PermissionsPolicy() noexcept;

   /**
    * @brief Replace the access-log sink (diagnostics, tests). Null restores `std::cerr`.
    */
   void SetAccessLogSink(std::function<void(std::string_view)> sink);

   /**
    * @brief Structured access log: one JSON object per exchange.
    *
    * Never logs headers, cookies or secrets; `token` query values are redacted.
    */
   void LogAccess(
     ExchangeResult const& result,
     HttpRequest const&    request,
     std::string_view      peer
   ) noexcept;

   /**
    * @brief Admission hook: rate limit plus `Authorize`.
    *
    * @return The refusal response (`401` with `WWW-Authenticate`, `403` for a forbidden origin,
    *         `429` with `Retry-After`) or `std::nullopt` when the request may proceed.
    */
   [[nodiscard]] std::optional<HttpResponse>
   Guard(HttpRequest const& request, std::string_view peer, bool upgrade);

   /**
    * @brief Response hook: security headers, request identifier and bootstrap session cookie.
    *
    * A response answered `200 OK` without a valid session cookie gets one on the first successful
    * local request, or whenever the client proved knowledge of the shared secret.
    */
   void Filter(HttpRequest const& request, HttpResponse& response, std::string_view peer);

   /**
    * @brief Build the guard hook installed in `ServerConfig::request_guard_`.
    *
    * Evaluates rate limits and `Authorize`; returns the refusal response (`401`/`403`/`429`) or
    * `std::nullopt` when the request may proceed.
    *
    * @note The returned callable captures this policy by raw pointer: keep the policy alive for
    *       as long as the server. `transport::Secure` captures a `shared_ptr` instead.
    */
   [[nodiscard]] ServerConfig::RequestGuard MakeRequestGuard();

   /**
    * @brief Build the filter installed in `ServerConfig::response_filter_`.
    *
    * Adds the hardened headers, the request identifier and, when the client has no valid session
    * yet, the bootstrap session cookie. Captures this policy by raw pointer (see
    * `MakeRequestGuard`).
    */
   [[nodiscard]] ServerConfig::ResponseFilter MakeResponseFilter();

private:
   /** @brief Convert a policy clock time point to Unix epoch milliseconds. */
   [[nodiscard]] std::int64_t ToEpochMs(Clock::time_point point) const noexcept;

   struct Bucket {
      double            tokens_{0.0};
      Clock::time_point updated_{};
   };

   struct FailureWindow {
      std::size_t       count_{0};
      Clock::time_point window_start_{};
   };

   [[nodiscard]] std::optional<std::string>
   SecretFromRequest(HttpRequest const& request, std::string_view peer) const;

   [[nodiscard]] bool IsTrustedProxy(std::string_view peer) const noexcept;
   [[nodiscard]] std::string
        ForwardedClientKey(HttpRequest const& request, std::string_view peer) const;
   void RecordAuthFailure(std::string_view client) const noexcept;
   void PurgeExpiredBans(Clock::time_point now) const noexcept;

   SecurityOptions                                            options_;
   std::string                                                secret_;
   std::vector<std::string>                                   previous_secrets_{};
   std::string                                                local_token_;
   std::vector<std::string>                                   allowed_origins_;
   bool                                                       explicit_origins_{false};
   std::shared_ptr<ISessionStore>                             session_store_{};
   mutable std::mutex                                         rate_mutex_;
   mutable std::unordered_map<std::string, Bucket>            buckets_;
   mutable std::mutex                                         ban_mutex_;
   mutable std::unordered_map<std::string, Clock::time_point> bans_;
   mutable std::unordered_map<std::string, FailureWindow>     auth_failures_;
   mutable std::mutex                                         secret_mutex_;
   mutable std::mutex                                         log_mutex_;
   std::function<void(std::string_view)>                      log_sink_{};
   std::shared_ptr<RotatingLogSink>                           file_sink_{};
   mutable std::atomic<std::uint64_t>                         requests_allowed_{0};
   mutable std::atomic<std::uint64_t>                         auth_failures_total_{0};
   mutable std::atomic<std::uint64_t>                         origin_refusals_{0};
   mutable std::atomic<std::uint64_t>                         rate_limited_{0};
   mutable std::atomic<std::uint64_t>                         banned_refusals_{0};
   mutable std::atomic<std::uint64_t>                         secrets_rotated_{0};
};

/**
 * @brief Turn `config` into a hardened listener for `options` and install the security hooks.
 *
 * Fills in the listener address, limits, deadlines, connection policy, allowed authorities and
 * origins, disables cleartext HTTP/2, installs the TLS engine from `options.tls_` when given, and
 * wires `request_guard_`, `response_filter_` and `access_log_` to a new `SecurityPolicy`.
 *
 * @param config  Configuration to harden in place; existing handler fields are preserved.
 * @param options Deployment profile and secrets.
 *
 * @return The policy that enforces the profile; keep it to revoke sessions at runtime.
 *
 * @throws std::invalid_argument when the options are not deployable, or when `DIRECT` is requested
 *         without a secured TLS engine.
 *
 * ```cpp
 * transport::ServerConfig config{};
 * auto policy = transport::Secure(config, transport::SecurityOptions{
 *    .exposure_      = transport::Exposure::REVERSE_PROXY,
 *    .port_          = 8080,
 *    .allowed_hosts_ = {"vfrnav.example.com"},
 *    .shared_secret_ = secret,
 * });
 * auto server = transport::Server::Create(config);
 * server->OnRequest(...);
 * ```
 */
[[nodiscard]] std::shared_ptr<SecurityPolicy> Secure(
  ServerConfig&                  config,
  SecurityOptions                options,
  std::shared_ptr<ISessionStore> session_store = nullptr
) noexcept(false);

}  // namespace transport
