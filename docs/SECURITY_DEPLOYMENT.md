# JSProNet production security deployment guide

This guide covers exposing a JSProNet server to the internet, with or without a reverse proxy.
All controls are implemented in the library (`transport::Secure`, `SecurityPolicy`) and tested in
`tests/SecurityTest.cpp`; this document is the operational counterpart.

## 1. Choose an exposure profile

| Profile | Listener | TLS | Admission |
|---|---|---|---|
| `Exposure::LOCAL` (default) | `127.0.0.1` only | none | Loopback only. Browsers need a session cookie + a loopback/`app://` origin; originless non-browser clients are admitted; ephemeral token for native tools. |
| `Exposure::LAN` | `0.0.0.0` by default | none (LAN only) | Cleartext listener for other devices on a trusted private network. `allowed_hosts_` defaults to `LocalAllowedHosts()`; same-origin browser WebSocket upgrades are accepted without a credential, originless upgrades are loopback-only, and explicit `allowed_origins_` entries cover custom application schemes (`loopback_origins_` restricts one to local peers). Keep the regular transport limits rather than the internet-facing hardened presets. |
| `Exposure::REVERSE_PROXY` | `127.0.0.1` behind a proxy | terminated by the proxy | Shared secret required on every HTTP request and WebSocket upgrade (`X-JSProNet-Auth` from a trusted proxy peer, `Authorization: Bearer`, or `?token=`), or a valid session cookie. |
| `Exposure::DIRECT` | `0.0.0.0` by default | mandatory (`Secured()` TLS engine) | Same shared-secret rules as `REVERSE_PROXY`, HSTS, `Secure` cookies, forwarded headers never trusted. |

```cpp
transport::ServerConfig config{};
auto policy = transport::Secure(config, transport::SecurityOptions{
   .exposure_      = transport::Exposure::REVERSE_PROXY,
   .port_          = 8080,
   .allowed_hosts_ = {"vfrnav.example.com"},
   .shared_secret_ = secret, // >= 16 chars, from a secret store / environment
});
auto server = transport::Server::Create(config);
server->OnRequest(/* ... */);
```

`Secure` also applies hardened limits (body 64 KiB, WS message 1 MiB, header 5 s, idle 30 s,
256 connections, 64 per peer, pending refusals 64) for `LOCAL`, `REVERSE_PROXY` and `DIRECT`;
`LAN` keeps `Limits::Default()`, `Timeouts::Default()` and `ConnectionPolicy::Default()` instead.
It sets `ServerConfig::http2_ = false` so cleartext HTTP/2 (`h2c`) is disabled for every exposure
profile, and wires `request_guard_`, `response_filter_` and `access_log_`. HTTP/2 over TLS does not
depend on `http2_`: in `DIRECT`, it is served whenever the installed TLS engine advertises `"h2"`
through ALPN and the client selects it.

### Local-network access (`Exposure::LAN`)

Use `LAN` for browser applications reached by phones, tablets or other machines on the same trusted
network:

```cpp
transport::ServerConfig config{};
auto policy = transport::Secure(config, transport::SecurityOptions{
   .exposure_ = transport::Exposure::LAN,
   .port_     = 8080,
   // allowed_hosts_ empty => LocalAllowedHosts()
   // allowed_origins_ = {"custom://client"} for a custom application scheme
   // loopback_origins_ = {"local-app://client"} to restrict one to this machine
});
auto server = transport::Server::Create(config);
// LocalHostAddresses() enumerates the URLs other devices can use.
```

- `allowed_hosts_` defaults to `LocalAllowedHosts()` (loopback, active adapter addresses and computer/DNS names); `Host`
  validation still rejects unknown authorities (DNS rebinding). Refresh the list and rebind if DHCP
  changes an address while the server is running.
- Browser WebSockets from a page served by this listener are accepted when the `Origin` is `http://`
  and its host/effective port matches the request `Host` (with `allow_lan_origins_`, enabled by
  default). Entries in `allowed_origins_` are accepted from any peer; entries in
  `loopback_origins_` are accepted only when the peer address is loopback.
- An upgrade without `Origin` is admitted without a credential only from a loopback peer; remote
  peers must send an accepted browser origin. Set `allow_originless_upgrades_ = false` to refuse
  originless upgrades from loopback too. A credential presented on an upgrade must be valid; an
  invalid one is answered with `401 Unauthorized` even when the origin would otherwise be admitted.
- The profile is cleartext and does not authenticate same-origin browsers: use `REVERSE_PROXY` or
  `DIRECT` when traffic crosses an untrusted network or callers need authentication.

## 2. Reverse proxy templates

Ready-to-copy templates live in [`examples/reverse-proxy/`](../examples/reverse-proxy) (`Caddyfile`, `nginx.conf`, `traefik.yml`). Use `api.example.com` and the placeholder `REPLACE_WITH_SECRET` as the names to replace with your own host and shared secret. The [`examples/rest_api.cpp`](../examples/rest_api.cpp) server (`rest_api --exposure reverse-proxy --allowed-host <host> --secret <secret>`) is a runnable backend for exercising them; [`examples/README.md`](../examples/README.md) covers the walkthrough.

### Caddy

```caddyfile
vfrnav.example.com {
    rate_limit {
        zone vfrnav {
            key {remote_host}
            events 40
            window 1s
        }
    }
    reverse_proxy 127.0.0.1:8080 {
        # Overwrite any client-supplied value: the backend trusts only this header from loopback.
        header_up X-JSProNet-Auth {$VFRNAV_SECRET}
        header_up X-Forwarded-For {remote_host}
    }
}
```

### nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
limit_req_zone $binary_remote_addr zone=vfrnav:10m rate=20r/s;

server {
    listen 443 ssl http2;
    server_name vfrnav.example.com;
    ssl_certificate     /etc/ssl/vfrnav/fullchain.pem;
    ssl_certificate_key /etc/ssl/vfrnav/privkey.pem;

    client_max_body_size 64k;
    limit_req zone=vfrnav burst=40 nodelay;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        $connection_upgrade;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-JSProNet-Auth   "REPLACE_WITH_SECRET";
    }
}
```

### Traefik (middleware + file provider)

```yaml
http:
  middlewares:
    vfrnav-auth-header:
      headers:
        customRequestHeaders:
          X-JSProNet-Auth: "REPLACE_WITH_SECRET"
    vfrnav-ratelimit:
      rateLimit:
        average: 20
        burst: 40
  routers:
    vfrnav:
      rule: Host(`vfrnav.example.com`)
      entryPoints: [websecure]
      tls:
        certResolver: le
      middlewares: [vfrnav-ratelimit, vfrnav-auth-header]
      service: vfrnav
  services:
    vfrnav:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:8080
```

Proxy rules that must hold:

- The backend listens only on `127.0.0.1`; the firewall blocks the backend port externally.
- The proxy **overwrites** `X-JSProNet-Auth` (never forwards a client value) and sets `Host`.
- `X-Forwarded-For` is overwritten from the real socket address; `trusted_proxy_hops_` (default 1)
  selects entries from the right so client-supplied prefixes are ignored.
- Proxy body and rate limits are at least as strict as the backend's.
- Terminate client-facing HTTP/2/HTTP/3 at the proxy; `h2c` to the backend is disabled by `Secure`.

## 3. Direct exposure

```cpp
transport::SecurityOptions options{};
options.exposure_      = transport::Exposure::DIRECT;
options.allowed_hosts_ = {"vfrnav.example.com"};
options.port_          = 8443;
options.shared_secret_ = secret;
#if defined(_WIN32)
options.tls_ = transport::MakeSchannelTlsEngine(transport::SchannelServerConfig{
  .pfx_file_       = "C:/certs/vfrnav.pfx",
  .pfx_password_   = pfxPassword,
  .min_protocol_   = "1.2",
  .max_protocol_   = "1.3",
  .alpn_protocols_ = {"h2", "http/1.1"},  // requires JSPRONET_HTTP2=ON
});
#else
options.tls_ = transport::MakeOpenSslTlsEngine(transport::OpenSslServerConfig{
  .certificate_chain_file_ = "/etc/ssl/vfrnav/fullchain.pem",
  .private_key_file_       = "/etc/ssl/vfrnav/privkey.pem",
  .min_version_            = "1.2",
  .cipher_list_            = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
  .alpn_protocols_         = {"h2", "http/1.1"},  // requires JSPRONET_HTTP2=ON
});
#endif
auto policy = transport::Secure(config, options);
```

First browser visit: `https://vfrnav.example.com:8443/?token=<secret>` — the response sets an
`HttpOnly; SameSite=Strict; Secure` session cookie and subsequent requests/upgrades use the cookie.
For automation, send `Authorization: Bearer <secret>`.

Edge DDoS protection, IP reputation/ban lists and provider-level rate limiting remain external
to the library even in `DIRECT` mode; the in-process limiter and the `Ban()` API protect the
application, not the network link.

## 4. TLS certificate reload and version policy

Both built-in engines keep their configuration and support hot reload of certificate material:

- OpenSSL: `OpenSslServerConfig::certificate_chain_file_` / `private_key_file_`,
  `min_version_` (`1.0`/`1.1`/`1.2`/`1.3`, default `1.2`), `max_version_`, `cipher_list_`,
  `ciphersuites_`, `client_ca_file_` + `require_client_cert_` (mTLS), `alpn_protocols_`.
- Schannel: `SchannelServerConfig::pfx_file_` / `pfx_password_`, `min_protocol_` / `max_protocol_`
  (`1.2`..`1.3`, `1.2`..`1.2` or `1.3`..`1.3`), `alpn_protocols_`.

For both engines `alpn_protocols_` defaults to `{"http/1.1"}`. Set `{"h2", "http/1.1"}` to serve
HTTP/2 over TLS: the server preference order decides when a client offers both, `h2` hands the
connection to the HTTP/2 driver and `http/1.1` keeps it on HTTP/1.1. The list is validated when
the engine is constructed: an empty or over-long name, `"h2c"` (cleartext only), or `"h2"` in a
build without `JSPRONET_HTTP2=ON` throws `TransportError` with `ErrorCode::TLS`.

Reload after a certificate renewal:

```cpp
try {
   if (policy->ReloadTls()) {
      // New connections use the new certificate; existing connections finish on the old one.
   }
} catch (std::exception const& e) {
   // Invalid/missing file: previous certificate remains active. Log and alert.
}
```

Operational runbook:

1. Write the renewed certificate atomically (write temp file, `fsync`, rename) so a reload never
   observes a half-written PEM/PFX.
2. Trigger `ReloadTls()` (or restart the process if the application does not expose a trigger).
3. Verify with `openssl s_client -connect host:port -servername host` or
   `curl -vI https://host` that the new serial is served.
4. Keep private keys and the shared secret readable only by the service account (mode 0600 /
   restrictive ACL).

Certificate validation on failure: `ReloadTls()` throws `TransportError` and leaves the previous
material in place; it never falls back to cleartext.

## 5. Secret rotation runbook

`SecurityPolicy::RotateSecret(newSecret)` replaces the active secret and keeps the previous one
accepted until the next rotation (max two accepted: current + previous). `ActiveSecretCount()`
reports how many are accepted. Sessions issued before the rotation stay valid until they expire or
are revoked (`RevokeAllSessions()`).

1. Generate a new secret: `python -c "import os; print(os.urandom(32).hex())"` (minimum 16 chars).
2. Update the proxy/backend configuration to send the new secret (or add it as a second header in a
   rolling deployment).
3. Call `policy->RotateSecret(newSecret)` on the running server.
4. Confirm requests succeed on the new value; after all clients/proxies use it, call
   `RotateSecret()` once more with a fresh value or restart to drop the old one if needed.
   (Two rotations permanently discard the original secret.)
5. If compromise is suspected: `RevokeAllSessions()` immediately after rotation and audit the
   access log for `401`/`403`/`429` bursts.

## 5b. Session persistence (multi-instance and restarts)

By default `SecurityPolicy` keeps sessions in an `InMemorySessionStore`: a restart invalidates every
session and several instances do not share them. For horizontal scaling or restart survival, pass a
shared `ISessionStore` implementation to `SecurityPolicy` or `Secure`:

```cpp
// Any thread-safe implementation backed by a shared service (Redis, SQLite, shared memory...).
class RedisSessionStore final : public transport::ISessionStore {
public:
   bool Insert(std::string_view id, transport::SessionRecord const& record) override;
   std::optional<transport::SessionRecord> Find(std::string_view id) const override;
   void Update(std::string_view id, transport::SessionRecord const& record) override;
   void Erase(std::string_view id) override;
   void Clear() override;
   std::size_t Count() const override;
   void PurgeExpired(std::int64_t now_ms, std::size_t max_entries) override;
};

auto store  = std::make_shared<RedisSessionStore>(/* ... */);
auto policy = transport::Secure(config, options, store);
// or: SecurityPolicy policy{options, store};
```

`SessionRecord` uses absolute Unix epoch milliseconds (`created_ms_`, `expires_ms_`) so records are
comparable across machines with synchronised clocks. The policy handles expiration (sliding
`session_ttl_` and absolute `session_absolute_ttl_`), sliding renewal (`Update`), revocation
(`Erase`/`Clear`) and capacity (`PurgeExpired(now, max_entries)`); the store only persists records.
For a shared store configure expiry in the backing service as well (TTL) so abandoned sessions do
not accumulate. `policy->Sessions()` returns the store in use; `InMemorySessionStore` is available
for tests and single-node deployments.

## 6. Access logs

`SecurityPolicy::LogAccess` emits one JSON line per exchange:

```json
{"ts":1797779725152,"event":"http_access","method":"GET","target":"/health","status":200,"bytes":959,"keep_alive":false,"client":"203.0.113.7"}
```

- `token=` query values are replaced with `[redacted]`; headers, cookies and secrets are never logged.
- By default lines go to `stderr` or a sink installed with `SetAccessLogSink`.
- File output with size-based rotation: set `SecurityOptions::log_file_`,
  `log_max_bytes_` (default 10 MiB, 0 disables rotation) and `log_max_files_` (default 5).
  Rotation renames `access.log` → `access.log.1` … up to `access.log.<max_files_>`.
- Ship/rotate the file with your usual log collector; the in-process rotator is a convenience for
  single-node deployments.

## 7. Concurrency, limits and bans

- `ServerConfig::max_in_flight_requests_` (0 = unlimited): concurrent handler executions beyond
  this are answered `503 Service Unavailable` with `Retry-After: 1` and `Connection: close`.
  Idle keep-alive connections do not consume a slot; the slot is released however the handler ends.
- `ServerConfig::proxy_protocol_`: accepts a HAProxy PROXY protocol **v1** header as the first line
  on each connection (max 107 bytes) and uses its source address as the peer for guards, logs and
  rate limiting. Enable only when every client reaching the listener is a trusted L4 load balancer
  that strips client headers. Note: in `REVERSE_PROXY` profile the proxy-injected secret header is
  trusted only from peers listed in `trusted_proxies_`; when PROXY protocol replaces the peer with
  the real client address, use bearer/query tokens or `DIRECT`/`LOCAL` semantics instead (normally
  `{"127.0.0.1","::1"}` with PROXY protocol disabled).
- `ServerConfig::limits_` (from `Secure` → `HardenedLimits` for `LOCAL`, `REVERSE_PROXY` and
  `DIRECT`; `Limits::Default()` for `LAN`): header 8 KiB, body 64 KiB, trailer 4 KiB, WebSocket
  message 1 MiB (wire and inflated after permessage-deflate), WebSocket output queue 1 MiB, read
  buffer 8 KiB. `Server::Request::ConfiguredLimits()` passes them to
  `WebSocketStream::Accept(socket, request.Raw(), request.ConfiguredLimits())`.
- `SecurityOptions` rate limits: `requests_per_second_` (20), `request_burst_` (40),
  `max_rate_limit_clients_` (1024); sessions `session_ttl_` (12 h sliding) and
  `session_absolute_ttl_` (24 h cap); `auto_ban_threshold_` (0 = off), `auto_ban_duration_`,
  `auto_ban_window_`; manual `Ban`/`Unban`/`IsBanned`.
- `SecurityPolicy::GetStats()` exposes counters: allowed, auth failures, origin refusals, rate
  limited, banned refusals, secret rotations, active sessions, banned clients.

## 8. Verification and CI

Already in the repository:

- `security_test` (`tests/SecurityTest.cpp`): 33 cases, 620 assertions covering cryptographic
  primitives, exposure profiles (including `LAN` host discovery and same-origin policy), sessions
  and the pluggable session store, authorization/origin
  matrix, rate limiter, forwarded header spoofing and /64 aggregation, security headers, request
  ids, access-log redaction, secret rotation, bans/auto-ban, proxy-trust rules, WebSocket
  message/deflate limits, rotating log sink, in-flight budget, PROXY protocol v1, and TLS
  reload/version validation.
- `tls_security_test` (`tests/TlsSecurityTest.cpp`): end-to-end TLS tests for the `DIRECT`
  profile — HTTPS with hardened headers/HSTS/Secure cookies, TLS version policy, certificate hot
  reload (including failed reload keeping the old certificate), mutual TLS, ALPN `h2` negotiation
  and end-to-end HTTP/2 over TLS with its HTTP/1.1 fallback on both engines when built with
  `JSPRONET_HTTP2=ON` (OpenSSL section runs when OpenSSL is available; Schannel section runs on
  Windows).
- Existing regression suites: `robustness_test`, `features_test`, `transport_integration_test`,
  `websocket_protocol_test`, `types_test`.
- `.github/workflows/build.yml`: Debug, Linux tests with compression + HTTP/2, ASan + UBSan, TSan.
- `.github/workflows/security.yml`: slowhttptest, nikto, nmap, h2spec, h2load, websocat and raw
  probes against `security_server`, plus against `security_server_secure` (built with
  `transport::Secure`): raw probes over HTTP (`--tls` off) and over TLS (`--tls`, with nmap
  `ssl-enum-ciphers` confirming TLS 1.2/1.3 and no legacy versions), slowhttptest (H/B/R/X), nikto,
  nmap and an HTTP/1.1 `h2load` + `websocat` stress pass. `h2spec` covers the HTTP/2 engine through
  `security_server`; `Secure` sets `ServerConfig::http2_ = false`, so cleartext `h2c` is
  deliberately disabled on hardened listeners while HTTP/2 over TLS remains available through ALPN
  `h2` when the engine advertises it.
- Fuzz harnesses (`-DJSPRONET_BUILD_FUZZERS=ON -DCMAKE_CXX_COMPILER=clang++`):
  `FuzzHttpRequestParser`, `FuzzWebSocketHandshake`, `FuzzWebSocketProtocol`,
  `FuzzSecurityParsers`. Run each for at least 24 hours before a public launch and on every change
  to parsers or `Security.cpp`.
- `scripts/security_probes_secure.py` can be run locally against a built
  `security_server_secure --port N --secret S` (add `--tls --origin https://localhost:N` and
  `--tls-cert/--tls-key` or `--pfx/--pfx-password` on the server for the TLS edition).

Before opening the port, run the external suite against the release build with your actual
`SecurityOptions` (hosts, origins, secret length, rate limits), confirm all probes pass and the
server log contains no secret, then commission an independent penetration test.

## 9. Penetration-test checklist

- [ ] `Host` header allow-list: foreign/missing/duplicate `Host` rejected (`400`/`421`).
- [ ] HTTP request smuggling shapes: duplicate/conflicting `Content-Length`, `Transfer-Encoding`
      with `Content-Length`, obs-fold, bare LF, NUL bytes, absolute-form targets.
- [ ] Oversized header/body/trailer/chunked bodies refused without buffering past limits.
- [ ] Slowloris / slow POST / slow read: deadlines close connections; server stays responsive.
- [ ] WebSocket: unmasked client frames, fragmented messages, compression bomb beyond inflated
      limit, oversized message -> 1009 close and connection teardown; server survives.
- [ ] WebSocket origin policy: foreign `Origin` refused even with valid cookie/secret; missing
      origin allowed only when configured; CSWSH attempts fail.
- [ ] Auth: missing/wrong/rotated secret -> `401`; forged/expired/revoked session cookie -> `401`;
      `?token=` redacted from logs; bearer/header/query acceptance matrix.
- [ ] Rate limiting per client (XFF ignored unless from trusted proxy; spoofed prefix ignored),
      `/64` aggregation, `429` + `Retry-After`; bans/auto-ban return `403`.
- [ ] In-flight budget returns `503` + `Retry-After` and releases slots.
- [ ] Response headers on every response (including errors): CSP, X-Frame-Options, nosniff,
      Referrer-Policy, COOP/CORP, Permissions-Policy, Cache-Control, HSTS on TLS, X-Request-Id.
- [ ] TLS: TLS 1.0/1.1 refused, 1.2/1.3 accepted as configured; certificate reload picks up the new
      certificate without downtime (`ReloadTls`), failed reload keeps old certificate; mTLS rejects
      missing/untrusted client certificates (OpenSSL engine with `client_ca_file_`).
- [ ] HTTP/2 over TLS: the engine advertises `{"h2", "http/1.1"}` (build with
      `JSPRONET_HTTP2=ON`; the constructor rejects `"h2"` otherwise); ALPN selects `h2` and requests
      are served over HTTP/2 on both the OpenSSL and Schannel engines; an HTTP/1.1-only client falls
      back to HTTP/1.1; cleartext `h2c` is not served by `Secure` (`http2_` is `false`).
- [ ] PROXY protocol: spoofed/malformed headers rejected with `400`; client address propagated.
- [ ] Access log: JSON valid, secrets absent, rotation works, permission of log file restrictive.
- [ ] Direct exposure: port scan shows only TLS port; certificate chain valid; no debug endpoints.
- [ ] Sanitizer runs (ASan/UBSan/TSan) and fuzzers clean; dependency versions current (llhttp,
      wslay, nghttp2, OpenSSL/Schannel).

## 9b. Commissioning an independent penetration test

1. **Scope and rules of engagement**: define target hostnames/ports, profiles (`REVERSE_PROXY`
   and/or `DIRECT`), your real `SecurityOptions` (allowed hosts/origins, secret length, rate
   limits), test window, emergency contact, and whether production data is involved (prefer a
   staging clone). Written authorisation is required before scanning.
2. **Build the artefact**: Release build of your server, same compiler flags and dependency
   versions as production, with the hardened configuration. Provide the tester the built binary
   (or a staging endpoint), TLS certificate details, and a test secret.
3. **Provide the checklist**: use section 9 above as the baseline test plan; add application
   routes, authentication flows and any custom guard/session store behaviour.
4. **Choose the provider**: an independent firm or a reputable platform-backed tester; avoid
   testing only with automated scanners — require manual HTTP desync, WebSocket, session and
   logic testing (OWASP WSTG + MASTG-style methodology, CVSS-scored findings).
5. **Run the automated portion first**: `scripts/security-stress.sh` against `security_server`
   and the hardened stages in `.github/workflows/security.yml` against `security_server_secure`
   (HTTP and TLS editions, slowhttptest, nikto, nmap, h2load, websocat); fix anything found before
   paying for manual testing.
6. **Triage**: require a report with reproduction steps, severity (Critical/High/Medium/Low),
   affected component and remediation advice. Re-test every Critical/High on a fixed build.
7. **Go/no-go**: no open Critical/High; Medium accepted in writing; findings added to the
   repository's issue tracker and regression tests added for each confirmed bug.

## 9c. Automated and manual free-scanner pass

**Automated (no action needed)**: `.github/workflows/security.yml` runs on every pull request and
push (fast probe suite) and on a weekly schedule (Sunday 05:43 UTC) plus on pushes to `master`
and manual dispatch (full scanner pass):

- `external-stress`: `security-stress.sh` against `security_server`; hardened probes HTTP + TLS
  against `security_server_secure`; slowhttptest, nikto, nmap, h2load, websocat.
- `external-scanners` (non-PR events): builds `security_server_secure` with the OpenSSL engine,
  installs pinned `nuclei`/`httpx` releases (checksum-verified) and `testssl.sh`/`sslscan`/`nmap`
  from the distribution, and runs `scripts/security-scan.sh`. Reports land in the
  `jspronet-security-stress-report` and `jspronet-security-scan-report` workflow artifacts.
- `notify-failure`: when a push or scheduled run fails, it opens (or comments on) a GitHub issue
  labelled `security-regression` with the failing job results and the run link, so a regression
  cannot be lost in a red run. GitHub also sends the usual failed-workflow notification.
- `.github/dependabot.yml` keeps the pinned GitHub Actions versions current weekly.
- `stress.yml` runs the libFuzzer harnesses (including `FuzzSecurityParsers`) daily for 5 minutes
  each and for almost six hours every Saturday, plus the load/soak harnesses.

**Manual**: `scripts/security-scan.sh` starts `security_server_secure` in HTTPS (`DIRECT`) mode
with a throwaway self-signed certificate, runs whichever of the free tools are installed and
finishes with `scripts/security_probes_secure.py` plus a liveness check. It exits non-zero when
a scanner reports legacy TLS versions, a missing TLS 1.2/1.3, nuclei critical/high findings, a
probe failure, a secret leak in server logs or a dead server:

```bash
# Build the hardened target on Linux / WSL / macOS (OpenSSL TLS engine):
cmake -S . -B build-security -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DJSPRONET_BUILD_TESTS=ON -DJSPRONET_HTTP2=ON
cmake --build build-security --target security_server_secure

chmod +x scripts/security-scan.sh
scripts/security-scan.sh --server build-security/security_server_secure --workdir scan-report
```

The script skips missing tools and still runs the built-in probes. Run the tools individually
against your own staging build when you want to tune flags:

```bash
# 1. Start the hardened target (TLS edition, DIRECT profile)
openssl req -x509 -newkey rsa:2048 -nodes -keyout server.key -out server.crt -days 2 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
SECRET="$(python3 -c 'import os; print(os.urandom(24).hex())')"
./build-security/security_server_secure --port 18443 --secret "$SECRET" \
  --tls-cert server.crt --tls-key server.key --alpn h2,http/1.1 \
  --rps 100000 --burst 100000 --ban-threshold 100000000 &

# 2. TLS configuration: protocols, ciphers, headers, known TLS issues
testssl.sh --quiet --color 0 --protocols --cipher-per-proto --headers -p 18443 127.0.0.1
sslscan --no-colour 127.0.0.1:18443

# 3. Service fingerprint and NSE scripts
nmap -sV -p 18443 --script ssl-enum-ciphers,http-headers 127.0.0.1

# 4. HTTP probe (status, title, tech) and template scanner
httpx -u https://127.0.0.1:18443/health -H "X-JSProNet-Auth: $SECRET" \
  -status-code -title -tech-detect
nuclei -u https://127.0.0.1:18443 -H "X-JSProNet-Auth: $SECRET" \
  -severity critical,high,medium -duc

# 5. Built-in raw probes (auth, headers, WebSocket, rate limit, liveness)
python3 scripts/security_probes_secure.py --port 18443 --secret "$SECRET" \
  --tls --tls-ca server.crt --origin https://localhost:18443
```

`testssl.sh` (https://github.com/drwetter/testssl.sh) and `sslscan` are shell/C tools; `httpx`
and `nuclei` are Go binaries (`go install github.com/projectdiscovery/httpx/cmd/httpx@latest`,
`go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` or GitHub releases). On
Windows, run them from WSL or a Linux VM/container; `nmap`, `openssl` and `python3` are also
available natively.

Generic scanners find generic issues (TLS versions/ciphers, missing headers, server banners,
known CVEs in dependencies). They do not understand the PROXY protocol, WebSocket framing or the
shared-secret flow — those are covered by `security_probes_secure.py`, `security_probes.py` and
the Catch2 suites. Treat scanner output as a checklist to review, not a pass/fail gate:
`security-scan.sh` only fails on built-in probe failures, secret leaks or a dead server.

### GCC static analyzer

The `GCC static analyzer` job in `.github/workflows/static-analysis.yml` builds the 20 protocol,
security and URL sources with GCC 14 `-fanalyzer` and `-Werror`. It is a strict gate: any analyzer
diagnostic that is not a documented GCC 14 false positive fails the job and the pull request. The
full compiler log is attached as the `jspronet-gcc-analyzer` artifact and summarized in the job
summary.

The known false positives and their narrow workarounds live in `CMakeLists.txt`
(`JSPRONET_GCC_ANALYZER`): GCC 14's `-Wanalyzer-use-of-uninitialized-value` fires inside
libstdc++ `std::string` move/SSO/allocator code and the fetched JSProCpp `Resolver<T>::Create()`
headers; `-Wanalyzer-malloc-leak` fires inside libstdc++ `std::unordered_map` bucket allocation.
The affected translation units either disable analyzer state merging
(`-fno-analyzer-state-merge`) or mute only the specific checker, while every other checker stays
fatal. A new warning anywhere else fails the build.

To reproduce locally on Ubuntu 24.04 with GCC 14:

```bash
cmake -S . -B build-analyzer -G Ninja \
  -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14 \
  -DCMAKE_BUILD_TYPE=Debug -DJSPRONET_BUILD_TESTS=OFF -DJSPRONET_BUILD_EXAMPLES=OFF \
  -DJSPRONET_CLANG_TIDY=OFF -DJSPRONET_CLANGD=OFF -DJSPRONET_GCC_ANALYZER=ON
cmake --build build-analyzer --target JSProNet --parallel 2
```

### curl-based smuggling / header probes

curl is fine for quick checks of how the parser answers malformed framing (use `--http1.1` and
`-i`; add `-k` for the self-signed TLS target). The expected answer for every smuggling shape is a
`400` (or the connection closed) — never a `200` that was parsed inconsistently:

```bash
H=(-H "Host: localhost" -H "X-JSProNet-Auth: $SECRET")
# Transfer-Encoding + Content-Length together (CL.TE / TE.CL)
curl -sS -i --http1.1 -k "${H[@]}" -H "Transfer-Encoding: chunked" -H "Content-Length: 4" \
  --data-binary $'0\r\n\r\n' https://127.0.0.1:18443/health
# Conflicting duplicate Content-Length
curl -sS -i --http1.1 -k "${H[@]}" -H "Content-Length: 4" -H "Content-Length: 5" \
  --data-binary 'abcde' https://127.0.0.1:18443/health
# Duplicate Host / foreign Host
curl -sS -i --http1.1 -k -H "Host: evil.example" https://127.0.0.1:18443/health
# Oversized body / header
curl -sS -i --http1.1 -k "${H[@]}" --data-binary "$(head -c 70000 /dev/zero | tr '\0' 'y')" \
  https://127.0.0.1:18443/health
# Path traversal shapes (should never return file contents)
curl -sS -i --http1.1 -k "${H[@]}" --path-as-is \
  "https://127.0.0.1:18443/../../../../etc/passwd"
```

curl normalises some malformed requests (bare LF, obs-fold, NUL bytes), so those shapes are
better sent from a raw socket: `scripts/security_probes.py` already does this (it covers TE+CL,
duplicate Content-Length, oversized headers/bodies, traversal and WebSocket framing), and the
`FuzzHttpRequestParser`/`FuzzWebSocketProtocol` harnesses explore the same parser surface
systematically. For a raw one-off:

```bash
python3 - <<'PY'
import socket
s = socket.create_connection(("127.0.0.1", 18443))
s.sendall(b"POST /health HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc")
print(s.recv(4096)[:200])
PY
```

## 9d. Local OSS-Fuzz-style fuzzing

The libFuzzer harnesses live in `fuzz/` and run daily in `.github/workflows/stress.yml`
(5 minutes per target daily, 5 h 50 min on Saturdays). To run them locally:

```bash
sudo apt-get install -y clang cmake ninja-build libssl-dev   # Linux/WSL
cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=Debug -DJSPRONET_BUILD_TESTS=OFF -DJSPRONET_BUILD_FUZZERS=ON
cmake --build build-fuzz --target FuzzSecurityParsers

mkdir -p fuzz-corpus/FuzzSecurityParsers
./build-fuzz/FuzzSecurityParsers fuzz-corpus/FuzzSecurityParsers \
  -max_total_time=3600 -rss_limit_mb=2048 -print_final_stats=1
```

Repeat for `FuzzHttpRequestParser`, `FuzzWebSocketHandshake` and `FuzzWebSocketProtocol`. The
first argument is the corpus directory: libFuzzer writes newly discovered inputs there, so keep it
between runs (the CI caches it the same way). A crash writes `crash-*` into the corpus directory
and the process exits non-zero; reproduce with `./build-fuzz/<target> <crash-file>`.

### OSS-Fuzz integration

The OSS-Fuzz project definition for upstream submission lives under `.github/oss-fuzz/jspronet/`
(`project.yaml`, `Dockerfile`, `build.sh`). It builds the same four harnesses with the OSS-Fuzz
toolchain and links them against `$LIB_FUZZING_ENGINE`; enable it from the library's CMake with
`-DJSPRONET_BUILD_FUZZERS=ON -DJSPRONET_OSSFUZZ=ON`. The OSS-Fuzz `build.sh` also packages one
`<target>_seed_corpus.zip` per harness.

To reproduce the OSS-Fuzz build locally with the checked-in image and the working tree:

```bash
docker build -t jspronet-oss-fuzz .github/oss-fuzz/jspronet
docker run --rm -e FUZZING_LANGUAGE=c++ \
  -v "$PWD:/src/jspronet:ro" -v "$PWD/oss-fuzz-out:/out" jspronet-oss-fuzz
docker run --rm -v "$PWD/oss-fuzz-out:/out:ro" --entrypoint bash jspronet-oss-fuzz \
  -c '/out/FuzzHttpRequestParser -runs=100'
```

### ClusterFuzzLite integration

Upstream OSS-Fuzz declined the initial project submission because JSProNet does not yet have the
wide user base OSS-Fuzz targets; the maintainer suggested ClusterFuzzLite, the self-hosted CI
version of the same fuzzing stack. The checked-in `.clusterfuzzlite/` directory (`project.yaml`,
`Dockerfile`, `build.sh`) plus `.dockerignore` build the same four harnesses with the
ClusterFuzzLite toolchain (AddressSanitizer, UndefinedBehaviorSanitizer and coverage builds), and
`.github/workflows/cflite_*.yml` run them on GitHub Actions:

- `cflite_pr.yml` fuzzes pull requests (code-change mode, 10 minutes per sanitizer, shared
  between the targets). A reproducible crash introduced by the PR fails the job and its testcase
  and stack trace are uploaded as a `crashes-<target>` artifact.
- `cflite_batch.yml` fuzzes `master` daily in batch mode under AddressSanitizer (1 hour total,
  shared between the four targets) and uploads each target's corpus as a
  `cifuzz-corpus-<target>` artifact. UndefinedBehaviorSanitizer runs in PR fuzzing and in the
  existing nightly Stress workflow, not in batch mode.
- `cflite_build.yml` uploads the sanitized builds on every push to `master`, so PR fuzzing can
  distinguish a newly introduced crash from a pre-existing one.
- `cflite_cron.yml` prunes the corpus daily and publishes a coverage report weekly.

The seed corpus lives in `.clusterfuzzlite/corpus/` instead of `fuzz/corpus/`: the latter is stored
as Git LFS pointers and ClusterFuzzLite clones the repository without `git-lfs`. No repository
secrets or storage repository are required; corpora, coverage, builds and crash artifacts use the
repository's GitHub Actions artifacts, retained for the platform's default artifact lifetime. An
optional external storage repository can be enabled later by setting `storage-repo` and
`PERSONAL_ACCESS_TOKEN`.

To reproduce the ClusterFuzzLite build locally:

```bash
docker build -f .clusterfuzzlite/Dockerfile -t jspronet-cfl .
docker run --rm --entrypoint bash -e SANITIZER=address -e FUZZING_ENGINE=libfuzzer \
  -e FUZZING_LANGUAGE=c++ -e CIFUZZ=True -v "$PWD/cfl-out:/out" jspronet-cfl -c compile
docker run --rm -v "$PWD/cfl-out:/out:ro" --entrypoint bash jspronet-cfl \
  -c 'mkdir -p /tmp/c && unzip -q /out/FuzzHttpRequestParser_seed_corpus.zip -d /tmp/c && /out/FuzzHttpRequestParser -runs=100 /tmp/c'
```

## 10. Known limitations

- mTLS is implemented in the OpenSSL engine (`client_ca_file_` / `require_client_cert_`); the
  Schannel server engine currently does not request client certificates.
- HTTP/2 over TLS is negotiated through ALPN (`h2`) by both the OpenSSL and the Schannel server
  engines when built with `JSPRONET_HTTP2=ON` and configured with `alpn_protocols_ = {"h2",
  "http/1.1"}` (the default is `{"http/1.1"}`, HTTP/1.1 only). Without HTTP/2 support the engines
  reject a list containing `"h2"` at construction, so a server never negotiates a protocol it does
  not serve. The TLS engines are driven by the readiness poller; combining TLS with an I/O
  completion port is not supported by the built-in engines. HTTP/3, `Upgrade: h2c` and WebSocket
  over HTTP/2 (RFC 8441) are not implemented.
- PROXY protocol support is v1 only and is intended for a trusted L4 load balancer in front of the
  listener.
- In-process rate limiting/bans protect the application; volumetric DDoS protection must be at the
  network edge or provider.
- Sessions are in-memory; a restart invalidates them. Multi-instance deployments need sticky
  sessions at the proxy or an external session store (not provided).
- `Exposure::LAN` serves clear HTTP and admits same-origin browsers without a secret: it is for
  trusted private networks only. `LocalHostAddresses()` reports IPv4 literals from active,
  non-loopback adapters; IPv6 addresses and link-local interfaces are not included in the automatic
  list.
