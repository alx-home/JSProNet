# JSProNet examples

Two small, self-contained programs built only on JSProNet's public API (no test harness, no
internal headers):

| Target | Source | What it shows |
| --- | --- | --- |
| `jspronet_example_rest_api` | [`rest_api.cpp`](rest_api.cpp) | A REST API over [`alx-home/json`](https://github.com/alx-home/json) typed structs, a thread-safe in-memory store, JSON error bodies, and a `/ws` WebSocket echo endpoint. Wired through `transport::Secure`, so the loopback-only listener, rate limiting, `Host`/`Origin` checks, security headers and JSON access log are active. |
| `jspronet_example_websocket_client` | [`websocket_client.cpp`](websocket_client.cpp) | A native WebSocket client that dials an endpoint, sends `N` text messages, checks every echoed reply, and reports connection/TLS errors. Works for `ws://` and `wss://`. |

Reverse-proxy templates for the `reverse-proxy` exposure profile live in
[`reverse-proxy/`](reverse-proxy): [`Caddyfile`](reverse-proxy/Caddyfile),
[`nginx.conf`](reverse-proxy/nginx.conf) and [`traefik.yml`](reverse-proxy/traefik.yml).

## Build in five minutes

The examples build in two ways.

### A. As part of JSProNet (already checked out)

Requirements are the same as for JSProNet itself: CMake 3.20+, Ninja, and a C++23 compiler
(GCC 14+, Clang 20+ on Linux, MSVC or clang-cl on Windows). On Linux pass `-DCMAKE_CXX_COMPILER=g++-14`
(or `clang++-20`) when the default compiler is older. On Windows run the commands from a Visual
Studio Developer PowerShell (or `cmd` after `vcvars64.bat`).

```powershell
# From the JSProNet repository root
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DJSPRONET_BUILD_TESTS=OFF -DJSPRONET_BUILD_EXAMPLES=ON
cmake --build build --target jspronet_example_rest_api jspronet_example_websocket_client
```

The examples are offline-friendly: pass `-DFETCHCONTENT_SOURCE_DIR_JSON=<path to alx-home/json>`
(and the other `FETCHCONTENT_SOURCE_DIR_*` overrides listed in the [Build wiki page](https://github.com/alx-home/JSProNet/wiki/Build#cache-variables))
when you already have the dependencies checked out. When `JSPRONET_CLANG_TIDY` / `JSPRONET_CLANGD`
are enabled (both default to `ON`), the example translation units go through clang-tidy and clangd
exactly like the library sources.

### B. Standalone CMake project

`examples/` is also a top-level CMake project. Run from the `examples/` folder: it fetches JSProNet
and alx-home/json with `FetchContent` and turns off JSProNet's tests and examples sub-builds.

```powershell
cd examples
cmake -S . -B build-examples -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-examples
```

`examples/CMakeLists.txt` pins alx-home/json to commit
`4e489fde296cf03216ced964748d248a8b51c194`. Pin JSProNet's `GIT_TAG` there too once you depend on
a frozen state. For offline or mirrored builds, point each dependency at a local checkout:

```powershell
cmake -S . -B build-examples -G Ninja -DCMAKE_BUILD_TYPE=Release `
  -DFETCHCONTENT_SOURCE_DIR_JSPRONET=<path to JSProNet> `
  -DFETCHCONTENT_SOURCE_DIR_JSON=<path to json> `
  -DFETCHCONTENT_SOURCE_DIR_JSPROCPP=<path to JSProCpp> `
  -DFETCHCONTENT_SOURCE_DIR_ALX_HOME_BUILD_TOOLS=<path to build_tools> `
  -DFETCHCONTENT_SOURCE_DIR_ALX_HOME_CPP_UTILS=<path to cpp_utils> `
  -DFETCHCONTENT_SOURCE_DIR_LLHTTP=<path to llhttp> `
  -DFETCHCONTENT_SOURCE_DIR_WSLAY=<path to wslay>
```

If alx-home/json is fetched on its own (outside this project), its dependency names are
`BUILD_TOOLS` and `CPP_UTILS`.

## Run the REST API locally

Start the server in one terminal (it prints `listening 8080` on stdout, diagnostics and the JSON
access log on stderr):

```powershell
./build/examples/jspronet_example_rest_api --port 8080
# Linux: ./build/examples/jspronet_example_rest_api --port 8080
# standalone layout: ./build-examples/jspronet_example_rest_api --port 8080
```

On Windows use `curl.exe` (the PowerShell `curl` alias is `Invoke-WebRequest`, which behaves
differently). In a second terminal:

```powershell
$base = "http://127.0.0.1:8080"

curl.exe -s $base/health
# {"status":"ok"}

curl.exe -s -i -X POST $base/api/items -H "Content-Type: application/json" -d '{"name":"widget","quantity":3}'
# HTTP/1.1 201 Created ... Location: /api/items/1
# {"id":"1","name":"widget","quantity":3}

curl.exe -s -X POST $base/api/items -d '{"name":"gadget","quantity":7}'
# {"id":"2","name":"gadget","quantity":7}

curl.exe -s $base/api/items
# {"items":[{"id":"1","name":"widget","quantity":3},{"id":"2","name":"gadget","quantity":7}]}

curl.exe -s $base/api/items/1
# {"id":"1","name":"widget","quantity":3}

curl.exe -s -X PUT $base/api/items/1 -d '{"name":"widget pro","quantity":10}'
# {"id":"1","name":"widget pro","quantity":10}

curl.exe -s -i -X DELETE $base/api/items/2
# HTTP/1.1 204 No Content

curl.exe -s -i $base/api/items/2
# HTTP/1.1 404 Not Found
# {"error":"item not found"}
```

In bash the bodies are simpler to quote with single quotes:
`curl -s -X POST http://127.0.0.1:8080/api/items -d '{"name":"widget","quantity":3}'`.

### Routes

| Method | Path | Success | Errors |
| --- | --- | --- | --- |
| `GET` | `/health` | `200 {"status":"ok"}` | |
| `GET` | `/api/items` | `200 {"items":[...]}` | |
| `POST` | `/api/items` | `201` item + `Location: /api/items/<id>` | `400` malformed body, `422` invalid values |
| `GET` | `/api/items/:id` | `200` item | `404 {"error":"item not found"}` |
| `PUT` | `/api/items/:id` | `200` updated item | `400` malformed body, `422` invalid values, `404` |
| `DELETE` | `/api/items/:id` | `204` no body | `404 {"error":"item not found"}` |
| `GET` | `/ws` (upgrade) | WebSocket echo: text stays text, binary stays binary | |

Routing failures from the handlers are JSON too: an unknown path answers
`404 {"error":"route not found"}` and a known path with the wrong method answers
`405 {"error":"method not allowed"}` with an `Allow` header. `HEAD` falls back to `GET`, and a query
string such as `/api/items?x=1` is ignored during routing.

### Error paths worth trying

```powershell
# 400: malformed JSON, trailing data, unknown/missing keys and wrong types all get one generic body
curl.exe -s -i -X POST $base/api/items -d '{"name":'
curl.exe -s -i -X POST $base/api/items -d '{"name":"a","quantity":1} trailing'
curl.exe -s -i -X POST $base/api/items -d '{"name":"a","quantity":1,"extra":2}'
# {"error":"invalid JSON body: expected an object with name (string) and quantity (integer)"}

# 422: syntactically valid, semantically invalid
curl.exe -s -i -X POST $base/api/items -d '{"name":"","quantity":1}'     # name must not be empty
curl.exe -s -i -X POST $base/api/items -d '{"name":"a","quantity":0}'    # quantity must be between 1 and 1000000
curl.exe -s -i -X POST $base/api/items -d '{"name":"a","quantity":99999999999999999999}'

# 405 + Allow
curl.exe -s -i -X PATCH $base/api/items/1
# HTTP/1.1 405 Method Not Allowed ... Allow: GET, PUT, DELETE
```

The 400 message is deliberately generic: `js::ParsingError::what()` quotes the input back, so the
handler never forwards it to the client. Validation is separate because alx-home/json checks syntax
and types only: an out-of-range integer saturates instead of failing, so `ValidateItem` enforces
the name length (1..128 printable bytes, no control characters) and the quantity range
(1..1000000).

### Security headers and rate limiting

Every response is hardened by the policy layer. For example:

```powershell
curl.exe -s -i $base/health
# X-Content-Type-Options: nosniff
# X-Frame-Options: DENY
# Referrer-Policy: no-referrer
# Content-Security-Policy: default-src 'self'; ...
# Permissions-Policy: ...
# Cross-Origin-Opener-Policy: same-origin
# Cross-Origin-Resource-Policy: same-origin
# Cache-Control: no-store
# X-Request-Id: <32 hex characters, or a valid client-supplied X-Request-Id echoed back>
```

In `local` exposure, `200` responses also mint a `jspronet_session` cookie (`HttpOnly`,
`SameSite=Strict`) when the client has no valid session yet; `201 Created` does not. `lan` exposure
does not require a shared secret for same-origin browser WebSockets and prints the discovered
adapter URLs on stderr; see [Local-network exposure](../docs/SECURITY_DEPLOYMENT.md#1-choose-an-exposure-profile).

The per-client token bucket can be made obvious from the command line:

```powershell
# Terminal 1
./build/examples/jspronet_example_rest_api --port 8080 --rps 1 --burst 2
# Terminal 2: two requests pass, then 429 with Retry-After: 1 until the bucket refills
1..5 | ForEach-Object { curl.exe -s -o NUL -w "%{http_code} " $base/health }
```

Rate-limited and rejected requests are answered by the policy layer before any handler runs, so
those responses are `text/plain` rather than JSON. Only the handlers' own responses are JSON.

## Run the WebSocket client

With `rest_api` running, in another terminal:

```powershell
./build/examples/jspronet_example_websocket_client --url ws://127.0.0.1:8080/ws --messages 3
# connected to ws://127.0.0.1:8080/ws
# sent: hello from jspronet #1
# recv: hello from jspronet #1
# ...
# done: 3 message(s) echoed
```

Options (`--url` defaults to `ws://127.0.0.1:8080/ws`, `--messages` to 3):

| Option | Effect |
| --- | --- |
| `--url URL` | `ws://` or `wss://` endpoint, for example `wss://api.example.com/ws` |
| `--token S` | Sends `Authorization: Bearer S` (the backend shared secret of a `reverse-proxy` profile) |
| `--header "Name: Value"` | Extra handshake header, repeatable (for example `Origin: ...` or `Cookie: ...`) |
| `--messages N` | Number of messages to send and check |
| `--ca-file FILE` | Trusted CA bundle for `wss://` (empty uses the system trust store: Windows Schannel or OpenSSL on Linux) |

Exit codes: `0` success, `1` connection/protocol/TLS error (the message uses
`TransportError::Describe()`), `2` bad command line. `ws://` needs no TLS engine; `wss://` uses
Schannel on Windows or OpenSSL on Linux when the library was built with TLS support.

### Origin and authentication rules in `local` exposure

The first thing to know is that the policy layer treats an upgrade with an `Origin` header
differently from an originless one:

- An **originless** upgrade (no `Origin`, no credential) is admitted: this is the native-tool case
  the client above exercises with default options.
- An upgrade **with** an `Origin` is treated as a browser: in `local` profile an origin is
  accepted when it is loopback (`http://127.0.0.1:...`, `http://localhost:...`, `https://...`) or
  derived from `allowed_hosts_`; any other origin is refused with `403 Forbidden origin`. An
  accepted origin still needs a credential (a session cookie or the shared secret), otherwise the
  upgrade is refused with `401 Unauthorized`.
- An originless upgrade **with** a credential (for example `--token anything`, even a wrong one)
  no longer qualifies as the unauthenticated native client in `local` profile; it is refused with
  `401 Unauthorized`. Do not pass `--token` in `local` mode.

A browser can drive `/ws` in `local` mode after bootstrapping a cookie from a same-loopback
origin:

```powershell
# Bootstrap a session cookie (200 mints one in local profile), then use it for the upgrade
$cookie = ((curl.exe -s -D - -o NUL $base/health) -match '^Set-Cookie:') -replace '^Set-Cookie:\s*', '' -replace ';.*$', ''
./build/examples/jspronet_example_websocket_client --url ws://127.0.0.1:8080/ws --header "Origin: http://127.0.0.1:8080" --header "Cookie: $cookie" --messages 2
```

From a browser console, `new WebSocket("ws://127.0.0.1:8080/ws")` sends the page's origin and
the browser attaches the `HttpOnly` cookie; a page served from `http://127.0.0.1:8080` (or another
loopback port) is accepted, a page hosted elsewhere is refused with `403`.

## Put it behind a reverse proxy (internet-facing)

`rest_api` never listens on a public interface by itself. For internet exposure, run it in the
`reverse-proxy` profile on loopback and put a TLS-terminating proxy in front of it:

```powershell
$env:JSPRONET_SECRET = "<a random secret of 16+ characters>"
./build/examples/jspronet_example_rest_api --exposure reverse-proxy --allowed-host api.example.com --secret $env:JSPRONET_SECRET --port 8080
# stdout: listening 8080
# stderr: rest_api: port=8080 exposure=proxy rps=20 burst=40 allowed_hosts=api.example.com
```

Startup fails fast when the profile requirements are not met: `--secret` shorter than 16 characters,
no `--allowed-host`, or a non-loopback bind. `--exposure direct` is rejected by the example because
it needs a TLS engine, which `rest_api` does not configure; see
[`docs/SECURITY_DEPLOYMENT.md`](../docs/SECURITY_DEPLOYMENT.md#3-direct-exposure) for `DIRECT`.

In this profile **every request and upgrade must present a credential**: the proxy-injected
`X-JSProNet-Auth` header, `Authorization: Bearer <secret>`, `?token=<secret>`, or a session cookie
minted earlier. You can exercise the backend directly on loopback, imitating the proxy:

```powershell
# 401 plain text + WWW-Authenticate: Bearer realm="jspronet" without a credential
curl.exe -s -i http://127.0.0.1:8080/health -H "Host: api.example.com"

# 400 plain text when the Host is not in --allowed-host
curl.exe -s -i http://127.0.0.1:8080/health -H "Host: evil.example.com" -H "X-JSProNet-Auth: $env:JSPRONET_SECRET"
# Request is addressed to an authority this server does not serve

# 200 JSON with the proxy header, or with the query token
curl.exe -s http://127.0.0.1:8080/api/items -H "Host: api.example.com" -H "X-JSProNet-Auth: $env:JSPRONET_SECRET"
curl.exe -s "http://127.0.0.1:8080/health?token=$env:JSPRONET_SECRET" -H "Host: api.example.com"
```

Then point the proxy at `127.0.0.1:8080` using the templates in [`reverse-proxy/`](reverse-proxy)
(see also the full runbook in [`docs/SECURITY_DEPLOYMENT.md`](../docs/SECURITY_DEPLOYMENT.md#2-reverse-proxy-templates)):

- [`reverse-proxy/Caddyfile`](reverse-proxy/Caddyfile) - `caddy run --config Caddyfile` with
  `JSPRONET_SECRET` exported. Caddy handles certificates and WebSocket upgrades; the `rate_limit`
  block needs the `caddy-ratelimit` plugin and can be removed.
- [`reverse-proxy/nginx.conf`](reverse-proxy/nginx.conf) - include inside `http { ... }`; replace
  `api.example.com`, the certificate paths and `REPLACE_WITH_SECRET`. On nginx older than 1.25.1
  use `listen 443 ssl http2;` instead of the two separate directives.
- [`reverse-proxy/traefik.yml`](reverse-proxy/traefik.yml) - Traefik dynamic file configuration.

Each template overwrites `X-JSProNet-Auth` (never forwards a client value), sets `Host` to the
public authority listed in `--allowed-host`, overwrites `X-Forwarded-For` with the real client
address (which the backend honours only from trusted loopback peers; `trusted_proxy_hops_` defaults
to 1 and reads from the right), and applies a body cap and rate limit at least as strict as the
backend's. Keep the listener on loopback; the firewall should never expose port 8080.

Through the proxy, the native client authenticates with `--token`:

```powershell
./build/examples/jspronet_example_websocket_client --url wss://api.example.com/ws --token $env:JSPRONET_SECRET --messages 3
```

The native client cannot override the `Host` header: it always sends the authority from `--url`.
Behind a proxy this is the public hostname the client dials (`wss://api.example.com/ws`), which
must be the one passed to `--allowed-host`. To test the `reverse-proxy` profile locally without a
proxy, either alias the chosen name to `127.0.0.1` (for example a `hosts` entry) or start the
backend with `--allowed-host 127.0.0.1` and dial `ws://127.0.0.1:8080/ws --token ...`. An upgrade
with an `Origin` header is checked against the proxy's origins (`https://<allowed-host>` and
`http://<allowed-host>`); a browser page on another site is refused with `403 Forbidden origin`.

### Access log

The policy layer writes one JSON object per exchange, for example:

```json
{"ts":1797857866878,"event":"http_access","method":"GET","target":"/ws","status":401,"bytes":852,"keep_alive":false,"client":"127.0.0.1"}
```

Query-string tokens are redacted (`/health?token=[redacted]`). Without `--log-file` the lines are
written to stderr alongside the startup diagnostics. With `--log-file FILE` they go to a rotating
file (`FILE`, `FILE.1` ... `FILE.5`, 10 MiB each by default) and stderr only keeps the startup
line. The shared secret is never printed or logged.

## How the JSON layer is used

`rest_api.cpp` maps plain structs to JSON with alx-home/json's reflection: each type declares a
`static constexpr js::Proto PROTOTYPE` listing the key and member pointer pairs, and `js::Pparse<T>`
/ `js::Stringify` do the rest.

```cpp
struct ItemInput {
   std::string  name_{};
   std::int64_t quantity_{0};

   [[maybe_unused]] static constexpr js::Proto PROTOTYPE{
     js::_{"name", &ItemInput::name_},
     js::_{"quantity", &ItemInput::quantity_},
   };
};
```

`[[maybe_unused]]` keeps clangd quiet: the trait that checks reflectability inspects
`PROTOTYPE` in an unevaluated context, so a strict compiler can report the static member as unused
even though the parser reads it. Details the example relies on:

- `js::Pparse<T>` returns the value plus the unparsed remainder; the example rejects a non-blank
  remainder so trailing garbage cannot be smuggled past the object.
- Parsing throws `js::ParsingError` on any mismatch (unknown key, missing required key, wrong type,
  bad number syntax); the example catches it and answers a fixed 400 message.
- `js::Parse`/`js::Pparse` ignore leading JSON whitespace, so an empty or whitespace-only body is
  rejected before parsing.
- The JSON layer validates syntax and types only, so domain checks live in `ValidateItem`.
- Request bodies come from `request.Raw().body_` on the buffered request path. `Request::BodySize()`
  is zero there.

## What is (and is not) configured here

- `transport::Secure` is always used, in `local`, `lan` or `reverse-proxy` exposure. It hardens
  limits (8 KiB headers, 64 KiB bodies, 1 MiB WebSocket messages), timeouts, connection caps and
  installs the request guard, response filter and access log (`lan` keeps `Limits::Default()` and
  regular timeouts for trusted local networks). Cleartext HTTP/2 (`h2c`) is disabled; HTTP/2 over
  TLS belongs to the proxy or to the `direct` profile.
- The example does not configure a TLS engine and therefore does not accept `--exposure direct`.
  See [`docs/SECURITY_DEPLOYMENT.md`](../docs/SECURITY_DEPLOYMENT.md) for the full deployment
  runbook, secret rotation, sessions and certificate reload.
- The WebSocket stream is a plain echo bounded by `ConfiguredLimits()`; there is no application
  protocol, ping or subprotocol negotiation in the example.
- The reverse-proxy templates are starting points, not audited configurations: review them for
  your proxy version and environment, and keep real secrets out of version control (the
  `REPLACE_WITH_SECRET` placeholder and the environment variables above are deliberate).

## Linting

Both example targets go through `jspronet_enable_clang_tidy()`, so when JSProNet is configured
with `JSPRONET_CLANG_TIDY=ON` (default) and `JSPRONET_CLANGD=ON` (default, LLVM 22+), clang-tidy
and clangd run on them as part of the build with the repository's `.clang-tidy`, in both the
sub-directory and the standalone project.
