#!/usr/bin/env python3
"""Raw-socket probes for the hardened policy server (`security_server_secure`).

Exercises the reverse-proxy profile installed by `transport::Secure`:
  * shared-secret admission (header, bearer, query token, wrong/missing -> 401)
  * session cookie bootstrap and reuse
  * security response headers and request identifiers
  * Host allow-list, WebSocket origin policy and credential checks
  * WebSocket echo and oversized-message rejection
  * rate limiting (429 + Retry-After) and server liveness after the flood
    (skipped with --no-rate-limit when the target intentionally disables throttling for scanners)

Usage: security_probes_secure.py --port N [--secret S] [--secret-header X-JSProNet-Auth]
                                  [--no-rate-limit]
Exits non-zero when any check fails.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import socket
import ssl
import struct
import sys
import time

DEFAULT_SECRET = "0123456789abcdef-security-target-secret"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SESSION_COOKIE = "jspronet_session"
HEALTH_PATH = "/health"
MAX_MESSAGE_BYTES = 1024 * 1024
USE_TLS = False
TLS_CA_FILE: str | None = None
ALLOWED_ORIGIN = "https://localhost"
EXPECT_RATE_LIMIT = True


def make_tls_context() -> ssl.SSLContext:
    """Client context verifying the server against the configured CA (or the system store)."""
    context = ssl.create_default_context(cafile=TLS_CA_FILE)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class Checker:
    """Collects pass/fail results and prints one line per check."""

    def __init__(self) -> None:
        self.failures: list[str] = []
        self.passed = 0

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        if condition:
            self.passed += 1
            print(f"  PASS  {name}")
        else:
            self.failures.append(name)
            print(f"  FAIL  {name}  {detail}")


def connect(port: int, timeout: float = 5.0) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    if USE_TLS:
        context = make_tls_context()
        return context.wrap_socket(sock, server_hostname="localhost")
    return sock


def request(port: int, raw: bytes) -> bytes:
    """Send `raw` and read until the peer closes (Connection: close is always used)."""
    with connect(port) as sock:
        sock.sendall(raw)
        chunks: list[bytes] = []
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def status_of(response: bytes) -> int:
    try:
        return int(response.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 0


def header_of(response: bytes, name: str) -> str | None:
    head = response.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            if key.strip().lower() == name.lower():
                return value.strip()
    return None


def body_of(response: bytes) -> bytes:
    if b"\r\n\r\n" not in response:
        return b""
    return response.split(b"\r\n\r\n", 1)[1]


def cookie_of(response: bytes) -> str | None:
    set_cookie = header_of(response, "Set-Cookie")
    if not set_cookie or "=" not in set_cookie:
        return None
    return set_cookie.split(";", 1)[0].split("=", 1)[1]


def masked_text_frame(payload: bytes) -> bytes:
    mask = b"\x11\x22\x33\x44"
    frame = bytearray([0x81])
    length = len(payload)
    if length <= 125:
        frame.append(0x80 | length)
    elif length <= 0xFFFF:
        frame.append(0x80 | 126)
        frame += struct.pack(">H", length)
    else:
        frame.append(0x80 | 127)
        frame += struct.pack(">Q", length)
    frame += mask
    frame += bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(frame)


def read_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def read_head(sock: socket.socket) -> bytes:
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(4096)
        if not chunk:
            break
        head += chunk
    return head


def ws_handshake(port: int, headers: list[str]) -> tuple[int, socket.socket | None]:
    key = base64.b64encode(b"0123456789abcdef").decode()
    lines = [
        "GET / HTTP/1.1",
        "Host: localhost",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
        *headers,
        "",
        "",
    ]
    sock = connect(port)
    sock.sendall("\r\n".join(lines).encode())
    head = read_head(sock)
    status = status_of(head)
    if status != 101:
        sock.close()
        return status, None

    # RFC 6455 handshake accept token: SHA-1 base64 of key + GUID, not used for security.
    expected = base64.b64encode(
        hashlib.sha1((key + WS_GUID).encode(), usedforsecurity=False).digest()
    ).decode()
    accept = header_of(head, "Sec-WebSocket-Accept")
    if accept != expected:
        raise RuntimeError(f"unexpected Sec-WebSocket-Accept {accept!r}")
    return status, sock


def get(port: int, path: str, headers: dict[str, str] | None = None) -> bytes:
    lines = [f"GET {path} HTTP/1.1", "Host: localhost", "Connection: close"]
    for key, value in (headers or {}).items():
        lines.append(f"{key}: {value}")
    lines += ["", ""]
    return request(port, "\r\n".join(lines).encode())


def probe_refusal(checker: Checker, response: bytes) -> None:
    checker.check("anonymous request is refused (401)", status_of(response) == 401,
                  f"status {status_of(response)}")
    checker.check("refusal carries a bearer challenge",
                  header_of(response, "WWW-Authenticate") == 'Bearer realm="jspronet"')
    checker.check("refusal carries X-Content-Type-Options",
                  header_of(response, "X-Content-Type-Options") == "nosniff")
    checker.check("refusal carries X-Frame-Options",
                  header_of(response, "X-Frame-Options") == "DENY")
    checker.check("refusal carries Cache-Control: no-store",
                  header_of(response, "Cache-Control") == "no-store")
    checker.check("refusal carries an X-Request-Id",
                  bool(header_of(response, "X-Request-Id")))
    checker.check("refusal does not mint a session",
                  header_of(response, "Set-Cookie") is None)


def probe_response_headers(checker: Checker, response: bytes) -> None:
    checker.check("response carries a Content-Security-Policy",
                  bool(header_of(response, "Content-Security-Policy")))
    checker.check("response carries a Permissions-Policy",
                  bool(header_of(response, "Permissions-Policy")))
    checker.check("response carries Cross-Origin-Opener-Policy",
                  header_of(response, "Cross-Origin-Opener-Policy") == "same-origin")
    checker.check("response carries Referrer-Policy",
                  header_of(response, "Referrer-Policy") == "no-referrer")
    checker.check("response carries an X-Request-Id",
                  bool(header_of(response, "X-Request-Id")))


def probe_authentication(checker: Checker, port: int, secret: str, secret_header: str) -> str:
    print("authentication")
    anonymous = get(port, HEALTH_PATH)
    probe_refusal(checker, anonymous)
    probe_response_tls(checker, anonymous)

    wrong = get(port, HEALTH_PATH, {secret_header: "wrong-secret-value-0000"})
    checker.check("wrong secret is refused (401)", status_of(
        wrong) == 401, f"status {status_of(wrong)}")

    authorized = get(port, HEALTH_PATH, {secret_header: secret})
    checker.check("proxy-injected secret is accepted (200)", status_of(authorized) == 200,
                  f"status {status_of(authorized)}")
    checker.check("health body is returned", body_of(
        authorized) == b'{"status":"ok"}')
    probe_response_headers(checker, authorized)
    probe_response_tls(checker, authorized)
    checker.check("successful auth mints a session cookie",
                  bool(cookie_of(authorized)))

    echoed = get(port, HEALTH_PATH, {
                 secret_header: secret, "X-Request-Id": "edge-42"})
    checker.check("well-formed X-Request-Id is echoed",
                  header_of(echoed, "X-Request-Id") == "edge-42")

    hostile_id = get(port, HEALTH_PATH, {
                     secret_header: secret, "X-Request-Id": "bad id <script>"})
    replacement = header_of(hostile_id, "X-Request-Id") or ""
    checker.check("malformed X-Request-Id is replaced", len(replacement) == 32)

    bearer = get(port, HEALTH_PATH, {"Authorization": f"Bearer {secret}"})
    checker.check("bearer token is accepted", status_of(
        bearer) == 200, f"status {status_of(bearer)}")

    bootstrap = get(port, f"{HEALTH_PATH}?token={secret}")
    checker.check("query token bootstraps a session",
                  status_of(bootstrap) == 200 and bool(cookie_of(bootstrap)))

    session_id = cookie_of(authorized) or ""
    if session_id:
        reused = get(port, HEALTH_PATH, {
                     "Cookie": f"{SESSION_COOKIE}={session_id}"})
        checker.check("session cookie is accepted without the secret",
                      status_of(reused) == 200)
        checker.check("valid session cookie is not reissued",
                      header_of(reused, "Set-Cookie") is None)
        forged = get(port, HEALTH_PATH, {
                     "Cookie": f"{SESSION_COOKIE}=" + "0" * 64})
        checker.check("forged session cookie is refused",
                      status_of(forged) == 401)
    return session_id


def probe_hosts(checker: Checker, port: int, secret: str, secret_header: str) -> None:
    print("host policy")
    wrong_host = request(
        port,
        b"GET /health HTTP/1.1\r\nHost: evil.example\r\n"
        + secret_header.encode()
        + b": "
        + secret.encode()
        + b"\r\nConnection: close\r\n\r\n",
    )
    checker.check("foreign Host is rejected", status_of(wrong_host) != 200,
                  f"status {status_of(wrong_host)}")


def probe_upgrade_refusals(checker: Checker, port: int, secret: str, secret_header: str) -> None:
    status, sock = ws_handshake(port, [])
    checker.check("upgrade without credentials is refused (401)",
                  status == 401, f"status {status}")
    if sock:
        sock.close()

    status, sock = ws_handshake(
        port, [f"{secret_header}: {secret}", "Origin: https://evil.example"])
    checker.check("upgrade from a foreign origin is refused (403)",
                  status == 403, f"status {status}")
    if sock:
        sock.close()


def probe_response_tls(checker: Checker, response: bytes) -> None:
    if not USE_TLS:
        return
    checker.check(
        "TLS responses carry HSTS",
        header_of(response, "Strict-Transport-Security") == "max-age=31536000; includeSubDomains",
    )


def probe_websocket_echo(checker: Checker, sock: socket.socket) -> None:
    sock.sendall(masked_text_frame(b"hello-secure"))
    head = read_exact(sock, 2)
    payload = read_exact(sock, len(b"hello-secure")) if len(head) == 2 else b""
    checker.check("masked text frame is echoed", payload ==
                  b"hello-secure", f"{payload!r}")

    # Oversized message (hardened limit + 1): the stream rejects it and the connection ends.
    oversize = masked_text_frame(b"y" * (MAX_MESSAGE_BYTES + 1))
    try:
        sock.sendall(oversize)
    except OSError:
        pass

    remainder = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            remainder += chunk
    except OSError:
        pass
    checker.check("oversized WebSocket message is not echoed", b"yyyy" not in remainder,
                  f"tail {remainder[:32]!r}")


def probe_websocket(checker: Checker, port: int, secret: str, secret_header: str) -> None:
    print("websocket policy")
    probe_upgrade_refusals(checker, port, secret, secret_header)

    status, sock = ws_handshake(
        port, [f"{secret_header}: {secret}", f"Origin: {ALLOWED_ORIGIN}"])
    checker.check("allowed origin with secret upgrades (101)",
                  status == 101, f"status {status}")
    if sock:
        if status == 101:
            probe_websocket_echo(checker, sock)
        sock.close()


def probe_abuse(checker: Checker, port: int, secret: str, secret_header: str) -> None:
    print("abuse controls")
    if not EXPECT_RATE_LIMIT:
        # The target was started with throttling disabled so scanners are not limited; the
        # burst still has to be served without errors, and the liveness check below still runs.
        statuses = [status_of(get(port, HEALTH_PATH, {secret_header: secret})) for _ in range(80)]
        checker.check("burst is served when rate limiting is disabled",
                      all(status == 200 for status in statuses),
                      f"statuses {sorted(set(statuses))}")
    else:
        time.sleep(1.1)  # let the client bucket refill after the probes above
        limited = False
        retry_after = None
        for _ in range(80):
            response = get(port, HEALTH_PATH, {secret_header: secret})
            if status_of(response) == 429:
                limited = True
                retry_after = header_of(response, "Retry-After")
                break
        checker.check("sustained request burst is rate limited (429)", limited)
        checker.check("429 carries Retry-After", bool(retry_after))

    time.sleep(1.1)
    alive = get(port, HEALTH_PATH, {secret_header: secret})
    checker.check("server alive after hostile traffic", status_of(alive) == 200,
                  f"status {status_of(alive)}")


def main() -> int:
    global USE_TLS, ALLOWED_ORIGIN, TLS_CA_FILE, EXPECT_RATE_LIMIT

    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--secret", default=DEFAULT_SECRET)
    parser.add_argument("--secret-header", default="X-JSProNet-Auth")
    parser.add_argument("--tls", action="store_true", help="Connect over TLS (DIRECT profile)")
    parser.add_argument("--tls-ca", default=None, help="PEM CA certificate for the TLS target")
    parser.add_argument("--origin", default=ALLOWED_ORIGIN, help="Allowed WebSocket origin")
    parser.add_argument(
        "--no-rate-limit",
        action="store_true",
        help="Target disables rate limiting (scanner pass); expect the burst to be served",
    )
    args = parser.parse_args()
    USE_TLS = args.tls
    TLS_CA_FILE = args.tls_ca
    ALLOWED_ORIGIN = args.origin
    EXPECT_RATE_LIMIT = not args.no_rate_limit

    if USE_TLS:
        print("TLS mode enabled")

    checker = Checker()
    probe_authentication(checker, args.port, args.secret, args.secret_header)
    probe_hosts(checker, args.port, args.secret, args.secret_header)
    probe_websocket(checker, args.port, args.secret, args.secret_header)
    probe_abuse(checker, args.port, args.secret, args.secret_header)

    print(f"\n{checker.passed} passed, {len(checker.failures)} failed")
    if checker.failures:
        print("FAILED: " + ", ".join(checker.failures))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
