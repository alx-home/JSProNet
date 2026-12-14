#!/usr/bin/env python3
"""Raw-socket security probes for the JSProNet security target.

Standard library only, so it runs in CI without a pip install. Each probe states what a hardened
server should do and fails loudly when the server does something else.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import socket
import struct
import sys
import time

HOST = "127.0.0.1"


def connect(port: int, timeout: float = 3.0) -> socket.socket:
    return socket.create_connection((HOST, port), timeout=timeout)


def recv_until_closed(sock: socket.socket, deadline: float) -> bytes:
    data = b""
    while time.monotonic() < deadline:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        except OSError:
            break
        if not chunk:
            break
        data += chunk
    return data


def request(port: int, raw: bytes, timeout: float = 4.0) -> bytes:
    with connect(port, timeout) as sock:
        sock.sendall(raw)
        data = b""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                chunk = sock.recv(65536)
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            data += chunk
            head, sep, body = data.partition(b"\r\n\r\n")
            if sep:
                length = None
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":", 1)[1].strip() or b"0")
                if length is not None and len(body) >= length:
                    break
                if b"connection: close" in head.lower():
                    # Keep reading until EOF for close-delimited responses.
                    continue
        return data


def status_of(response: bytes) -> int:
    first = response.split(b"\r\n", 1)[0].decode("ascii", "replace")
    parts = first.split(" ")
    return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0


def ws_upgrade(port: int, origin: str | None, path: str = "/ws") -> bytes:
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: localhost:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    if origin is not None:
        lines.append(f"Origin: {origin}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    response = request(port, raw, timeout=3.0)
    return response


def ws_masked_text(payload: bytes) -> bytes:
    mask = os.urandom(4)
    header = bytearray([0x81])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header += struct.pack("!H", length)
    else:
        header.append(0x80 | 127)
        header += struct.pack("!Q", length)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + mask + masked


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--header-timeout", type=float, default=2.0)
    parser.add_argument("--body-timeout", type=float, default=3.0)
    parser.add_argument("--idle-timeout", type=float, default=5.0)
    args = parser.parse_args()
    port = args.port

    failures: list[str] = []
    passed = 0

    def check(name: str, condition: bool, detail: str = "") -> None:
        nonlocal passed
        if condition:
            passed += 1
            print(f"  PASS  {name}")
        else:
            failures.append(name)
            print(f"  FAIL  {name}  {detail}")

    def alive() -> bool:
        return status_of(
            request(
                port, b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        ) == 200

    print("raw HTTP probes")
    check(
        "GET /health returns 200",
        status_of(request(
            port, b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")) == 200,
    )

    response = request(
        port, b"GET /health HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
    check("foreign Host is rejected (DNS rebinding)", status_of(
        response) == 400, f"status {status_of(response)}")

    response = request(port, b"GET /health HTTP/1.1\r\n\r\n")
    check("missing Host is rejected", status_of(response)
          == 400, f"status {status_of(response)}")

    oversized = b"GET /health HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + \
        b"a" * 9000 + b"\r\n\r\n"
    response = request(port, oversized)
    check(
        "oversized header block is refused",
        status_of(response) in (413, 431, 400),
        f"status {status_of(response)}",
    )
    check("server alive after oversized headers", alive())

    response = request(
        port,
        b"POST /api/data HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n",
    )
    check(
        "body over the limit is refused (413)",
        status_of(response) in (413, 400),
        f"status {status_of(response)}",
    )
    check("server alive after oversized body", alive())

    response = request(
        port,
        b"POST /api/data HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
    )
    check(
        "Transfer-Encoding + Content-Length is rejected (smuggling)",
        status_of(response) in (400, 501) or response == b"",
        f"status {status_of(response)} bytes {len(response)}",
    )

    response = request(
        port,
        b"POST /api/data HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcde",
    )
    check(
        "conflicting duplicate Content-Length is rejected",
        status_of(response) in (400, 501) or response == b"",
        f"status {status_of(response)}",
    )

    for label, target in (
        ("plain ..", "/../../../../etc/passwd"),
        ("encoded ..", "/..%2f..%2f..%2fetc%2fpasswd"),
    ):
        response = request(
            port, f"GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
        )
        check(
            f"path traversal does not leak files ({label})",
            b"root:" not in response and b"root:x:" not in response,
            f"status {status_of(response)}",
        )

    print("WebSocket origin and framing probes")
    key_response = ws_upgrade(port, f"http://localhost:{port}")
    check("upgrade with the same origin is accepted (101)", status_of(
        key_response) == 101, f"status {status_of(key_response)}")
    check("server alive after WebSocket probes", alive())

    evil = ws_upgrade(port, "http://evil.example")
    check("upgrade with a foreign Origin is refused (403)",
          status_of(evil) == 403, f"status {status_of(evil)}")

    no_origin = ws_upgrade(port, None)
    check("upgrade without Origin is refused (403)", status_of(
        no_origin) == 403, f"status {status_of(no_origin)}")

    # Complete the handshake, echo a masked text frame, then send an oversized frame.
    if status_of(key_response) == 101:
        with connect(port) as sock:
            raw_key = base64.b64encode(os.urandom(16)).decode()
            request_bytes = (
                f"GET /ws HTTP/1.1\r\nHost: localhost:{port}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {raw_key}\r\n"
                f"Sec-WebSocket-Version: 13\r\nOrigin: http://localhost:{port}\r\n\r\n"
            ).encode()
            sock.sendall(request_bytes)
            sock.settimeout(3)
            handshake = sock.recv(4096)
            expected = base64.b64encode(
                hashlib.sha1(
                    (raw_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            )
            accept_line = b"sec-websocket-accept: " + expected.lower()
            check(
                "handshake carries the RFC 6455 accept digest",
                b"101" in handshake.split(b"\r\n", 1)[
                    0] and accept_line in handshake.lower(),
            )
            sock.sendall(ws_masked_text(b"security-probe"))
            echo = recv_until_closed(sock, time.monotonic() + 0.5)
            check("masked text frame is echoed", echo.endswith(
                b"security-probe"), repr(echo[:80]))

        # Oversized message: 70 KiB > ws_message_bytes 64 KiB. The connection must not stay usable.
        with connect(port) as sock:
            raw_key = base64.b64encode(os.urandom(16)).decode()
            sock.sendall(
                (
                    f"GET /ws HTTP/1.1\r\nHost: localhost:{port}\r\nUpgrade: websocket\r\n"
                    f"Connection: Upgrade\r\nSec-WebSocket-Key: {raw_key}\r\n"
                    f"Sec-WebSocket-Version: 13\r\nOrigin: http://localhost:{port}\r\n\r\n"
                ).encode()
            )
            sock.settimeout(3)
            sock.recv(4096)
            sock.sendall(ws_masked_text(b"x" * (70 * 1024)))
            closed = b""
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    break
                except OSError:
                    chunk = b""
                if not chunk:
                    closed = b""
                    break
                closed += chunk
            check(
                "oversized WebSocket message closes the connection",
                closed == b"",
                f"received {len(closed)} bytes",
            )

    print("trickle and idle deadline probes")

    def trickle(raw_prefix: bytes, chunk: bytes, interval: float, limit: float, timeout: float) -> float:
        with connect(port, timeout=timeout + 3) as sock:
            sock.sendall(raw_prefix)
            started = time.monotonic()
            deadline = started + limit
            try:
                while time.monotonic() < deadline:
                    time.sleep(interval)
                    sock.sendall(chunk)
                    sock.setblocking(False)
                    try:
                        data = sock.recv(65536)
                        if data == b"":
                            return time.monotonic() - started
                    except BlockingIOError:
                        pass
                    except OSError:
                        return time.monotonic() - started
                    finally:
                        sock.setblocking(True)
            except OSError:
                return time.monotonic() - started
            return float("inf")

    elapsed = trickle(
        b"GET /health HTTP/1.1\r\nHost: localhost\r\nX-Trickle: ",
        b"a",
        interval=0.35,
        limit=args.header_timeout + 4.0,
        timeout=args.header_timeout,
    )
    check(
        "slowloris trickle is closed at the header deadline",
        elapsed <= args.header_timeout + 2.5,
        f"elapsed {elapsed:.1f}s",
    )
    check("server alive after slowloris trickle", alive())

    elapsed = trickle(
        b"POST /api/data HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n",
        b"a",
        interval=0.35,
        limit=args.body_timeout + 5.0,
        timeout=args.body_timeout,
    )
    check(
        "slow body trickle is closed at the body deadline",
        elapsed <= args.body_timeout + 3.5,
        f"elapsed {elapsed:.1f}s",
    )
    check("server alive after slow body trickle", alive())

    # Keep-alive idle timeout: a completed request, then silence must close the connection.
    with connect(port, timeout=args.idle_timeout + 3) as sock:
        started = time.monotonic()
        sock.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        sock.settimeout(2)
        response = sock.recv(65536)
        check("keep-alive request is answered without close",
              b"200 OK" in response and b"connection: close" not in response.lower())
        closed = False
        deadline = started + args.idle_timeout + 3.5
        while time.monotonic() < deadline:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            except OSError:
                closed = True
                break
            if not chunk:
                closed = True
                break
        elapsed = time.monotonic() - started
        check(
            "idle keep-alive connection is closed at the idle deadline",
            closed and args.idle_timeout - 1.0 <= elapsed <= args.idle_timeout + 3.0,
            f"closed={closed} elapsed {elapsed:.1f}s",
        )

    check("server alive at the end", alive())

    print(f"{passed} passed, {len(failures)} failed")
    if failures:
        for name in failures:
            print(f"  - {name}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
