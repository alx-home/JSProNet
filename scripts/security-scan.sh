#!/usr/bin/env bash
#
# Manual free-scanner pass against the hardened `security_server_secure` target.
#
# Complements `scripts/security-stress.sh` (which targets `security_server`): this script starts
# the transport::Secure-backed target in HTTPS mode (DIRECT profile) with a throwaway self-signed
# certificate and runs the common free scanners that are installed on the machine. Tools that are
# missing are skipped with a notice; the run still succeeds as long as the built-in probes pass.
#
# Tools (all free / open source):
#   testssl.sh       TLS/SSL configuration scanner (protocols, ciphers, headers, vulnerabilities)
#   sslscan          fast TLS protocol/cipher enumeration
#   nmap             service detection, ssl-enum-ciphers and http-headers NSE scripts
#   httpx            HTTP probe (status, title, tech detection, response headers)
#   nuclei           template-based vulnerability scanner (critical/high/medium)
#   python3          scripts/security_probes_secure.py raw probes (auth, headers, WS, rate limit)
#
# Prerequisites:
#   - an OpenSSL build of security_server_secure (Linux / WSL / macOS):
#       cmake -S . -B build-security -G Ninja -DCMAKE_BUILD_TYPE=Release \
#             -DJSPRONET_BUILD_TESTS=ON -DJSPRONET_HTTP2=ON
#       cmake --build build-security --target security_server_secure
#   - openssl (generates the throwaway certificate), python3
#   - optional: go install github.com/projectdiscovery/httpx/cmd/httpx@latest
#               go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
#               or GitHub releases; testssl.sh from https://github.com/drwetter/testssl.sh
#
# Usage:
#   scripts/security-scan.sh --server build-security/security_server_secure [--workdir DIR]
#                            [--port N] [--http]
#
# Exit status: 0 when the built-in probes pass and the server stays alive, 1 otherwise, 2 usage.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER=""
WORKDIR=""
PORT="18443"
MODE="tls"
SECRET=""
CERT=""
KEY=""

usage() {
   sed -n '2,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
   case "$1" in
      --server) SERVER="${2:-}"; shift 2 ;;
      --workdir) WORKDIR="${2:-}"; shift 2 ;;
      --port) PORT="${2:-}"; shift 2 ;;
      --secret) SECRET="${2:-}"; shift 2 ;;
      --http) MODE="http"; shift ;;
      -h|--help) usage; exit 0 ;;
      *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
   esac
done

if [ -z "$SERVER" ]; then
   echo "--server is required" >&2
   usage >&2
   exit 2
fi

if [ ! -x "$SERVER" ]; then
   echo "server binary not executable: $SERVER" >&2
   exit 2
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
if [ -z "$WORKDIR" ]; then
   WORKDIR="$PWD/security-scan-report/$STAMP"
fi
mkdir -p "$WORKDIR"

if [ -z "$SECRET" ]; then
   SECRET="$(python3 -c 'import os; print(os.urandom(24).hex())')"
fi

if [ "$MODE" = "tls" ]; then
   CERT="$WORKDIR/server.crt"
   KEY="$WORKDIR/server.key"
   openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CERT" -days 2 \
      -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
      > "$WORKDIR/openssl-cert.log" 2>&1 || {
      echo "failed to generate a self-signed certificate (is openssl installed?)" >&2
      exit 2
   }
fi

SERVER_ARGS=(--port "$PORT" --secret "$SECRET" --rps 100000 --burst 100000
             --ban-threshold 100000000 --quiet)
if [ "$MODE" = "tls" ]; then
   SERVER_ARGS+=(--tls-cert "$CERT" --tls-key "$KEY" --alpn http/1.1)
fi

"$SERVER" "${SERVER_ARGS[@]}" > "$WORKDIR/server.out" 2> "$WORKDIR/server.err" &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
   if grep -q listening "$WORKDIR/server.out" 2>/dev/null; then
      break
   fi
   sleep 0.1
done
if ! grep -q listening "$WORKDIR/server.out" 2>/dev/null; then
   echo "security_server_secure did not start" >&2
   cat "$WORKDIR/server.err" >&2 || true
   exit 1
fi

SCHEME="https"
if [ "$MODE" = "http" ]; then SCHEME="http"; fi
URL="$SCHEME://127.0.0.1:$PORT"

have() { command -v "$1" >/dev/null 2>&1; }

echo "==> running against $URL (mode=$MODE, report in $WORKDIR)"
SCAN_FAILED=0

if have testssl.sh && [ "$MODE" = "tls" ]; then
   echo "==> testssl.sh"
   testssl.sh --quiet --color 0 --protocols --cipher-per-proto --headers \
      -p "$PORT" 127.0.0.1 > "$WORKDIR/testssl.txt" 2>&1 || true
   if grep -Eq 'TLS 1\.1[[:space:]]+offered|TLS 1[[:space:]]+offered|SSLv[23][[:space:]]+offered' \
      "$WORKDIR/testssl.txt"; then
      echo "legacy TLS/SSL protocol offered (see testssl.txt)" >&2
      SCAN_FAILED=1
   fi
   if ! grep -Eq 'TLS 1\.2[[:space:]]+offered' "$WORKDIR/testssl.txt"; then
      echo "TLS 1.2 was not reported as offered (see testssl.txt)" >&2
      SCAN_FAILED=1
   fi
else
   echo "==> testssl.sh skipped (not installed or HTTP mode)"
fi

if have sslscan && [ "$MODE" = "tls" ]; then
   echo "==> sslscan"
   sslscan --no-colour "127.0.0.1:$PORT" > "$WORKDIR/sslscan.txt" 2>&1 || true
else
   echo "==> sslscan skipped (not installed or HTTP mode)"
fi

if have nmap; then
   echo "==> nmap"
   if [ "$MODE" = "tls" ]; then
      nmap -sV -p "$PORT" --script ssl-enum-ciphers,http-headers 127.0.0.1 \
         > "$WORKDIR/nmap.txt" 2>&1 || true
      if grep -Eq 'TLSv1\.(0|1):' "$WORKDIR/nmap.txt"; then
         echo "legacy TLS version reported by nmap (see nmap.txt)" >&2
         SCAN_FAILED=1
      fi
      if ! grep -Eq 'TLSv1\.(2|3):' "$WORKDIR/nmap.txt"; then
         echo "nmap did not report TLS 1.2/1.3 (see nmap.txt)" >&2
         SCAN_FAILED=1
      fi
   else
      nmap -sV -p "$PORT" --script http-headers 127.0.0.1 > "$WORKDIR/nmap.txt" 2>&1 || true
   fi
else
   echo "==> nmap skipped (not installed)"
fi

if have httpx; then
   echo "==> httpx"
   httpx -u "$URL/health" -H "X-JSProNet-Auth: $SECRET" -status-code -title -tech-detect \
      -silent > "$WORKDIR/httpx.txt" 2>&1 || true
else
   echo "==> httpx skipped (not installed)"
fi

if have nuclei; then
   echo "==> nuclei"
   timeout 600 nuclei -u "$URL" -H "X-JSProNet-Auth: $SECRET" -severity critical,high,medium \
      -duc -silent -timeout 10 > "$WORKDIR/nuclei.txt" 2>&1 || true
   if grep -Eiq '\[(critical|high)\]' "$WORKDIR/nuclei.txt"; then
      echo "nuclei reported critical/high findings (see nuclei.txt)" >&2
      SCAN_FAILED=1
   fi
else
   echo "==> nuclei skipped (not installed)"
fi

echo "==> built-in probes"
# The server runs with throttling effectively disabled so external scanners are not limited;
# tell the probes to expect the burst to be served instead of asserting on 429/Retry-After.
if [ "$MODE" = "tls" ]; then
   python3 "$SCRIPT_DIR/security_probes_secure.py" --port "$PORT" --secret "$SECRET" \
      --no-rate-limit \
      --tls --tls-ca "$CERT" --origin "https://localhost:$PORT" \
      | tee "$WORKDIR/probes.txt"
   PROBES_STATUS=${PIPESTATUS[0]}
else
   python3 "$SCRIPT_DIR/security_probes_secure.py" --port "$PORT" --secret "$SECRET" \
      --no-rate-limit \
      | tee "$WORKDIR/probes.txt"
   PROBES_STATUS=${PIPESTATUS[0]}
fi

if grep -qF "$SECRET" "$WORKDIR/server.err"; then
   echo "secret leaked into server logs" >&2
   exit 1
fi

# The server must still answer authenticated requests after every scanner.
sleep 1
code="$(curl -sS -o /dev/null -w '%{http_code}' -k \
   -H "X-JSProNet-Auth: $SECRET" "$URL/health" 2>/dev/null || echo 000)"
echo "==> liveness after scans: HTTP $code"
if [ "$code" != "200" ]; then
   echo "server no longer answers after scanners" >&2
   exit 1
fi

if [ "$PROBES_STATUS" -ne 0 ]; then
   echo "built-in probes failed" >&2
   exit 1
fi

if [ "$SCAN_FAILED" -ne 0 ]; then
   echo "a scanner reported a finding; see $WORKDIR" >&2
   exit 1
fi

echo "==> done; report in $WORKDIR"
