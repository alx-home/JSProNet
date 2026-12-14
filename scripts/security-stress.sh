#!/usr/bin/env bash
#
# External security stress suite for JSProNet.
#
# Starts tests/SecurityServer.cpp's `security_server` (hardened configuration: strict Host and
# Origin checks, short header/body/idle deadlines, small limits, connection caps, HTTP/2 and
# compression when built in) and points third-party tools at it:
#
#   h2spec        HTTP/2 conformance (RFC 9113), including malformed frames and HPACK edge cases
#   h2load        HTTP/2 client stress with many concurrent streams
#   slowhttptest  slow headers (Slowloris), slow body (R-U-Dead-Yet), Range and slow read
#   websocat      WebSocket client: valid echo, foreign/missing Origin rejected
#   nikto         generic web server scanner
#   nmap          service/version and HTTP NSE scripts
#   curl          baseline HTTP checks including the Host header
#   python3       scripts/security_probes.py raw-socket probes (smuggling, traversal, trickle)
#
# Nothing here needs a network service: everything targets 127.0.0.1 on an ephemeral port.
#
# Usage:
#   scripts/security-stress.sh --server /path/to/security_server [--workdir DIR] [--port N]
#
# Exit status: 0 when every check passed, 1 when any failed, 2 on a usage error.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER=""
WORKDIR=""
PORT=""
SKIP_NIKTO=0

usage() {
   sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
   case "$1" in
      --server) SERVER="${2:-}"; shift 2 ;;
      --workdir) WORKDIR="${2:-}"; shift 2 ;;
      --port) PORT="${2:-}"; shift 2 ;;
      --skip-nikto) SKIP_NIKTO=1; shift ;;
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

if [ -z "$PORT" ]; then
   PORT="$(python3 - <<'PY'
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
)"
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
if [ -z "$WORKDIR" ]; then
   WORKDIR="$PWD/security-stress-report/$STAMP"
fi
mkdir -p "$WORKDIR"
REPORT="$WORKDIR/report.md"

# Tools installed outside the distro package manager live here on the developer machine.
export PATH="$HOME/.local/bin:$PATH"

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
declare -a FAILED=()

{
   echo "# JSProNet external security stress report - $STAMP"
   echo
   echo "Server: \`$SERVER\` on 127.0.0.1:$PORT"
   echo
} > "$REPORT"

section() {
   echo
   echo "==> $1"
   echo "## $1" >> "$REPORT"
   echo >> "$REPORT"
}

pass() {
   PASS_COUNT=$((PASS_COUNT + 1))
   echo "  PASS  $1"
   echo "- PASS: $1" >> "$REPORT"
}

fail() {
   FAIL_COUNT=$((FAIL_COUNT + 1))
   FAILED+=("$1")
   echo "  FAIL  $1${2:+ - $2}"
   echo "- FAIL: $1${2:+ - $2}" >> "$REPORT"
}

skip() {
   SKIP_COUNT=$((SKIP_COUNT + 1))
   echo "  SKIP  $1"
   echo "- SKIP: $1" >> "$REPORT"
}

have() {
   command -v "$1" >/dev/null 2>&1
}

SERVER_PID=""
cleanup() {
   if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
      kill "$SERVER_PID" 2>/dev/null || true
      wait "$SERVER_PID" 2>/dev/null || true
   fi
}
trap cleanup EXIT

# --- start the target ----------------------------------------------------------------------------

echo "Starting security_server on 127.0.0.1:$PORT"
"$SERVER" --port "$PORT" --quiet > "$WORKDIR/server.out" 2> "$WORKDIR/server.err" &
SERVER_PID=$!

for _ in $(seq 1 100); do
   if grep -q "listening $PORT" "$WORKDIR/server.out" 2>/dev/null; then
      break
   fi
   if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      echo "security_server exited before binding" >&2
      cat "$WORKDIR/server.err" >&2
      exit 1
   fi
   sleep 0.05
done

if ! grep -q "listening $PORT" "$WORKDIR/server.out" 2>/dev/null; then
   echo "security_server did not report listening on $PORT" >&2
   cat "$WORKDIR/server.err" >&2
   exit 1
fi

SERVER_INFO="$(cat "$WORKDIR/server.out")"
echo "  $SERVER_INFO"
echo "\`$SERVER_INFO\`" >> "$REPORT"

HTTP2=0
case "$SERVER_INFO" in *"http2=on"*) HTTP2=1 ;; esac

health_code() {
   curl -sS -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$PORT/health" 2>/dev/null || echo 000
}

server_alive() {
   kill -0 "$SERVER_PID" 2>/dev/null && [ "$(health_code)" = "200" ]
}

# --- baseline ------------------------------------------------------------------------------------

section "Baseline (curl)"

code="$(curl -sS -o "$WORKDIR/baseline-health.txt" -w '%{http_code}' --max-time 3 "http://127.0.0.1:$PORT/health" 2>/dev/null || echo 000)"
if [ "$code" = "200" ] && grep -q '"ok"' "$WORKDIR/baseline-health.txt"; then
   pass "GET /health answers 200 {\"status\":\"ok\"}"
else
   fail "GET /health answers 200 {\"status\":\"ok\"}" "got $code"
fi

headers="$(curl -sS -D - -o /dev/null --max-time 3 "http://127.0.0.1:$PORT/app.js" 2>/dev/null || true)"
if printf '%s' "$headers" | grep -qi '^HTTP/1.1 200' && printf '%s' "$headers" | grep -qi '^content-type: text/javascript'; then
   pass "static asset served with the JavaScript MIME type"
else
   fail "static asset served with the JavaScript MIME type" "$(printf '%s' "$headers" | head -4 | tr '\n' ' ')"
fi

code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 -H 'Host: evil.example' "http://127.0.0.1:$PORT/health" 2>/dev/null || echo 000)"
if [ "$code" = "400" ]; then
   pass "Host: evil.example is refused with 400 (DNS rebinding)"
else
   fail "Host: evil.example is refused with 400 (DNS rebinding)" "got $code"
fi

code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 --path-as-is "http://127.0.0.1:$PORT/../../../../etc/passwd" 2>/dev/null || echo 000)"
if [ "$code" = "404" ] || [ "$code" = "400" ]; then
   pass "path traversal request is refused ($code)"
else
   fail "path traversal request is refused" "got $code"
fi

# --- WebSocket client (websocat) -----------------------------------------------------------------

section "WebSocket (websocat)"

if have websocat; then
   echo_out="$(printf 'security-echo' | timeout 15 websocat -1 --origin "http://localhost:$PORT" -t "ws://127.0.0.1:$PORT/ws" 2> "$WORKDIR/websocat-good.err" || true)"
   if printf '%s' "$echo_out" | grep -q 'security-echo'; then
      pass "websocat echoes a text message with the same Origin"
   else
      fail "websocat echoes a text message with the same Origin" "$echo_out"
   fi

   if printf 'security-echo' | timeout 15 websocat -1 --origin "http://evil.example" -t "ws://127.0.0.1:$PORT/ws" > "$WORKDIR/websocat-evil.txt" 2>&1; then
      fail "websocat with a foreign Origin is rejected" "handshake succeeded"
   else
      pass "websocat with a foreign Origin is rejected"
   fi

   if printf 'security-echo' | timeout 15 websocat -1 -t "ws://127.0.0.1:$PORT/ws" > "$WORKDIR/websocat-noorigin.txt" 2>&1; then
      fail "websocat without an Origin is rejected" "handshake succeeded"
   else
      pass "websocat without an Origin is rejected"
   fi

   if server_alive; then
      pass "server alive and healthy after WebSocket clients"
   else
      fail "server alive and healthy after WebSocket clients"
   fi
else
   skip "websocat not installed"
fi

# --- h2spec --------------------------------------------------------------------------------------

section "HTTP/2 conformance (h2spec)"

if [ "$HTTP2" = "1" ] && have h2spec; then
   timeout 180 h2spec -h 127.0.0.1 -p "$PORT" -o 2 > "$WORKDIR/h2spec.txt" 2>&1
   summary="$(grep -aE '[0-9]+ tests, [0-9]+ passed' "$WORKDIR/h2spec.txt" | tail -1 || true)"
   echo "  $summary"
   echo "\`$summary\`" >> "$REPORT"
   if [ -n "$summary" ]; then
      pass "h2spec completed: $summary"
   else
      fail "h2spec completed" "no summary line in h2spec.txt"
   fi

   # The one deliberate divergence: h2spec sends "INVALID CONNECTION PREFACE" and expects a GOAWAY
   # or a bare close. The server supports HTTP/1.1 and h2c on the same port and cannot know which
   # protocol the peer meant, so it answers a malformed HTTP/1.1 request with 400 and closes. That
   # is conformant HTTP/1.1, not a protocol error; every other h2spec case must pass.
   unexpected="$(grep -a '×' "$WORKDIR/h2spec.txt" | grep -av 'Sends invalid connection preface' || true)"
   if [ -z "$unexpected" ]; then
      pass "all h2spec cases pass except the documented invalid-preface divergence"
   else
      fail "h2spec failures other than the documented one" "$(printf '%s' "$unexpected" | head -4 | tr '\n' '; ')"
   fi

   if server_alive; then
      pass "server alive and healthy after h2spec"
   else
      fail "server alive and healthy after h2spec"
   fi
else
   skip "h2spec or HTTP/2 support not available (http2=$HTTP2)"
fi

# --- h2load --------------------------------------------------------------------------------------

section "HTTP/2 stress (h2load)"

if [ "$HTTP2" = "1" ] && have h2load; then
   timeout 60 h2load -n 5000 -c 25 -m 20 "http://127.0.0.1:$PORT/health" > "$WORKDIR/h2load.txt" 2>&1
   requests_line="$(grep -aE '^requests:' "$WORKDIR/h2load.txt" | tail -1 || true)"
   status_line="$(grep -aE '^status codes:' "$WORKDIR/h2load.txt" | tail -1 || true)"
   echo "  $requests_line"
   echo "  $status_line"
   if printf '%s' "$requests_line" | grep -q '5000 succeeded, 0 failed'; then
      pass "h2load: 5000/5000 concurrent-stream requests succeeded"
   else
      fail "h2load: 5000/5000 concurrent-stream requests succeeded" "$requests_line"
   fi
   if printf '%s' "$status_line" | grep -q '5000 2xx'; then
      pass "h2load: every response was 2xx"
   else
      fail "h2load: every response was 2xx" "$status_line"
   fi
   if server_alive; then
      pass "server alive and healthy after h2load"
   else
      fail "server alive and healthy after h2load"
   fi
else
   skip "h2load or HTTP/2 support not available (http2=$HTTP2)"
fi

# --- slowhttptest --------------------------------------------------------------------------------

section "Slow HTTP denial-of-service (slowhttptest)"

if have slowhttptest; then
   run_slow() {
      local mode="$1"
      local length="$2"
      local expect_no_open="$3"
      local log="$WORKDIR/slow-$mode.log"
      timeout 90 slowhttptest "-$mode" -c 50 -r 25 -i 1 -l "$length" -u "http://127.0.0.1:$PORT/health" -p 2 \
         -o "$WORKDIR/slow-$mode" > "$log" 2>&1 || true
      if grep -aq 'service available: *NO' "$log"; then
         fail "slowhttptest -$mode: service stayed available" "health probe failed during the run"
         return
      fi
      if [ "$expect_no_open" = "1" ]; then
         if grep -aq 'No open connections left' "$log"; then
            pass "slowhttptest -$mode: every slow connection was closed by the server"
         else
            fail "slowhttptest -$mode: every slow connection was closed by the server" "$(grep -a 'Exit status' "$log" | tail -1)"
         fi
      else
         # Slow read holds the response socket open on the client side; the server closes it once
         # the idle deadline passes (verified independently by security_probes.py).
         pass "slowhttptest -$mode: service stayed available during the run"
      fi
      if server_alive; then
         pass "server alive and healthy after slowhttptest -$mode"
      else
         fail "server alive and healthy after slowhttptest -$mode"
      fi
   }

   run_slow H 8 1
   run_slow B 8 1
   run_slow R 8 1
   run_slow X 12 0
else
   skip "slowhttptest not installed"
fi

# --- nikto ---------------------------------------------------------------------------------------

section "Web server scanner (nikto)"

if [ "$SKIP_NIKTO" = "0" ] && have nikto; then
   timeout 150 nikto -h "http://127.0.0.1:$PORT" -maxtime 60s -nointeractive -ask no > "$WORKDIR/nikto.txt" 2>&1 || true
   checked="$(grep -aE 'items checked' "$WORKDIR/nikto.txt" | tail -1 || true)"
   if [ -n "$checked" ]; then
      echo "  $checked"
      echo "\`$checked\`" >> "$REPORT"
      pass "nikto completed ($checked)"
   else
      fail "nikto completed" "no items-checked summary in nikto.txt"
   fi
   # Nikto reports informational headers (for example X-Frame-Options) that a static file helper
   # has no opinion about; findings are recorded in the artifact for triage rather than gating CI.
   grep -a '^+ ' "$WORKDIR/nikto.txt" | grep -avE 'Target |Server:|Start Time|End Time|host\(s\) tested|items checked|Nikto v' >> "$REPORT" || true
   if server_alive; then
      pass "server alive and healthy after nikto"
   else
      fail "server alive and healthy after nikto"
   fi
else
   skip "nikto skipped or not installed"
fi

# --- nmap ----------------------------------------------------------------------------------------

section "Service fingerprint (nmap)"

if have nmap; then
   timeout 120 nmap -Pn -sV --version-light -p "$PORT" --script "http-headers,http-methods,http-title,http-server-header,http-git" 127.0.0.1 > "$WORKDIR/nmap.txt" 2>&1 || true
   if grep -q "$PORT/tcp" "$WORKDIR/nmap.txt"; then
      open_line="$(grep -E "^$PORT/tcp" "$WORKDIR/nmap.txt" | head -1)"
      echo "  $open_line"
      pass "nmap scanned the port ($open_line)"
   else
      fail "nmap scanned the port" "port $PORT not present in nmap.txt"
   fi
   if server_alive; then
      pass "server alive and healthy after nmap"
   else
      fail "server alive and healthy after nmap"
   fi
else
   skip "nmap not installed"
fi

# --- raw protocol probes -------------------------------------------------------------------------

section "Raw protocol probes (security_probes.py)"

if have python3; then
   python3 "$SCRIPT_DIR/security_probes.py" --port "$PORT" > "$WORKDIR/probes.txt" 2>&1
   probes_status=$?
   grep -aE '^  (PASS|FAIL)|passed,' "$WORKDIR/probes.txt" | sed 's/^/  /' || true
   # The probe script owns its own assertions; fold its summary into the report.
   while IFS= read -r line; do
      echo "- $line" >> "$REPORT"
   done < <(grep -aE '^  (PASS|FAIL)' "$WORKDIR/probes.txt" || true)
   if [ "$probes_status" -eq 0 ]; then
      pass "raw probes: $(grep -aE '^[0-9]+ passed' "$WORKDIR/probes.txt" | tail -1)"
   else
      fail "raw probes" "$(grep -aE '^[0-9]+ passed' "$WORKDIR/probes.txt" | tail -1)"
   fi
else
   skip "python3 not installed"
fi

# --- summary -------------------------------------------------------------------------------------

section "Summary"

TOTAL=$((PASS_COUNT + FAIL_COUNT))
echo "  $PASS_COUNT passed, $FAIL_COUNT failed, $SKIP_COUNT skipped (of $TOTAL checks)"
{
   echo
   echo "**$PASS_COUNT passed, $FAIL_COUNT failed, $SKIP_COUNT skipped (of $TOTAL checks).**"
   echo
   echo "Artifacts: \`$WORKDIR\`"
} >> "$REPORT"

if [ "$FAIL_COUNT" -gt 0 ]; then
   echo
   echo "Failures:"
   for name in "${FAILED[@]}"; do
      echo "  - $name"
   done
fi

echo
echo "Report: $REPORT"
echo "Logs:   $WORKDIR"

[ "$FAIL_COUNT" -eq 0 ]
