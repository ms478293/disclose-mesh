#!/usr/bin/env bash
# heartbeat.sh — wrap any cascade script so it pings /api/admin/heartbeat
# Usage: bash heartbeat.sh <script_label> <command...>
# Reads ADMIN_TOKEN from .env. Pings every 60s + on exit.
set -u
LABEL="${1:?label required}"; shift
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOKEN="$(grep -E '^ADMIN_TOKEN=' "$ROOT/.env" | head -1 | cut -d= -f2- | tr -d '"' | tr -d "'")"
URL="https://saviourr.org/api/admin/heartbeat"
ERR_URL="https://saviourr.org/api/admin/error"

ping() {
  curl -sS --max-time 5 -X POST "$URL" \
    -H "authorization: Bearer $TOKEN" -H "content-type: application/json" \
    -d "{\"script\":\"$LABEL\",\"status\":\"$1\",\"note\":\"${2:-}\"}" >/dev/null 2>&1 || true
}
log_err() {
  curl -sS --max-time 5 -X POST "$ERR_URL" \
    -H "authorization: Bearer $TOKEN" -H "content-type: application/json" \
    -d "{\"script\":\"$LABEL\",\"message\":$(printf %s "$1" | python3 -c 'import sys,json;print(json.dumps(sys.stdin.read()[:900]))')}" >/dev/null 2>&1 || true
}

ping "starting" "$*"
( while true; do sleep 60; ping "running" ""; done ) &
HB_PID=$!
trap 'kill $HB_PID 2>/dev/null; ping "stopped" ""' EXIT

LOG="/tmp/cascade-${LABEL}.log"
"$@" 2>&1 | tee "$LOG"
RC=${PIPESTATUS[0]}
if [ "$RC" -ne 0 ]; then
  ping "error" "exit $RC"
  log_err "$(tail -c 800 "$LOG")"
else
  ping "done" ""
fi
exit $RC
