#!/usr/bin/env bash
# DISCLOSE-MESH inbox reader
# Lists encrypted form submissions from INBOUND KV and decrypts with local gpg.
#
# Usage:
#   ./inbox.sh                  list all (newest first)
#   ./inbox.sh <id>             decrypt a single submission
#   ./inbox.sh --since 24h      only items received in the last 24h
#   ./inbox.sh --raw <id>       dump raw stored JSON (no decrypt)
#   ./inbox.sh --delete <id>    remove a submission after handling

set -euo pipefail

ENV_FILE="$(cd "$(dirname "$0")/.." && pwd)/.env"
[ -f "$ENV_FILE" ] || { echo "missing $ENV_FILE"; exit 1; }
set -a; . "$ENV_FILE"; set +a
: "${CLOUDFLARE_API_TOKEN:?}"; : "${CLOUDFLARE_ACCOUNT_ID:?}"; : "${KV_INBOUND:?}"

API="https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID/storage/kv/namespaces/$KV_INBOUND"
AUTH=(-H "Authorization: Bearer $CLOUDFLARE_API_TOKEN")

list_keys() {
  local cursor="" out
  while :; do
    out=$(curl -sS "${AUTH[@]}" "$API/keys?prefix=form:&limit=1000${cursor:+&cursor=$cursor}")
    echo "$out" | python3 -c "import sys,json;[print(k['name']) for k in json.load(sys.stdin)['result']]"
    cursor=$(echo "$out" | python3 -c "import sys,json;print(json.load(sys.stdin).get('result_info',{}).get('cursor') or '')")
    [ -z "$cursor" ] && break
  done | sort -r
}

get_value() { curl -sS "${AUTH[@]}" "$API/values/$1"; }

decrypt_one() {
  local id="$1"
  local raw; raw=$(get_value "$id")
  local meta; meta=$(echo "$raw" | python3 -c "
import sys,json
try:
  d=json.loads(sys.stdin.read())
  enc=d.get('encrypted',False)
  print(f\"received_at={d.get('received_at','?')}\\ndomain_hint={d.get('domain_hint','?')}\\nip={d.get('ip','?')}\\ncountry={d.get('country','?')}\\nencrypted={enc}\\nfp={d.get('recipient_fingerprint','?')}\")
except Exception as e:
  print('parse_error',e)
")
  echo "----- $id -----"
  echo "$meta"
  echo "$raw" | python3 -c "
import sys,json
d=json.loads(sys.stdin.read())
if d.get('encrypted'):
  print(d['ciphertext'])
else:
  print('PLAINTEXT_MARKER')
  print(json.dumps({k:d[k] for k in ('name','email','role','domain','message') if k in d}, indent=2))
" > /tmp/.dm_inbox_raw

  if grep -q "BEGIN PGP MESSAGE" /tmp/.dm_inbox_raw; then
    echo "----- decrypted -----"
    gpg --decrypt /tmp/.dm_inbox_raw 2>/dev/null || echo "[decrypt failed]"
  else
    echo "----- plaintext -----"
    sed '/PLAINTEXT_MARKER/d' /tmp/.dm_inbox_raw
  fi
  rm -f /tmp/.dm_inbox_raw
  echo
}

since_filter() {
  local spec="$1"; local now=$(date +%s); local cutoff
  case "$spec" in
    *h) cutoff=$((now - ${spec%h} * 3600)) ;;
    *d) cutoff=$((now - ${spec%d} * 86400)) ;;
    *)  echo "bad --since spec (use 24h, 7d)"; exit 1 ;;
  esac
  echo "$cutoff"
}

# arg dispatch
if [ "${1:-}" = "--raw" ] && [ -n "${2:-}" ]; then
  get_value "$2" | python3 -m json.tool
  exit 0
fi

if [ "${1:-}" = "--delete" ] && [ -n "${2:-}" ]; then
  curl -sS -X DELETE "${AUTH[@]}" "$API/values/$2" | python3 -m json.tool
  exit 0
fi

if [ "${1:-}" = "--since" ] && [ -n "${2:-}" ]; then
  cutoff=$(since_filter "$2")
  list_keys | while read -r id; do
    ts=${id#form:}; ts=${ts%%-*}
    if [ -n "$ts" ] && [ "$ts" -gt $((cutoff * 1000)) ] 2>/dev/null; then
      decrypt_one "$id"
    fi
  done
  exit 0
fi

if [ -n "${1:-}" ]; then
  decrypt_one "$1"
  exit 0
fi

# default: decrypt all newest first
list_keys | while read -r id; do decrypt_one "$id"; done
