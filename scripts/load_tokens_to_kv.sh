#!/usr/bin/env bash
# Bulk-load token records into Cloudflare KV (TARGETS namespace).
# Run after token_gen.py; requires `wrangler` authenticated.
set -euo pipefail
JSONL="${1:-$HOME/disclose-mesh/manifest/tokens.jsonl}"
NS="${2:-TARGETS}"

[ -f "$JSONL" ] || { echo "missing: $JSONL"; exit 1; }
command -v wrangler >/dev/null || { echo "install wrangler: npm i -g wrangler"; exit 1; }
command -v jq >/dev/null || { echo "install jq"; exit 1; }

cd ~/disclose-mesh/worker

# bulk format: [{"key": "tok:<tok>", "value": "{...}"}, ...]
TMP=$(mktemp)
jq -s 'map({key: ("tok:"+.token), value: ({domain, challenge}|tostring)})' "$JSONL" > "$TMP"
wc -l "$JSONL"
wrangler kv:bulk put --namespace="$NS" "$TMP"
rm "$TMP"
echo "[+] uploaded tokens to KV namespace $NS"
