#!/usr/bin/env bash
# dm-decrypt.sh <inbox_id>
# Fetch ciphertext from /api/admin/inbox/:id and decrypt with local gpg.
# Cross-platform (Linux/macOS).
set -euo pipefail

ID="${1:-}"
if [[ -z "$ID" ]]; then
  echo "usage: $0 <inbox_id>" >&2
  exit 1
fi

# Load ADMIN_TOKEN
ENV_FILE="${DM_ENV:-/Users/mkt/disclose-mesh/.env}"
if [[ -f "$ENV_FILE" ]]; then
  set -a; . "$ENV_FILE"; set +a
fi
if [[ -z "${ADMIN_TOKEN:-}" ]]; then
  echo "ADMIN_TOKEN not set (looked at $ENV_FILE)" >&2
  exit 2
fi

API="${DM_API:-https://saviourr.org/api}"
JSON="$(curl -sf -H "Authorization: Bearer $ADMIN_TOKEN" "$API/admin/inbox/$ID")" || {
  echo "fetch failed for $ID" >&2; exit 3;
}

CIPHER="$(printf '%s' "$JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("ciphertext_armored",""))')"
if [[ -z "$CIPHER" ]]; then
  echo "no ciphertext_armored on response" >&2
  exit 4
fi

printf '%s' "$CIPHER" | gpg --decrypt 2>/dev/null
