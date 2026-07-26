#!/usr/bin/env bash
# dm-decrypter.command — macOS double-clickable helper for the dm:// URL scheme.
#
# Behavior:
#   - When invoked with a URL like dm://decrypt?id=ABC, fetches /api/admin/inbox/ABC
#     using ADMIN_TOKEN from /Users/mkt/disclose-mesh/.env, pipes ciphertext through
#     `gpg --decrypt`, and prints to stdout in a Terminal window.
#   - When double-clicked with no args, prints registration instructions.
#
# REGISTERING AS dm:// HANDLER (one-time, macOS):
#   Option A — minimal .app wrapper + LSSetDefaultHandlerForURLScheme
#     1. Create a .app wrapper around this script (Automator -> "Application" ->
#        "Run Shell Script" -> paste:  /Users/mkt/disclose-mesh/scripts/dm-decrypter.command "$1"
#        Save as ~/Applications/dm-decrypter.app
#     2. Edit ~/Applications/dm-decrypter.app/Contents/Info.plist, add:
#          <key>CFBundleURLTypes</key>
#          <array><dict>
#            <key>CFBundleURLName</key><string>DISCLOSE-MESH</string>
#            <key>CFBundleURLSchemes</key><array><string>dm</string></array>
#          </dict></array>
#     3. Run once: open ~/Applications/dm-decrypter.app
#     4. Register: /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
#                   -f ~/Applications/dm-decrypter.app
#     5. Optionally use a tool like duti:  duti -s com.dmsh.decrypter dm
#
#   Option B — launchd LaunchAgent listening on a local socket (advanced; see
#   docs/operator-tools.md, not covered here).
#
# Non-mac operators: use scripts/dm-decrypt.sh <id> directly.

set -euo pipefail

URL="${1:-}"
ENV_FILE="${DM_ENV:-/Users/mkt/disclose-mesh/.env}"
API="${DM_API:-https://saviourr.org/api}"

if [[ -z "$URL" ]]; then
  cat <<EOF
dm-decrypter.command — macOS dm:// helper

Usage (after registering as dm:// handler):
  Click a dm://decrypt?id=<id> link in your browser; this script runs.

Manual test:
  $0 'dm://decrypt?id=YOUR_INBOX_ID'

Registration: see comments inside this file.
EOF
  exit 0
fi

# Parse dm://decrypt?id=<id>
ID="$(printf '%s' "$URL" | sed -nE 's|^dm://decrypt\?id=([^&]+).*$|\1|p' | python3 -c 'import sys,urllib.parse; print(urllib.parse.unquote(sys.stdin.read().strip()))')"
if [[ -z "$ID" ]]; then
  echo "could not parse id from $URL" >&2
  exit 1
fi

if [[ -f "$ENV_FILE" ]]; then
  set -a; . "$ENV_FILE"; set +a
fi
if [[ -z "${ADMIN_TOKEN:-}" ]]; then
  echo "ADMIN_TOKEN missing (expected in $ENV_FILE)" >&2
  exit 2
fi

JSON="$(curl -sf -H "Authorization: Bearer $ADMIN_TOKEN" "$API/admin/inbox/$ID")" || {
  echo "fetch failed for $ID" >&2; exit 3;
}
CIPHER="$(printf '%s' "$JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("ciphertext_armored",""))')"
if [[ -z "$CIPHER" ]]; then
  echo "no ciphertext_armored returned" >&2; exit 4;
fi

echo "=== DISCLOSE-MESH decrypt: $ID ==="
printf '%s' "$CIPHER" | gpg --decrypt 2>/dev/null
echo
echo "=== end ==="
echo "(window stays open — Cmd+W to close)"
read -r _
