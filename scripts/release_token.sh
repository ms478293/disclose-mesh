#!/usr/bin/env bash
# MANUAL release — call ONLY after a senior contact at the verified domain
# has emailed security@ from a domain-bound mailbox referencing the token.
# Flips KV flag VERIFIED:released:<token> so the Worker serves the encrypted blob.
set -euo pipefail
TOKEN="${1:?usage: release_token.sh <token>}"
WHO="${2:?usage: release_token.sh <token> <senior-contact-email>}"

cd ~/disclose-mesh/worker
NOW=$(date -u +%FT%TZ)
PAYLOAD="{\"released_at\":\"$NOW\",\"released_to\":\"$WHO\"}"
wrangler kv:key put --namespace=VERIFIED "released:$TOKEN" "$PAYLOAD"
echo "[+] released token=$TOKEN to $WHO at $NOW"
echo "$NOW  $TOKEN  $WHO" >> ~/disclose-mesh/manifest/release.log
