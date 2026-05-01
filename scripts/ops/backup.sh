#!/usr/bin/env bash
# Encrypted backup of receipts, release log, and inbound triage history.
# DOES NOT back up keys/ (which live behind the operator's own air-gapped backup
# strategy) or private/ (never leaves the operator machine).
set -euo pipefail
ROOT=~/disclose-mesh
DEST="${1:-$HOME/disclose-mesh-backups}"
TS=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$DEST"
TMP=$(mktemp -d)
trap "rm -rf $TMP" EXIT

cp -R "$ROOT/manifest" "$TMP/manifest"
cp -R "$ROOT/site" "$TMP/site"
cp -R "$ROOT/worker" "$TMP/worker"

# encrypt with researcher pubkey
FPR=$(cat "$ROOT/keys/researcher.fpr")
tar -C "$TMP" -czf "$DEST/disclose-mesh-$TS.tar.gz" .
gpg --batch --yes --trust-model always --recipient "$FPR" --encrypt --output "$DEST/disclose-mesh-$TS.tar.gz.asc" "$DEST/disclose-mesh-$TS.tar.gz"
rm "$DEST/disclose-mesh-$TS.tar.gz"
sha256sum "$DEST/disclose-mesh-$TS.tar.gz.asc" > "$DEST/disclose-mesh-$TS.tar.gz.asc.sha256"
echo "[+] backup -> $DEST/disclose-mesh-$TS.tar.gz.asc"
