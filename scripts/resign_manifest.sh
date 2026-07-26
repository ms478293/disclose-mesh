#!/usr/bin/env bash
# resign_manifest.sh — auto re-sign UAM-1 manifest, refresh OpenTimestamps,
# (optionally) push to Sigstore Rekor, deploy to Cloudflare KV, verify.
#
# Usage: scripts/resign_manifest.sh [--skip-sigstore]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MDIR="$ROOT/manifest"
MFILE="$MDIR/uam-1.json"
PGP_KEY="security@saviourr.org"
PGP_FPR="E99E899CCBE3B8EE37631D3354DE70513B5ADA07"
SIGN_LOG="$MDIR/sign.log"

SKIP_SIGSTORE=0
for arg in "$@"; do
  case "$arg" in
    --skip-sigstore) SKIP_SIGSTORE=1 ;;
    *) echo "unknown arg: $arg" >&2; exit 2 ;;
  esac
done

# Load env (Cloudflare creds)
if [ -f "$ROOT/.env" ]; then
  set -a; . "$ROOT/.env"; set +a
fi
: "${CLOUDFLARE_ACCOUNT_ID:?missing CLOUDFLARE_ACCOUNT_ID}"
: "${CLOUDFLARE_API_TOKEN:?missing CLOUDFLARE_API_TOKEN}"
: "${KV_TARGETS:?missing KV_TARGETS}"

[ -f "$MFILE" ] || { echo "manifest not found: $MFILE" >&2; exit 1; }

cd "$MDIR"

echo "[1/8] update updated_at + manifest_id"
python3 - <<'PY'
import json, hashlib, datetime, pathlib
p = pathlib.Path("uam-1.json")
data = json.loads(p.read_text())
data["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
# Compute sha over canonical body w/ manifest_id zeroed (per existing convention).
body = dict(data); body["manifest_id"] = ""
canon = json.dumps(body, indent=2, sort_keys=False, ensure_ascii=False).encode()
data["manifest_id"] = "sha256:" + hashlib.sha256(canon).hexdigest()
# Final pretty write (2-space indent, preserves key order).
p.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
print("manifest_id=" + data["manifest_id"])
print("updated_at=" + data["updated_at"])
PY

NEW_ID="$(python3 -c 'import json;print(json.load(open("uam-1.json"))["manifest_id"])')"
echo "    -> $NEW_ID"

echo "[2/8] detached PGP sign ($PGP_KEY)"
rm -f uam-1.json.asc
gpg --batch --yes --armor --detach-sign -u "$PGP_KEY" --output uam-1.json.asc uam-1.json
PGP_SIG_SHA="$(shasum -a 256 uam-1.json.asc | awk '{print $1}')"
echo "    -> uam-1.json.asc  sha256:$PGP_SIG_SHA"

echo "[3/8] OpenTimestamps refresh"
OTS_STATUS="ok"
if [ -f uam-1.json.ots ]; then
  # Re-stamp from scratch since manifest content changed (proof was for old hash).
  rm -f uam-1.json.ots
fi
if ots stamp uam-1.json; then
  echo "    -> uam-1.json.ots created"
  # Best-effort upgrade (calendars usually need ~minutes; this will be a no-op now).
  ots upgrade uam-1.json.ots || true
  xxd -p uam-1.json.ots | tr -d '\n' > uam-1.json.ots.hex
else
  OTS_STATUS="failed"
  echo "    !! ots stamp failed" >&2
fi

echo "[4/8] Sigstore Rekor push"
REKOR_STATUS="skipped"
if [ "$SKIP_SIGSTORE" = "1" ]; then
  echo "    -> --skip-sigstore set"
elif ! command -v cosign >/dev/null 2>&1; then
  REKOR_STATUS="skipped:no-cosign"
  echo "    -> cosign not installed (TODO: brew install cosign)"
elif [ ! -t 0 ]; then
  REKOR_STATUS="skipped:non-interactive"
  echo "    -> non-interactive context, skipping OIDC flow"
else
  if cosign sign-blob --rekor-url=https://rekor.sigstore.dev --yes \
      --output-signature uam-1.json.cosign.sig \
      --output-certificate uam-1.json.cosign.pem \
      uam-1.json; then
    REKOR_STATUS="ok"
    echo "    -> Rekor entry written"
  else
    REKOR_STATUS="failed"
    echo "    !! cosign sign-blob failed" >&2
  fi
fi

echo "[5/8] Cloudflare KV PUT (TARGETS / uam-1.json)"
KV_RESP="$(curl -sS -X PUT \
  "https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/storage/kv/namespaces/${KV_TARGETS}/values/uam-1.json" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @uam-1.json)"
echo "    -> $KV_RESP"
echo "$KV_RESP" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("success") else 1)' \
  || { echo "KV PUT failed" >&2; exit 1; }

echo "[6/8] verify deploy via https://saviourr.org/uam-1.json"
# Allow brief edge propagation
REMOTE_ID=""
for i in 1 2 3 4 5; do
  REMOTE_ID="$(curl -sS https://saviourr.org/uam-1.json | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("manifest_id",""))
except: print("")' || true)"
  [ "$REMOTE_ID" = "$NEW_ID" ] && break
  sleep 2
done
echo "    remote: $REMOTE_ID"
echo "    local:  $NEW_ID"
if [ "$REMOTE_ID" != "$NEW_ID" ]; then
  echo "!! remote manifest_id mismatch" >&2
  exit 1
fi

echo "[7/8] append sign.log"
ISO="$(python3 -c 'import datetime;print(datetime.datetime.now(datetime.timezone.utc).isoformat())')"
echo "$ISO $NEW_ID sha256:$PGP_SIG_SHA ots=$OTS_STATUS rekor=$REKOR_STATUS" >> "$SIGN_LOG"
echo "    -> $SIGN_LOG"

echo "[8/8] done"
echo "manifest_id : $NEW_ID"
echo "pgp_sig_sha : sha256:$PGP_SIG_SHA"
echo "ots         : $OTS_STATUS"
echo "rekor       : $REKOR_STATUS"
echo "live        : https://saviourr.org/uam-1.json"
