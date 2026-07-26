#!/usr/bin/env bash
# DISCLOSE-MESH operator CLI — full coordinated-disclosure pipeline for one target.
#
# Subcommands:
#   new <domain> [--findings-file path]   create token, load KV, optional encrypted blob upload
#   status <domain-or-token>              GET /api/r/<token>
#   release <domain-or-token> <email>     mark released:<token>, log
#   upload-report <domain-or-token> <plaintext-file>   gpg-encrypt + R2 put
#   revoke <domain-or-token>              tear down KV + R2 for token
#   list                                  GET /api/admin/tokens
#
set -euo pipefail

# ---------- color ----------
if [ -t 1 ]; then
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_BLU=$'\033[34m'
  C_YLW=$'\033[33m'; C_BLD=$'\033[1m';  C_RST=$'\033[0m'
else
  C_RED=""; C_GRN=""; C_BLU=""; C_YLW=""; C_BLD=""; C_RST=""
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENV_FILE="$ROOT/.env"
SECRET_FILE="$ROOT/keys/researcher.secret"
PUBKEY="security@saviourr.org"
LOG_FILE="$ROOT/manifest/release.log"

[ -f "$ENV_FILE" ] || { echo "${C_RED}missing $ENV_FILE${C_RST}"; exit 1; }
set -a; . "$ENV_FILE"; set +a

# Required env
need() { [ -n "${!1:-}" ] || { echo "${C_RED}missing env: $1${C_RST}"; exit 1; }; }
need CLOUDFLARE_API_TOKEN
need CLOUDFLARE_ACCOUNT_ID
need KV_TARGETS
need KV_VERIFIED
RESEARCHER_DOMAIN="${RESEARCHER_DOMAIN:-saviourr.org}"
SITE_BASE="${SITE_BASE:-https://$RESEARCHER_DOMAIN}"
R2_BUCKET="${R2_BUCKET:-disclose-mesh-reports}"

API="https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID"
AUTH=(-H "Authorization: Bearer $CLOUDFLARE_API_TOKEN")

# ---------- helpers ----------
hex32() { case "$1" in [0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) [ ${#1} -eq 32 ] && return 0;; esac; return 1; }

token_for_domain() {
  local domain="$1"
  [ -f "$SECRET_FILE" ] || { echo "${C_RED}missing $SECRET_FILE${C_RST}" >&2; exit 1; }
  python3 - "$domain" "$SECRET_FILE" <<'PY'
import sys, hmac, hashlib, pathlib
domain = sys.argv[1].strip().lower().rstrip(".")
secret = pathlib.Path(sys.argv[2]).read_bytes().strip()
if len(secret) < 32:
    sys.exit("secret must be >=32 bytes")
print(hmac.new(secret, domain.encode(), hashlib.sha256).hexdigest()[:32])
PY
}

challenge_for_token() {
  python3 -c "import hashlib,sys;print('disclose-mesh-verify='+hashlib.sha256(sys.argv[1].encode()).hexdigest()[:24])" "$1"
}

resolve_token() {
  # input: domain or 32-hex token. Output: token. Also stash domain in $RESOLVED_DOMAIN if known.
  local in="$1"
  if hex32 "$in"; then
    RESOLVED_DOMAIN=""
    echo "$in"
  else
    RESOLVED_DOMAIN="$in"
    token_for_domain "$in"
  fi
}

kv_put() {
  local ns="$1" key="$2" value="$3" ttl="${4:-}"
  local url="$API/storage/kv/namespaces/$ns/values/$key"
  [ -n "$ttl" ] && url="${url}?expiration_ttl=$ttl"
  curl -sS -X PUT "${AUTH[@]}" -H "Content-Type: text/plain" --data-binary "$value" "$url" \
    | python3 -c "import sys,json;d=json.load(sys.stdin);sys.exit(0 if d.get('success') else ('kv_put failed: '+str(d)))"
}

kv_del() {
  local ns="$1" key="$2"
  curl -sS -X DELETE "${AUTH[@]}" "$API/storage/kv/namespaces/$ns/values/$key" >/dev/null || true
}

r2_put() {
  local key="$1" file="$2"
  ( cd "$ROOT/worker" && npx --yes wrangler r2 object put "$R2_BUCKET/$key" --file="$file" --remote ) >/dev/null
}

r2_del() {
  local key="$1"
  ( cd "$ROOT/worker" && npx --yes wrangler r2 object delete "$R2_BUCKET/$key" --remote ) >/dev/null 2>&1 || true
}

api_get() { curl -sS "$SITE_BASE$1"; }

pretty_status() {
  local json="$1"
  echo "$json" | python3 -m json.tool 2>/dev/null || echo "$json"
  local state
  state=$(echo "$json" | python3 -c "import sys,json;print(json.load(sys.stdin).get('state',''))" 2>/dev/null || echo "")
  case "$state" in
    released) echo "${C_GRN}state=released${C_RST}" ;;
    verified) echo "${C_BLU}state=verified${C_RST}" ;;
    *) echo "${C_RED}state=${state:-unverified}${C_RST}" ;;
  esac
}

# ---------- subcommands ----------
cmd_new() {
  local domain="${1:?usage: disclose.sh new <domain> [--findings-file path]}"
  shift
  local findings=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --findings-file) findings="$2"; shift 2 ;;
      *) echo "unknown flag: $1"; exit 1 ;;
    esac
  done

  local token chal
  token=$(token_for_domain "$domain")
  chal=$(challenge_for_token "$token")

  local payload
  payload=$(python3 -c "import json,sys;print(json.dumps({'domain':sys.argv[1],'challenge':sys.argv[2]}))" "$domain" "$chal")
  kv_put "$KV_TARGETS" "tok:$token" "$payload"

  if [ -n "$findings" ]; then
    [ -f "$findings" ] || { echo "${C_RED}findings file not found: $findings${C_RST}"; exit 1; }
    local tmp; tmp=$(mktemp -t dm.XXXXXX.asc)
    gpg --batch --yes --armor --trust-model always --encrypt -r "$PUBKEY" -o "$tmp" "$findings"
    r2_put "$token.asc" "$tmp"
    rm -f "$tmp"
    echo "${C_GRN}[+] uploaded encrypted blob to R2: $token.asc${C_RST}"
  fi

  echo
  echo "${C_BLD}=== DISCLOSE-MESH: new target ===${C_RST}"
  echo "domain   : $domain"
  echo "token    : $token"
  echo "url      : ${C_BLD}$SITE_BASE/r/$token${C_RST}"
  echo
  echo "DNS TXT to publish at  _disclose-mesh.$domain"
  echo "  ${C_YLW}$chal${C_RST}"
  echo
  echo "endpoints:"
  echo "  status : GET  $SITE_BASE/api/r/$token"
  echo "  verify : POST $SITE_BASE/api/r/$token/verify"
  echo "  blob   : GET  $SITE_BASE/api/r/$token/blob   (gated)"
  echo
  echo "next: deliver token-URL to the target via your chosen channel"
  echo "      (server logs, brand monitoring, advisory database, security.txt)."
}

cmd_status() {
  local in="${1:?usage: disclose.sh status <domain-or-token>}"
  local token; token=$(resolve_token "$in")
  echo "token: $token"
  pretty_status "$(api_get "/api/r/$token")"
  echo
  echo "next: if state=unverified, target must publish DNS TXT then POST /verify."
  echo "      if state=verified, run: disclose.sh release $in <senior-email>"
}

cmd_release() {
  local in="${1:?usage: disclose.sh release <domain-or-token> <senior-email>}"
  local who="${2:?usage: disclose.sh release <domain-or-token> <senior-email>}"
  local token; token=$(resolve_token "$in")
  local now; now=$(date -u +%FT%TZ)
  local payload; payload=$(python3 -c "import json,sys;print(json.dumps({'released_at':sys.argv[1],'released_to':sys.argv[2]}))" "$now" "$who")
  kv_put "$KV_VERIFIED" "released:$token" "$payload" "$((90*86400))"
  mkdir -p "$(dirname "$LOG_FILE")"
  echo "$now  $token  ${RESOLVED_DOMAIN:-?}  $who" >> "$LOG_FILE"

  # KV is eventually-consistent — small wait.
  sleep 2
  local s; s=$(api_get "/api/r/$token")
  echo "$s" | python3 -m json.tool 2>/dev/null || echo "$s"
  if echo "$s" | grep -q '"released"'; then
    echo "${C_GRN}[+] released token=$token to $who at $now${C_RST}"
  else
    echo "${C_YLW}[!] state did not flip yet — KV propagation may be lagging${C_RST}"
  fi
  echo "logged: $LOG_FILE"
}

cmd_upload_report() {
  local in="${1:?usage: disclose.sh upload-report <domain-or-token> <plaintext-file>}"
  local file="${2:?usage: disclose.sh upload-report <domain-or-token> <plaintext-file>}"
  [ -f "$file" ] || { echo "${C_RED}missing file: $file${C_RST}"; exit 1; }
  local token; token=$(resolve_token "$in")
  local tmp; tmp=$(mktemp -t dm.XXXXXX.asc)
  gpg --batch --yes --armor --trust-model always --encrypt -r "$PUBKEY" -o "$tmp" "$file"
  r2_put "$token.asc" "$tmp"
  rm -f "$tmp"
  echo "${C_GRN}[+] uploaded $token.asc to R2:$R2_BUCKET${C_RST}"
}

cmd_revoke() {
  local in="${1:?usage: disclose.sh revoke <domain-or-token>}"
  local token; token=$(resolve_token "$in")
  kv_del "$KV_TARGETS"  "tok:$token"
  kv_del "$KV_VERIFIED" "v:$token"
  kv_del "$KV_VERIFIED" "released:$token"
  r2_del "$token.asc"
  echo "${C_GRN}[+] revoked token=$token (KV + R2 cleaned)${C_RST}"
}

cmd_list() {
  need ADMIN_TOKEN
  local out
  out=$(curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" "$SITE_BASE/api/admin/tokens")
  echo "$out" | python3 - <<'PY'
import sys, json
try:
    data = json.load(sys.stdin)
except Exception:
    print("non-json response"); sys.exit(0)
items = data if isinstance(data, list) else data.get("tokens") or data.get("result") or []
RED="\033[31m"; BLU="\033[34m"; GRN="\033[32m"; RST="\033[0m"
print(f"{'PREFIX':<10} {'DOMAIN':<32} {'STATE':<10} {'VERIFIED_AT':<22} {'RELEASED_AT'}")
for it in items:
    tok = it.get("token","")
    pfx = tok[:8]
    dom = it.get("domain","?")
    st  = it.get("state","unverified")
    va  = it.get("verified_at","-") or "-"
    ra  = it.get("released_at","-") or "-"
    color = GRN if st=="released" else BLU if st=="verified" else RED
    print(f"{pfx:<10} {dom:<32} {color}{st:<10}{RST} {va:<22} {ra}")
PY
}

cmd_help() {
  cat <<EOF
${C_BLD}disclose.sh — DISCLOSE-MESH operator CLI${C_RST}

  ${C_BLD}new${C_RST} <domain> [--findings-file path]
        Generate token, register tok:<token> in TARGETS KV.
        With --findings-file: gpg-encrypt to security@saviourr.org and upload to R2.
        Prints token-URL, expected DNS TXT challenge, and /api endpoints.

  ${C_BLD}status${C_RST} <domain-or-token>
        GET $SITE_BASE/api/r/<token> and pretty-print state.

  ${C_BLD}release${C_RST} <domain-or-token> <senior-email>
        Set released:<token> in VERIFIED KV (TTL 90d). Confirm via /api.
        Append to manifest/release.log.

  ${C_BLD}upload-report${C_RST} <domain-or-token> <plaintext-file>
        gpg-encrypt and put <token>.asc to R2:$R2_BUCKET. Idempotent.

  ${C_BLD}revoke${C_RST} <domain-or-token>
        Delete tok:, v:, released: from KV and remove <token>.asc from R2.

  ${C_BLD}list${C_RST}
        GET /api/admin/tokens (Bearer ADMIN_TOKEN). Tabular.

  ${C_BLD}help${C_RST}
        This screen.
EOF
}

# ---------- dispatch ----------
sub="${1:-help}"; shift || true
case "$sub" in
  new)            cmd_new "$@" ;;
  status)         cmd_status "$@" ;;
  release)        cmd_release "$@" ;;
  upload-report)  cmd_upload_report "$@" ;;
  revoke)         cmd_revoke "$@" ;;
  list)           cmd_list "$@" ;;
  help|-h|--help) cmd_help ;;
  *) echo "unknown subcommand: $sub"; cmd_help; exit 1 ;;
esac
