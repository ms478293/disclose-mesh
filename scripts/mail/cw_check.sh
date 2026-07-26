#!/usr/bin/env bash
# cw_check.sh — verify SES sending limits + sandbox status.
#
# Calls SES GetSendQuota via raw HTTPS + SigV4 (no aws-cli dependency, but if
# `aws` is on PATH we use it for nicer output).
#
# Operator runs this after pasting AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
# into .env to confirm SES is approved + has headroom.
set -eu

ENV_FILE="/Users/mkt/disclose-mesh/.env"
if [ ! -f "$ENV_FILE" ]; then
  echo "[cw_check] missing $ENV_FILE"; exit 1
fi
# shellcheck disable=SC1090
set -a; . "$ENV_FILE"; set +a

if [ -z "${AWS_ACCESS_KEY_ID:-}" ] || [ -z "${AWS_SECRET_ACCESS_KEY:-}" ]; then
  echo "AWS_ACCESS_KEY_ID not set in $ENV_FILE — paste creds, re-run."
  exit 2
fi

REGION="${AWS_REGION:-us-east-1}"

if command -v aws >/dev/null 2>&1; then
  echo "[cw_check] using aws-cli"
  aws ses get-send-quota --region "$REGION" || {
    echo "[cw_check] GetSendQuota failed — check key/region/permissions"
    exit 3
  }
  echo
  echo "[cw_check] account-level send statistics (last 14d):"
  aws ses get-account-sending-enabled --region "$REGION" || true
  aws sesv2 get-account --region "$REGION" 2>/dev/null \
    | grep -E '"ProductionAccessEnabled"|"SendingEnabled"' || true
  exit 0
fi

# Fallback: minimal Python SigV4 caller.
python3 - <<'PY'
import os, sys, hashlib, hmac, datetime, urllib.parse, urllib.request, re

ak  = os.environ["AWS_ACCESS_KEY_ID"]
sk  = os.environ["AWS_SECRET_ACCESS_KEY"]
region = os.environ.get("AWS_REGION", "us-east-1")
host = f"email.{region}.amazonaws.com"
payload = urllib.parse.urlencode({"Action":"GetSendQuota","Version":"2010-12-01"}).encode()

t = datetime.datetime.utcnow()
amz = t.strftime("%Y%m%dT%H%M%SZ"); ds = t.strftime("%Y%m%d")
ph = hashlib.sha256(payload).hexdigest()
ct = "application/x-www-form-urlencoded"
ch = f"content-type:{ct}\nhost:{host}\nx-amz-date:{amz}\n"
sh = "content-type;host;x-amz-date"
cr = f"POST\n/\n\n{ch}\n{sh}\n{ph}"
cs = f"{ds}/{region}/ses/aws4_request"
sts = f"AWS4-HMAC-SHA256\n{amz}\n{cs}\n{hashlib.sha256(cr.encode()).hexdigest()}"
def H(k,m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
kd = H(("AWS4"+sk).encode(), ds)
kr = hmac.new(kd, region.encode(), hashlib.sha256).digest()
ksv= hmac.new(kr, b"ses", hashlib.sha256).digest()
ks = hmac.new(ksv, b"aws4_request", hashlib.sha256).digest()
sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
auth = f"AWS4-HMAC-SHA256 Credential={ak}/{cs}, SignedHeaders={sh}, Signature={sig}"
req = urllib.request.Request(f"https://{host}/", data=payload, headers={
    "Content-Type":ct, "Host":host, "X-Amz-Date":amz, "Authorization":auth,
}, method="POST")
try:
    body = urllib.request.urlopen(req, timeout=15).read().decode()
except Exception as e:
    print("[cw_check] error:", e); sys.exit(3)
def f(tag):
    m = re.search(f"<{tag}>([^<]+)</{tag}>", body); return m.group(1) if m else "?"
print(f"  Max24HourSend:  {f('Max24HourSend')}")
print(f"  SentLast24Hours: {f('SentLast24Hours')}")
print(f"  MaxSendRate (per second): {f('MaxSendRate')}")
print()
sandbox_hint = float(f('Max24HourSend') or 0) <= 200
print("  Sandbox-ish (<=200/24h)?  ", sandbox_hint, "  -- if true, request production access")
PY
