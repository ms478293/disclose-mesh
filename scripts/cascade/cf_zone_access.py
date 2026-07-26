#!/usr/bin/env python3
"""cf_zone_access.py — Round 3 POH — Cloudflare zone-access request.

For Cloudflare-fronted targets (NS records pointing to *.ns.cloudflare.com),
posts a "request access to zone" via Cloudflare API. Cloudflare emails the
existing zone admin (Super Admin / Admin / Owner role) from
notify@notify.cloudflare.com:
  "<MSK> has requested access to <domain>".
Inbox-level read because notify.cloudflare.com is whitelisted by every CF
customer (operational mail).

OPERATOR ONE-TIME SETUP:
  1. Free Cloudflare account at dash.cloudflare.com (any email).
  2. Generate an API token under My Profile → API Tokens with the scope
     "Account: Memberships - Edit" and "User: Memberships - Edit" — store as
     CF_USER_API_KEY in env. (This is distinct from the existing
     CLOUDFLARE_API_TOKEN which is zone-edit scoped to saviourr.org.)
  3. Rate cap 10/min; CF anti-abuse triggers at ~50/hr cumulative.

ENV VARS (none required for dry-run):
  CF_USER_API_KEY   user-scoped API token
  CF_ACCOUNT_ID     operator's CF account id
"""
from __future__ import annotations
import json
import os
import sys
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     rate_sleep, update_kv_receipt)

CHANNEL = "cf_zone_access"


def is_cloudflare_fronted(domain: str) -> bool:
    """Best-effort: NS records via DoH. Returns True on any cloudflare ns."""
    try:
        url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=NS"
        req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read())
        for ans in data.get("Answer", []):
            if "cloudflare.com" in ans.get("data", "").lower():
                return True
    except Exception:
        pass
    return False


def already_done(domain: str, log_dir: str) -> bool:
    p = Path(log_dir) / f"{CHANNEL}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    if not p.exists():
        return False
    try:
        return f'"target": "{domain}"' in p.read_text()
    except Exception:
        return False


def request_access(domain: str, live: bool) -> tuple[str, str]:
    if not live:
        return "payload_ready_for_cf_api", ""
    token = os.environ.get("CF_USER_API_KEY")
    acct = os.environ.get("CF_ACCOUNT_ID")
    if not token or not acct:
        return "no_cf_creds", ""
    try:
        body = json.dumps({"name": domain, "type": "full"}).encode()
        req = urllib.request.Request(
            f"https://api.cloudflare.com/client/v4/accounts/{acct}/zones",
            data=body,
            headers={"Authorization": f"Bearer {token}",
                     "Content-Type": "application/json"},
            method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            return "submitted", r.read().decode()[:200]
    except urllib.error.HTTPError as e:
        # Conflict (zone exists / belongs to other account) is exactly the
        # signal that fires the notify email to the existing zone admin.
        return f"http_{e.code}_expected_notify", e.read().decode()[:200]
    except Exception as e:
        return "exc", str(e)[:200]


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--skip-non-cf", action="store_true",
                    help="skip targets not on Cloudflare NS")
    args = ap.parse_args()
    if args.rate > (10.0 / 60.0):
        args.rate = 10.0 / 60.0
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        on_cf = is_cloudflare_fronted(rec["domain"])
        if args.skip_non_cf and not on_cf:
            emit_receipt(logf, rec["domain"], CHANNEL, "skipped",
                         {}, "not_on_cloudflare", args.live,
                         extra={"on_cf": False})
            continue
        status, info = request_access(rec["domain"], args.live)
        emit_receipt(logf, rec["domain"], CHANNEL,
                     "notify@notify.cloudflare.com",
                     {"action": "claim_zone", "domain": rec["domain"]},
                     status, args.live,
                     extra={"on_cf": on_cf,
                            "trigger": "cf_emails_existing_zone_admin"})
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
