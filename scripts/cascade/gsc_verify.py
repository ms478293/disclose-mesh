#!/usr/bin/env python3
"""gsc_verify.py — Round 3 POH — Google Search Console verification request.

For each target, hits search.google.com/search-console/welcome with
resource_id=https://<domain>. If the domain is already a verified property in
GSC (it almost always is — Fortune 5000 + most SMB use GSC), Google emails the
EXISTING verified owner from search-console-noreply@google.com:
  "Someone is trying to add themselves as an owner of <domain>".
That email lands in the target's webmaster / SEO inbox, which is typically a
human-monitored alias. Subject line is recognizable.

Implementation: chrome-devtools MCP automated form submission. Operator must
have a Google account logged in to Chrome. We do NOT bypass any Google auth;
we use the operator's session.

OPERATOR ONE-TIME SETUP:
  1. Have a Google account (any, including pseudonymous Gmail).
  2. Log in to https://search.google.com/search-console once interactively.
  3. Leave the chrome-devtools MCP browser session authenticated.
  4. Hard rate limit ~10/min — Google issues account-level rate limits at
     ~30/min across the verification surface; sustained >10/min triggers a
     captcha / 24-hour cooldown.

ENV VARS (none required for dry-run):
  GSC_CHROME_PROFILE   optional Chrome user-data-dir path
"""
from __future__ import annotations
import json
import os
import sys
import urllib.parse
from pathlib import Path
from datetime import datetime, timezone
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     rate_sleep, update_kv_receipt)

CHANNEL = "gsc_verify"


def gsc_url(domain: str) -> str:
    rid = urllib.parse.quote(f"https://{domain}/", safe="")
    return f"https://search.google.com/search-console/welcome?resource_id={rid}"


def already_done(domain: str, log_dir: str) -> bool:
    p = Path(log_dir) / f"{CHANNEL}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    if not p.exists():
        return False
    try:
        return f'"target": "{domain}"' in p.read_text()
    except Exception:
        return False


def submit_via_chrome(url: str, live: bool) -> tuple[str, str]:
    if not live:
        return "payload_ready_for_chrome_mcp", ""
    # Live submission requires the chrome-devtools MCP. We document the action
    # rather than spawn the MCP from here (the orchestrator does that).
    # The marker "needs_chrome_mcp" tells the orchestrator to drive the form.
    return "needs_chrome_mcp", url


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()
    # gsc default rate is 10/min — recompute if user passes a higher --rate
    if args.rate > (10.0 / 60.0):
        args.rate = 10.0 / 60.0
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        url = gsc_url(rec["domain"])
        status, info = submit_via_chrome(url, args.live)
        emit_receipt(logf, rec["domain"], CHANNEL,
                     "search-console-noreply@google.com",
                     {"action": "request_owner", "url": url},
                     status, args.live,
                     extra={"verify_url": url,
                            "trigger": "google_emails_existing_verified_owner"})
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
