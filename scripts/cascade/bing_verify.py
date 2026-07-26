#!/usr/bin/env python3
"""bing_verify.py — Round 3 POH — Bing Webmaster Tools verification request.

Same mechanism as gsc_verify.py but for Bing. Bing Webmaster Tools (BWT) emails
the existing verified site owner when a new user attempts to claim a property
they already own. Trigger sender: webmaster_no_reply@microsoft.com.

OPERATOR ONE-TIME SETUP:
  1. Microsoft account (live.com / outlook.com — pseudonymous OK).
  2. Log in once at https://www.bing.com/webmasters/home and accept TOS.
  3. Keep chrome-devtools MCP browser session authenticated.
  4. Rate cap ~10/min (Microsoft's anti-abuse triggers above ~20/min).

ENV VARS (none required for dry-run):
  BWT_CHROME_PROFILE   optional Chrome user-data-dir path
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

CHANNEL = "bing_verify"


def bwt_url(domain: str) -> str:
    return ("https://www.bing.com/webmasters/home/addsite?siteUrl=" +
            urllib.parse.quote(f"https://{domain}/", safe=""))


def already_done(domain: str, log_dir: str) -> bool:
    p = Path(log_dir) / f"{CHANNEL}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    if not p.exists():
        return False
    try:
        return f'"target": "{domain}"' in p.read_text()
    except Exception:
        return False


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()
    if args.rate > (10.0 / 60.0):
        args.rate = 10.0 / 60.0
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        url = bwt_url(rec["domain"])
        status = "payload_ready_for_chrome_mcp" if not args.live else "needs_chrome_mcp"
        emit_receipt(logf, rec["domain"], CHANNEL,
                     "webmaster_no_reply@microsoft.com",
                     {"action": "add_site", "url": url},
                     status, args.live,
                     extra={"verify_url": url,
                            "trigger": "bing_emails_existing_verified_owner"})
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
