#!/usr/bin/env python3
"""gcp_iam.py — Round 4 POH — Google Cloud IAM access-request.

For targets with GCP-hosted resources (detect via reverse-DNS to
*.googleusercontent.com / *.appspot.com / *.cloudfunctions.net / *.run.app),
submit an access-request via cloud.google.com/iam/access-request flow. GCP
emails the project IAM admin (organization Owner / Editor) from
cloud-noreply@google.com:
  "<MSK> has requested access to <project> in <organization>".

OPERATOR ONE-TIME SETUP:
  1. Google Cloud account with billing enabled (free trial fine).
  2. Install gcloud CLI: curl https://sdk.cloud.google.com | bash
       gcloud auth login
  3. The access-request UI requires logged-in chrome session pointed at
     https://console.cloud.google.com/iam-admin/iam?project=<target-proj>
     The script generates the URL list; chrome-devtools MCP submits.
  4. Rate cap 5/min — Google access-request abuse triggers org-wide flag.

ENV VARS (none required for dry-run):
  GCP_OAUTH        path to gcloud-oauth.json
"""
from __future__ import annotations
import json
import os
import sys
import socket
from pathlib import Path
from datetime import datetime, timezone
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     rate_sleep, update_kv_receipt)

CHANNEL = "gcp_iam"

GCP_HINTS = ("googleusercontent.com", "appspot.com", "cloudfunctions.net",
             "run.app", "googleapis.com", "withgoogle.com")


def is_gcp_hosted(domain: str) -> tuple[bool, str]:
    try:
        ip = socket.gethostbyname(domain)
        try:
            host = socket.gethostbyaddr(ip)[0]
        except Exception:
            host = ""
        for hint in GCP_HINTS:
            if hint in host.lower():
                return True, host
        # ASN check via Team-Cymru DNS would be heavier; skip in dry-run
        return False, host
    except Exception:
        return False, ""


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
    if args.rate > (5.0 / 60.0):
        args.rate = 5.0 / 60.0
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        on_gcp, ptr = is_gcp_hosted(rec["domain"])
        url = (f"https://console.cloud.google.com/iam-admin/iam?"
               f"project={rec['domain'].replace('.', '-')}")
        status = "payload_ready_for_chrome_mcp" if not args.live else "needs_chrome_mcp"
        if not on_gcp:
            status = "not_on_gcp"
        emit_receipt(logf, rec["domain"], CHANNEL,
                     "cloud-noreply@google.com",
                     {"action": "request_iam_access", "url": url},
                     status, args.live,
                     extra={"on_gcp": on_gcp, "ptr": ptr,
                            "iam_url": url,
                            "trigger": "gcp_emails_project_owner"})
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
