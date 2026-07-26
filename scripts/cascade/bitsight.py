#!/usr/bin/env python3
"""bitsight.py — Layer 3 — BitSight dispute submission.

Status (May 2026): BitSight dispute portal requires authenticated login at
  https://service.bitsighttech.com/  (web-form only).
  Reference docs:
    https://help.bitsighttech.com/hc/en-us/articles/360036596854
    https://www.bitsight.com/security-ratings

There is no public REST endpoint for unauthenticated dispute submission.
This script generates the FORM PAYLOAD (operator pastes into the portal)
and a chrome-devtools MCP recipe for automated submission once an operator
session cookie is available.

Operator action required: log into BitSight portal, capture session cookie
into env var BITSIGHT_COOKIE, then re-run with --live. Otherwise run the
chrome-devtools MCP recipe printed in the dry-run payload.

Usage:
  cat findings.jsonl | bitsight.py [--live] [--rate 0.5]
"""
from __future__ import annotations
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, token_url, update_kv_receipt)

CHANNEL = "bitsight"
PORTAL_URL = "https://service.bitsighttech.com/disputes/new"


def build_payload(rec: dict) -> dict:
    return {
        "company_domain": rec["domain"],
        "dispute_type": "vulnerability_disclosure",
        "severity": rec.get("finding_severity", "unknown"),
        "summary": rec.get("finding_summary", ""),
        "evidence_url": rec.get("evidence_url", ""),
        "verification_url": token_url(rec["token"]),
        "narrative": boilerplate(
            rec["domain"], rec["token"],
            rec.get("finding_summary", ""),
            rec.get("finding_severity", "unknown"),
            rec.get("evidence_url", ""),
        ),
        "_portal": PORTAL_URL,
        "_devtools_recipe": [
            f"navigate_page url={PORTAL_URL}",
            "fill selector=#dispute-type value='Vulnerability Disclosure'",
            "fill selector=#company-domain value={domain}",
            "fill selector=#summary value={summary}",
            "fill selector=#narrative value={narrative}",
            "click selector=button[type=submit]",
        ],
    }


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    cookie = os.environ.get("BITSIGHT_COOKIE")
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        payload = build_payload(rec)
        if args.live:
            status = "operator_required_portal_form" if cookie else "blocked_no_session"
        else:
            status = "dry_run_payload_ready"
        emit_receipt(logf, rec["domain"], CHANNEL, PORTAL_URL,
                     payload, status, args.live)
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
