#!/usr/bin/env python3
"""blackkite.py — Layer 3 — Black Kite dispute (portal-only).

Black Kite has NO public dispute API. Disputes go through their customer
portal at https://portal.blackkite.com/ which requires a customer login.
For external researcher submissions the documented contact is
security@blackkite.com.

This script is payload-only: it emits a structured payload + email body
suitable for operator manual submission via the portal AND a fallback email
to security@blackkite.com.
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, token_url, update_kv_receipt)

CHANNEL = "blackkite"
PORTAL_URL = "https://portal.blackkite.com/"
FALLBACK_EMAIL = "security@blackkite.com"


def build_payload(rec: dict) -> dict:
    return {
        "rated_company_domain": rec["domain"],
        "category": "vulnerability_disclosure",
        "severity": rec.get("finding_severity", "unknown"),
        "summary": rec.get("finding_summary", ""),
        "evidence_url": rec.get("evidence_url", ""),
        "verification_url": token_url(rec["token"]),
        "email_to": FALLBACK_EMAIL,
        "email_subject": f"DISCLOSE-MESH coordinated disclosure — {rec['domain']}",
        "email_body": boilerplate(
            rec["domain"], rec["token"],
            rec.get("finding_summary", ""),
            rec.get("finding_severity", "unknown"),
            rec.get("evidence_url", ""),
        ),
        "_portal": PORTAL_URL,
    }


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        payload = build_payload(rec)
        status = "payload_ready_operator_manual" if not args.live else "operator_required_portal_form"
        emit_receipt(logf, rec["domain"], CHANNEL, FALLBACK_EMAIL,
                     payload, status, args.live)
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
