#!/usr/bin/env python3
"""obb.py — Layer 8 — Open Banking notification for banking targets.

For findings tagged sector=banking OR matching banking heuristics, emits
payload to:
  - UK Open Banking Implementation Entity:    incidents@openbanking.org.uk
  - EU Berlin Group hub:                       info@berlin-group.org
  - US Financial Data Exchange (FDX):          security@financialdataexchange.org

Operator may add country-specific OBB regulators via OBB_EXTRA_RECIPIENTS env.
"""
from __future__ import annotations
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR)

CHANNEL = "obb"

OBB_RECIPIENTS = [
    "incidents@openbanking.org.uk",
    "info@berlin-group.org",
    "security@financialdataexchange.org",
]
BANK_HINTS = ("bank", "banking", "openbanking", "psd2", "fintech")


def is_banking(rec: dict) -> bool:
    if rec.get("sector") in ("banking", "open_banking"):
        return True
    d = rec["domain"].lower()
    return any(h in d for h in BANK_HINTS)


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    extra = [e.strip() for e in os.environ.get("OBB_EXTRA_RECIPIENTS", "").split(",") if e.strip()]
    recipients = OBB_RECIPIENTS + extra
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if not is_banking(rec):
            emit_receipt(logf, rec["domain"], CHANNEL, "-",
                         {}, "skipped_not_banking", args.live)
            continue
        body = boilerplate(rec["domain"], rec["token"],
                           rec.get("finding_summary", ""),
                           rec.get("finding_severity", "unknown"),
                           rec.get("evidence_url", ""))
        body += ("\n\nOpen Banking notice: PSD2/FCA/CMA9/FDX-relevant security "
                 "issue affecting a participant in the open-banking ecosystem. "
                 "Coordinated disclosure — CSAF: https://saviourr.org/csaf/")
        for to in recipients:
            payload = {"from": OPERATOR, "to": to,
                       "subject": f"Open Banking security notice — {rec['domain']}",
                       "body": body}
            status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
            emit_receipt(logf, rec["domain"], CHANNEL, to, payload, status, args.live)
            update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
