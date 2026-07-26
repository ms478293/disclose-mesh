#!/usr/bin/env python3
"""cfpb.py — Layer 8 — Consumer Financial Protection Bureau notification.

For findings tagged sector=financial OR domain in known financial TLD list.
CFPB intake: info@cfpb.gov  (also https://www.consumerfinance.gov/complaint/
for consumer complaints; this is a regulator-to-regulator informational notice).
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR)

CHANNEL = "cfpb"
CFPB_EMAIL = "info@cfpb.gov"
FINANCE_HINTS = ("bank", "credit", "loan", "financial", "capital",
                 "mortgage", "lend", "pay", "wallet")


def is_financial(rec: dict) -> bool:
    if rec.get("sector") == "financial":
        return True
    d = rec["domain"].lower()
    return any(h in d for h in FINANCE_HINTS)


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if not is_financial(rec):
            emit_receipt(logf, rec["domain"], CHANNEL, "-",
                         {}, "skipped_not_financial", args.live)
            continue
        body = boilerplate(rec["domain"], rec["token"],
                           rec.get("finding_summary", ""),
                           rec.get("finding_severity", "unknown"),
                           rec.get("evidence_url", ""))
        body += ("\n\nCFPB regulator notice: coordinated security disclosure "
                 "potentially affecting a consumer-financial product or service. "
                 "GLBA Safeguards Rule and Regulation P implications may apply. "
                 "CSAF feed: https://saviourr.org/csaf/")
        payload = {"from": OPERATOR, "to": CFPB_EMAIL,
                   "subject": f"CFPB notice — coordinated vulnerability disclosure — {rec['domain']}",
                   "body": body}
        status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
        emit_receipt(logf, rec["domain"], CHANNEL, CFPB_EMAIL, payload, status, args.live)
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
