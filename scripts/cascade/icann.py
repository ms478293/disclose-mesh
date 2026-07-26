#!/usr/bin/env python3
"""icann.py — Layer 8 — ICANN compliance notification.

Pulls registrar abuse contact via RDAP (https://rdap.iana.org bootstrap)
and emits payload to BOTH the registrar abuse contact and ICANN compliance
(compliance@icann.org).

Live mode is operator-blocked: actual filing requires the ICANN complaint
web form at https://forms.icann.org/en/resources/compliance/complaints/registrars
"""
from __future__ import annotations
import json
import sys
import urllib.request
import urllib.error
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR)

CHANNEL = "icann"
ICANN_COMPLIANCE = "compliance@icann.org"


def rdap_lookup(domain: str) -> dict | None:
    try:
        # Use the IANA bootstrap-aware rdap.org alias
        url = f"https://rdap.org/domain/{domain}"
        with urllib.request.urlopen(url, timeout=10) as r:
            return json.loads(r.read())
    except Exception:
        return None


def extract_registrar_abuse(rdap: dict) -> str | None:
    if not rdap:
        return None
    for ent in rdap.get("entities", []):
        roles = ent.get("roles", [])
        if "registrar" in roles or "abuse" in roles:
            for sub in ent.get("entities", []) + [ent]:
                for v in sub.get("vcardArray", [None, []])[1] or []:
                    if v and v[0] == "email":
                        return v[3]
    return None


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        rdap = rdap_lookup(rec["domain"])
        registrar_abuse = extract_registrar_abuse(rdap) if rdap else None
        body = boilerplate(rec["domain"], rec["token"],
                           rec.get("finding_summary", ""),
                           rec.get("finding_severity", "unknown"),
                           rec.get("evidence_url", ""))
        body += ("\n\nICANN compliance reference: this notice is filed in "
                 "parallel with the registrar abuse contact. Coordinated "
                 "disclosure under 90-day window. CSAF: https://saviourr.org/csaf/")
        recipients = [ICANN_COMPLIANCE]
        if registrar_abuse:
            recipients.append(registrar_abuse)
        for to in recipients:
            payload = {"from": OPERATOR, "to": to,
                       "subject": f"ICANN/registrar notice — {rec['domain']}",
                       "body": body, "rdap_registrar_abuse": registrar_abuse}
            status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
            emit_receipt(logf, rec["domain"], CHANNEL, to, payload, status, args.live,
                         extra={"registrar_abuse_found": bool(registrar_abuse)})
            update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
