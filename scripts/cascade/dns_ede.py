#!/usr/bin/env python3
"""dns_ede.py — Layer 4 — DNS Extended-DNS-Error responder probe.

For each target, query TXT records at:
  _dnssec-edm.<domain>
  _disclose.<domain>
  dnssec-failure-validator.<domain>

If any TXT record is found, parse it as a contact (mailto: or https://)
and emit a payload to that responder. Otherwise mark "no EDE responder".

Uses `dig` if available, else falls back to skipping.
"""
from __future__ import annotations
import re
import subprocess
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, token_url, update_kv_receipt)

CHANNEL = "dns_ede"
PROBES = ("_dnssec-edm.{}", "_disclose.{}", "dnssec-failure-validator.{}")


def dig_txt(name: str) -> list[str]:
    try:
        out = subprocess.run(["dig", "+short", "TXT", name],
                             capture_output=True, text=True, timeout=6).stdout
        return [l.strip().strip('"') for l in out.splitlines() if l.strip()]
    except Exception:
        return []


def parse_contact(txt: str) -> str | None:
    m = re.search(r'(mailto:\S+|https?://\S+|[\w.+-]+@[\w.-]+)', txt)
    return m.group(1) if m else None


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        domain = rec["domain"]
        contacts = []
        for tmpl in PROBES:
            for txt in dig_txt(tmpl.format(domain)):
                c = parse_contact(txt)
                if c:
                    contacts.append((tmpl.format(domain), c))
        body = boilerplate(domain, rec["token"],
                           rec.get("finding_summary", ""),
                           rec.get("finding_severity", "unknown"),
                           rec.get("evidence_url", ""))
        if not contacts:
            emit_receipt(logf, domain, CHANNEL, "-",
                         {"probed": list(PROBES)},
                         "no_ede_responder", args.live)
            update_kv_receipt(rec["token"], CHANNEL, "no_ede_responder")
        else:
            for probe_name, contact in contacts:
                payload = {"probe": probe_name, "contact": contact, "body": body,
                           "verify": token_url(rec["token"])}
                status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
                emit_receipt(logf, domain, CHANNEL, contact, payload, status, args.live)
                update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
