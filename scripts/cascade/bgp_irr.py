#!/usr/bin/env python3
"""bgp_irr.py — Layer 4 — single-AS quad-fanout.

For each finding: resolve domain -> A/AAAA -> ASN -> NOC contact + IRR
maintainer + SOA rname. Emits a JSON list of (channel, recipient, payload)
tuples per target.

External lookups (best-effort, stdlib + system tools only):
  - socket.getaddrinfo for IPs
  - dig for SOA rname (if available)
  - https://stat.ripe.net/data/whois/data.json?resource=<ip>  (NCC RIPEstat)
  - https://www.peeringdb.com/api/net?asn=<asn>               (PeeringDB)

Live-mode is operator-blocked: PeeringDB POC contact submission requires
an authenticated API key (PEERINGDB_API_KEY) and IRR RPSL changes go to
the maintainer's `mnt-by` mailbox via email — handled by MTA worker.
"""
from __future__ import annotations
import json
import socket
import subprocess
import sys
import urllib.request
import urllib.error
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, token_url, update_kv_receipt)

CHANNEL = "bgp_irr"


def resolve_ip(domain: str) -> str | None:
    try:
        return socket.getaddrinfo(domain, None)[0][4][0]
    except Exception:
        return None


def asn_for_ip(ip: str) -> dict | None:
    try:
        url = f"https://stat.ripe.net/data/network-info/data.json?resource={ip}"
        with urllib.request.urlopen(url, timeout=8) as r:
            data = json.loads(r.read())
        asns = data.get("data", {}).get("asns", [])
        return {"asn": asns[0] if asns else None, "prefix": data.get("data", {}).get("prefix")}
    except Exception:
        return None


def peeringdb_noc(asn: int) -> str | None:
    try:
        url = f"https://www.peeringdb.com/api/net?asn={asn}"
        with urllib.request.urlopen(url, timeout=8) as r:
            data = json.loads(r.read())
        nets = data.get("data") or []
        if nets:
            return nets[0].get("policy_contact") or nets[0].get("aka") or None
    except Exception:
        pass
    return None


def soa_rname(domain: str) -> str | None:
    try:
        out = subprocess.run(["dig", "+short", "SOA", domain],
                             capture_output=True, text=True, timeout=6).stdout
        parts = out.split()
        if len(parts) >= 2:
            rname = parts[1].rstrip(".")
            # convert hostmaster.example.com -> hostmaster@example.com
            first, _, rest = rname.partition(".")
            return f"{first}@{rest}" if rest else None
    except Exception:
        pass
    return None


def irr_maintainer_email(asn: int) -> str | None:
    try:
        url = f"https://stat.ripe.net/data/whois/data.json?resource=AS{asn}"
        with urllib.request.urlopen(url, timeout=8) as r:
            data = json.loads(r.read())
        for rec in data.get("data", {}).get("records", []):
            for kv in rec:
                if kv.get("key") in ("mnt-by", "admin-c", "tech-c"):
                    return f"{kv['value'].lower()}@ripe.net"
    except Exception:
        pass
    return None


def build_fanout(rec: dict) -> list[dict]:
    domain = rec["domain"]
    ip = resolve_ip(domain)
    info = asn_for_ip(ip) if ip else None
    asn = info["asn"] if info else None
    body = boilerplate(domain, rec["token"],
                       rec.get("finding_summary", ""),
                       rec.get("finding_severity", "unknown"),
                       rec.get("evidence_url", ""))
    fanout = []
    if asn:
        noc = peeringdb_noc(int(asn)) or f"noc@as{asn}.net"
        fanout.append({"channel": "peeringdb_noc", "recipient": noc,
                       "payload": {"asn": asn, "ip": ip, "body": body}})
        irr = irr_maintainer_email(int(asn))
        if irr:
            fanout.append({"channel": "irr_rpsl", "recipient": irr,
                           "payload": {"asn": asn, "rpsl_remarks": body}})
    rname = soa_rname(domain)
    if rname:
        fanout.append({"channel": "dns_soa_rname", "recipient": rname,
                       "payload": {"domain": domain, "body": body}})
    fanout.append({"channel": "ptr_dns_ede", "recipient": f"hostmaster@{domain}",
                   "payload": {"domain": domain, "body": body,
                               "verify": token_url(rec["token"])}})
    return fanout


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        fanout = build_fanout(rec)
        for entry in fanout:
            status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
            emit_receipt(logf, rec["domain"], entry["channel"], entry["recipient"],
                         entry["payload"], status, args.live,
                         extra={"fanout_size": len(fanout)})
            update_kv_receipt(rec["token"], entry["channel"], status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
