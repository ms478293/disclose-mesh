#!/usr/bin/env python3
"""cloud_abuse_cascade.py — Round 4 POH — Cloud-provider abuse cascade.

Files via abuse@ at the cloud provider hosting the target's IPs. Determines
provider via reverse-DNS + ASN (Team Cymru DNS). Each provider's TOS
contractually obligates customer notification on legitimate security reports.

OPERATOR ONE-TIME SETUP:
  None beyond .env. Most providers accept email; AWS/GCP/Azure/Alibaba require
  web forms — those receipts emit payload_ready_for_chrome_mcp.

ENV VARS (none required for dry-run):
  RESEND_API_KEY    if present, used to send via Resend
"""
from __future__ import annotations
import json
import os
import sys
import socket
import urllib.request
from pathlib import Path
from datetime import datetime, timezone
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR)

CHANNEL = "cloud_abuse"

# (substring-of-ASN-name OR substring-of-PTR) -> (kind, intake)
PROVIDER_INTAKES = [
    ("amazon",          ("WEB", "https://support.aws.amazon.com/#/contacts/report-abuse")),
    ("aws",             ("WEB", "https://support.aws.amazon.com/#/contacts/report-abuse")),
    ("google",          ("WEB", "https://support.google.com/code/contact/cloud_platform_report")),
    ("microsoft",       ("WEB", "https://msrc.microsoft.com/report/abuse")),
    ("azure",           ("WEB", "https://msrc.microsoft.com/report/abuse")),
    ("digitalocean",    ("EMAIL", "abuse@digitalocean.com")),
    ("ovh",             ("EMAIL", "abuse@ovh.net")),
    ("hetzner",         ("EMAIL", "abuse@hetzner.com")),
    ("linode",          ("EMAIL", "abuse@linode.com")),
    ("akamai",          ("EMAIL", "abuse@linode.com")),
    ("vultr",           ("EMAIL", "abuse@vultr.com")),
    ("ibm",             ("EMAIL", "abuse@softlayer.com")),
    ("oracle",          ("EMAIL", "abuse@oracle.com")),
    ("alibaba",         ("WEB", "https://www.alibabacloud.com/campaign/anti-abuse-policy")),
    ("tencent",         ("EMAIL", "abuse@tencent.com")),
    ("cloudflare",      ("EMAIL", "abuse@cloudflare.com")),
    ("fastly",          ("EMAIL", "abuse@fastly.com")),
]


def lookup_provider(domain: str) -> tuple[str, str, str]:
    """Return (asn_name_lower, ptr, ip) — best-effort."""
    try:
        ip = socket.gethostbyname(domain)
    except Exception:
        return ("", "", "")
    ptr = ""
    try:
        ptr = socket.gethostbyaddr(ip)[0].lower()
    except Exception:
        pass
    asn_name = ""
    try:
        # Team Cymru DNS: <reversed-ip>.origin.asn.cymru.com TXT -> "ASN | CIDR | CC | Registry | Date"
        rev = ".".join(reversed(ip.split(".")))
        host = f"{rev}.origin.asn.cymru.com"
        # ask Cloudflare DoH for TXT
        url = f"https://cloudflare-dns.com/dns-query?name={host}&type=TXT"
        req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read())
        for ans in data.get("Answer", []):
            txt = ans.get("data", "").strip('"')
            asn = txt.split("|")[0].strip()
            if asn:
                # AS-name lookup
                url2 = f"https://cloudflare-dns.com/dns-query?name=AS{asn}.asn.cymru.com&type=TXT"
                req2 = urllib.request.Request(url2, headers={"accept": "application/dns-json"})
                with urllib.request.urlopen(req2, timeout=5) as r2:
                    d2 = json.loads(r2.read())
                for a2 in d2.get("Answer", []):
                    asn_name = a2.get("data", "").strip('"').lower()
                    break
                break
    except Exception:
        pass
    return (asn_name, ptr, ip)


def pick(asn_name: str, ptr: str) -> tuple[str, str, str]:
    blob = f"{asn_name} {ptr}".lower()
    for needle, (kind, dest) in PROVIDER_INTAKES:
        if needle in blob:
            return (kind, dest, needle)
    return ("UNKNOWN", "", "")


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
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        asn, ptr, ip = lookup_provider(rec["domain"])
        kind, dest, matched = pick(asn, ptr)
        body = boilerplate(rec["domain"], rec["token"],
                           rec.get("finding_summary", ""),
                           rec.get("finding_severity", "unknown"))
        body += ("\n\nFiled to cloud-provider abuse intake. Per provider TOS, "
                 "you are obligated to forward legitimate security reports to "
                 "the affected customer. This is a cooperative coordinated "
                 "disclosure under a 90-day window — please pass the per-target "
                 "verify URL to the customer of record.\n")
        payload = {"from": OPERATOR,
                   "to": dest or "unknown",
                   "subject": f"Coordinated disclosure — customer of record at {ip or rec['domain']}",
                   "body": body, "asn_name": asn, "ptr": ptr, "ip": ip,
                   "intake_kind": kind}
        if kind == "EMAIL":
            status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
        elif kind == "WEB":
            status = "payload_ready_for_chrome_mcp" if not args.live else "needs_chrome_mcp"
        else:
            status = "cloud_intake_unknown"
        emit_receipt(logf, rec["domain"], CHANNEL, dest or "unknown",
                     payload, status, args.live,
                     extra={"asn": asn, "ptr": ptr, "ip": ip,
                            "matched": matched, "intake_kind": kind})
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
