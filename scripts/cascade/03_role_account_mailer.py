#!/usr/bin/env python3
"""
Direct legitimate-channel mailer — RFC 2142 role accounts + WHOIS abuse + CAA contactemail.
Per-target email cites finding class + token URL; no findings inside.
Generates passive DMARC rua + TLSRPT rua entries for free.

Uses Resend (preferred) or AWS SES. DRY-RUN BY DEFAULT.
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path
import urllib.request

RESEND_KEY = os.environ.get("RESEND_API_KEY")

TEMPLATE = """Hello,

This is a coordinated security disclosure from an attributed independent researcher.

A finding affecting {domain} is documented in our cryptographically-signed advisory manifest. The finding itself is NOT in this email; release is gated on (1) you proving control of {domain} via DNS-TXT challenge and (2) a senior contact (CISO/CTO/owner-of-record) replying from a domain-bound mailbox.

Token URL: {site}/r/{token}
Manifest:  {site}/uam-1.json
Researcher PGP fingerprint: {pgp_fpr}
Researcher ORCID: {orcid}

Verification cross-references:
- Sigstore Rekor inclusion proof: see /uam-1.json
- Zenodo DOI: published with ORCID author binding
- security.txt: {site}/.well-known/security.txt

If you do not wish to receive a follow-up, reply with subject "OPT-OUT {token}" and we'll suppress further channels for {domain}.

— DISCLOSE-MESH
"""

def send_resend(to, subj, body, frm, dry):
    payload = {"from": frm, "to": [to], "subject": subj, "text": body,
               "headers": {"List-Unsubscribe": "<mailto:opt-out@{}>".format(frm.split('@')[-1].rstrip('>'))}}
    if dry: return ("DRY", json.dumps(payload)[:160])
    req = urllib.request.Request("https://api.resend.com/emails",
        headers={"Authorization": f"Bearer {RESEND_KEY}", "Content-Type": "application/json"},
        data=json.dumps(payload).encode(), method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status, r.read().decode("utf-8", "ignore")[:200]

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--targets-jsonl", required=True)
    a.add_argument("--site-base", required=True)
    a.add_argument("--from-addr", required=True, help="security@<researcher_domain>")
    a.add_argument("--pgp-fpr-file", required=True)
    a.add_argument("--orcid", required=True)
    a.add_argument("--evidence-dir", required=True)
    a.add_argument("--whois-dir", default=str(Path.home()/"disclose-mesh/manifest/whois"),
                   help="dir of <domain>.whois.json with {abuse, admin, tech, registrant} email arrays")
    a.add_argument("--caa-dir", default=str(Path.home()/"disclose-mesh/manifest/caa"),
                   help="dir of <domain>.caa.json with {contactemail: [...]}")
    a.add_argument("--rate-per-min", type=int, default=30)
    a.add_argument("--confirm", action="store_true")
    a.add_argument("--limit", type=int, default=0)
    a.add_argument("--log", default=str(Path.home()/"disclose-mesh/manifest/mailer.log"))
    args = a.parse_args()
    dry = not args.confirm
    if not dry and not RESEND_KEY:
        sys.exit("missing RESEND_API_KEY")
    pgp = Path(args.pgp_fpr_file).read_text().strip()
    Path(args.log).parent.mkdir(parents=True, exist_ok=True)
    ev = Path(args.evidence_dir)
    whdir = Path(args.whois_dir); whdir.mkdir(parents=True, exist_ok=True)
    cadir = Path(args.caa_dir); cadir.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(args.targets_jsonl) as f, open(args.log, "a") as logf:
        for line in f:
            r = json.loads(line)
            d, t = r["domain"], r["token"]
            if not (ev / f"{d}.evidence.json").exists():
                logf.write(json.dumps({"skip": d, "reason": "no-evidence"}) + "\n")
                continue
            recipients = set([
                f"security@{d}", f"abuse@{d}", f"postmaster@{d}", f"hostmaster@{d}",
            ])
            wh = whdir / f"{d}.whois.json"
            if wh.exists():
                wj = json.loads(wh.read_text() or "{}")
                for k in ("abuse", "admin", "tech", "registrant"):
                    for e in wj.get(k, []):
                        if "@" in e: recipients.add(e.lower())
            ca = cadir / f"{d}.caa.json"
            if ca.exists():
                cj = json.loads(ca.read_text() or "{}")
                for e in cj.get("contactemail", []):
                    if "@" in e: recipients.add(e.lower())
            body = TEMPLATE.format(domain=d, site=args.site_base, token=t, pgp_fpr=pgp, orcid=args.orcid)
            subj = f"Security advisory pending for {d} — token {t[:8]}…"
            for to in sorted(recipients):
                try:
                    status, b = send_resend(to, subj, body, args.from_addr, dry)
                except Exception as e:
                    status, b = "ERR", str(e)[:200]
                logf.write(json.dumps({"domain": d, "to": to, "status": status, "body": b}) + "\n")
            n += 1
            if args.limit and n >= args.limit: break
            time.sleep(60.0 / max(1, args.rate_per_min))
    print(f"[{('DRY' if dry else 'LIVE')}] mailer processed {n} -> {args.log}")

if __name__ == "__main__":
    main()
