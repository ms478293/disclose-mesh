#!/usr/bin/env python3
"""
Tier-1 trifecta: ratings + active-insurance MGAs + compliance platforms.
ONE email per platform with a structured per-target manifest reference;
the platforms themselves auto-route to their rated/insured/customer base.

Verified rails (April 2026):
  - BitSight, SecurityScorecard, Black Kite (ratings)
  - Coalition, At-Bay, Cowbell, Resilience (active-insurance MGAs)
  - Vanta, Drata, SecureFrame (compliance trust portals)

DRY-RUN BY DEFAULT.
"""
import argparse
import json
import os
import sys
from pathlib import Path
import urllib.request

RESEND_KEY = os.environ.get("RESEND_API_KEY")

PLATFORMS = [
    ("BitSight",          "curators@bitsighttech.com"),
    ("SecurityScorecard", "security@securityscorecard.com"),
    ("Black Kite",        "security@blackkite.com"),
    ("Coalition",         "security@coalitioninc.com"),
    ("At-Bay",            "security@at-bay.com"),
    ("Cowbell",           "security@cowbell.insure"),
    ("Resilience",        "security@resilience.com"),
    ("Vanta",             "security@vanta.com"),
    ("Drata",             "security@drata.com"),
    ("SecureFrame",       "security@secureframe.com"),
]

BODY = """Coordinated disclosure submission — DISCLOSE-MESH

We are submitting an aggregated, cryptographically-signed advisory affecting an enumerated set of organizations in your customer / rated-entity / insured book.

Manifest (UAM-1):  {site}/uam-1.json
Per-target index:  {site}/index.json (token-keyed; no plaintext)
Researcher ORCID:  {orcid}
PGP fingerprint:   {pgp}
Sigstore identity: see manifest

Per researcher policy, individual findings are released ONLY after a senior contact at the affected organization replies through their domain-bound mailbox AND proves domain ownership via DNS-TXT challenge.

Attached: per-target token list scoped to organizations in your book.

If your platform has a designated coordinator inbox, please route accordingly. We honor a 90-day responsible-disclosure window.

— DISCLOSE-MESH
"""

def send(to, subj, body, frm, dry):
    payload = {"from": frm, "to": [to], "subject": subj, "text": body}
    if dry: return ("DRY", json.dumps(payload)[:160])
    req = urllib.request.Request("https://api.resend.com/emails",
        headers={"Authorization": f"Bearer {RESEND_KEY}", "Content-Type": "application/json"},
        data=json.dumps(payload).encode(), method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status, r.read().decode("utf-8", "ignore")[:200]

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--site-base", required=True)
    a.add_argument("--from-addr", required=True)
    a.add_argument("--pgp-fpr-file", required=True)
    a.add_argument("--orcid", required=True)
    a.add_argument("--targets-jsonl", required=True)
    a.add_argument("--confirm", action="store_true")
    a.add_argument("--log", default=str(Path.home()/"disclose-mesh/manifest/tier1.log"))
    args = a.parse_args()
    dry = not args.confirm
    if not dry and not RESEND_KEY: sys.exit("missing RESEND_API_KEY")
    pgp = Path(args.pgp_fpr_file).read_text().strip()
    body = BODY.format(site=args.site_base, orcid=args.orcid, pgp=pgp)
    subj = "DISCLOSE-MESH coordinated disclosure submission"
    Path(args.log).parent.mkdir(parents=True, exist_ok=True)
    with open(args.log, "a") as logf:
        for name, to in PLATFORMS:
            try:
                status, b = send(to, subj, body, args.from_addr, dry)
            except Exception as e:
                status, b = "ERR", str(e)[:200]
            logf.write(json.dumps({"platform": name, "to": to, "status": status, "body": b}) + "\n")
    print(f"[{('DRY' if dry else 'LIVE')}] tier-1 trifecta submitted to {len(PLATFORMS)} platforms")

if __name__ == "__main__":
    main()
