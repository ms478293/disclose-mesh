#!/usr/bin/env python3
"""
Open Bug Bounty submitter (purpose-built unilateral coordinated disclosure).
OBB auto-emails WHOIS + security.txt + abuse@/admin@/info@ on submission.
~862k lifetime disclosures, ISO 29147 compliant.

Submission requires reproducible non-intrusive evidence per target.
DRY-RUN BY DEFAULT.
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path
import urllib.request

OBB_USER = os.environ.get("OBB_USER")
OBB_TOKEN = os.environ.get("OBB_TOKEN")

def submit(target, advisory_url, vuln_type, evidence_url, dry):
    body = {
        "url": f"https://{target}",
        "vuln_type": vuln_type,
        "description": f"Coordinated non-intrusive disclosure pending owner contact at {advisory_url}",
        "evidence": evidence_url,
    }
    if dry:
        return "DRY", json.dumps(body)[:200]
    req = urllib.request.Request(
        "https://www.openbugbounty.org/api/1/report",
        headers={"Authorization": f"Bearer {OBB_TOKEN}", "Content-Type": "application/json"},
        data=json.dumps(body).encode(), method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status, r.read().decode("utf-8", "ignore")[:200]

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--targets-jsonl", required=True)
    a.add_argument("--site-base", required=True)
    a.add_argument("--vuln-type", default="information-disclosure")
    a.add_argument("--evidence-dir", required=True)
    a.add_argument("--rate-per-min", type=int, default=10)
    a.add_argument("--confirm", action="store_true")
    a.add_argument("--limit", type=int, default=0)
    a.add_argument("--log", default=str(Path.home()/"disclose-mesh/manifest/obb.log"))
    args = a.parse_args()
    dry = not args.confirm
    if not dry and not (OBB_USER and OBB_TOKEN):
        sys.exit("missing OBB_USER / OBB_TOKEN env")
    Path(args.log).parent.mkdir(parents=True, exist_ok=True)
    ev = Path(args.evidence_dir)
    n = 0
    with open(args.targets_jsonl) as f, open(args.log, "a") as logf:
        for line in f:
            r = json.loads(line)
            d, t = r["domain"], r["token"]
            evp = ev / f"{d}.evidence.json"
            if not evp.exists():
                logf.write(json.dumps({"skip": d, "reason": "no-evidence"}) + "\n")
                continue
            ev_url = f"{args.site_base}/r/{t}"
            try:
                status, body = submit(d, ev_url, args.vuln_type, ev_url, dry)
            except Exception as e:
                status, body = "ERR", str(e)[:200]
            logf.write(json.dumps({"domain": d, "obb": status, "body": body}) + "\n")
            n += 1
            if args.limit and n >= args.limit: break
            time.sleep(60.0 / max(1, args.rate_per_min))
    print(f"[{('DRY' if dry else 'LIVE')}] OBB processed {n} -> {args.log}")

if __name__ == "__main__":
    main()
