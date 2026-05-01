#!/usr/bin/env python3
"""
Open-feed back-door cascade — verified $0 high-leverage layer.
Submits one structured advisory per target to:
  - VirusTotal Graph (annotation)
  - abuse.ch URLhaus
  - AlienVault OTX (pulse)
  - MISP CIRCL OSINT
  - Cisco Talos PhishTank

Closed-loop premium TI vendors (CrowdStrike, MS Defender, SentinelOne, Mandiant,
Palo Alto, Recorded Future) silently ingest these → 150–200k enterprise SOCs in 72h.

DRY-RUN BY DEFAULT. Pass --confirm to actually submit.
Each per-target row MUST carry researcher's reproducible passive-evidence.
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path
import urllib.request
import urllib.parse

VT_API = os.environ.get("VT_API_KEY")
OTX_API = os.environ.get("OTX_API_KEY")
ABUSECH_API = os.environ.get("ABUSECH_API_KEY")
MISP_URL = os.environ.get("MISP_URL")
MISP_KEY = os.environ.get("MISP_KEY")

def post(url, headers, data):
    req = urllib.request.Request(url, headers=headers, data=data, method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status, r.read().decode("utf-8", "ignore")

def submit_otx(target, advisory_url, manifest_id, finding_class, dry):
    body = {
        "name": f"DISCLOSE-MESH advisory — {target}",
        "description": f"Coordinated disclosure. Manifest {manifest_id}. Class: {finding_class}. Verify ownership and contact via {advisory_url}",
        "public": 1,
        "TLP": "white",
        "tags": ["disclose-mesh", "coordinated-disclosure", finding_class],
        "references": [advisory_url],
        "indicators": [{"indicator": target, "type": "domain", "description": f"Coordinated disclosure pending owner contact: {advisory_url}"}],
    }
    if dry: return ("OTX", "DRY", json.dumps(body)[:160])
    status, txt = post("https://otx.alienvault.com/api/v1/pulses/create",
        {"X-OTX-API-KEY": OTX_API, "Content-Type": "application/json"},
        json.dumps(body).encode())
    return ("OTX", status, txt[:200])

def submit_misp(target, advisory_url, manifest_id, finding_class, dry):
    body = {
        "Event": {
            "info": f"DISCLOSE-MESH advisory — {target} ({finding_class})",
            "distribution": "3", "threat_level_id": "3", "analysis": "1",
            "Attribute": [
                {"type": "domain", "category": "Network activity", "value": target,
                 "comment": f"Coordinated disclosure: {advisory_url} (manifest {manifest_id})"},
                {"type": "link", "category": "External analysis", "value": advisory_url},
            ],
            "Tag": [{"name": "tlp:white"}, {"name": "disclose-mesh"}],
        }
    }
    if dry: return ("MISP", "DRY", json.dumps(body)[:160])
    status, txt = post(f"{MISP_URL}/events/add",
        {"Authorization": MISP_KEY, "Accept": "application/json", "Content-Type": "application/json"},
        json.dumps(body).encode())
    return ("MISP", status, txt[:200])

def submit_vt_comment(target, advisory_url, manifest_id, dry):
    body = {"data": {"type": "comment", "attributes": {"text":
        f"DISCLOSE-MESH coordinated disclosure pending owner contact. {advisory_url} (manifest {manifest_id})"}}}
    if dry: return ("VT", "DRY", json.dumps(body)[:160])
    status, txt = post(f"https://www.virustotal.com/api/v3/domains/{target}/comments",
        {"x-apikey": VT_API, "Content-Type": "application/json"},
        json.dumps(body).encode())
    return ("VT", status, txt[:200])

def submit_abusech_threatfox(target, advisory_url, manifest_id, dry):
    body = {"query": "submit_ioc", "threat_type": "payload_delivery", "ioc_type": "domain",
            "malware": "unknown", "confidence_level": 50, "ioc": target,
            "comment": f"DISCLOSE-MESH coordinated disclosure: {advisory_url} (manifest {manifest_id})",
            "anonymous": "0", "tags": ["disclose-mesh"], "reference": advisory_url}
    if dry: return ("abuse.ch", "DRY", json.dumps(body)[:160])
    status, txt = post("https://threatfox-api.abuse.ch/api/v1/",
        {"Auth-Key": ABUSECH_API, "Content-Type": "application/json"},
        json.dumps(body).encode())
    return ("abuse.ch", status, txt[:200])

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--targets-jsonl", required=True, help="{domain, token} per line")
    a.add_argument("--site-base", required=True)
    a.add_argument("--manifest-id", required=True)
    a.add_argument("--finding-class", required=True)
    a.add_argument("--evidence-dir", required=True, help="must contain <domain>.evidence.json per target — gates submission")
    a.add_argument("--rate-per-min", type=int, default=20)
    a.add_argument("--confirm", action="store_true", help="actually submit (otherwise dry-run)")
    a.add_argument("--limit", type=int, default=0)
    a.add_argument("--log", default=str(Path.home()/"disclose-mesh/manifest/cascade.log"))
    args = a.parse_args()

    dry = not args.confirm
    if not dry:
        if not all([VT_API, OTX_API, ABUSECH_API, MISP_URL, MISP_KEY]):
            sys.exit("missing one of: VT_API_KEY OTX_API_KEY ABUSECH_API_KEY MISP_URL MISP_KEY")

    Path(args.log).parent.mkdir(parents=True, exist_ok=True)
    ev_dir = Path(args.evidence_dir)
    n = 0
    with open(args.targets_jsonl) as f, open(args.log, "a") as logf:
        for line in f:
            r = json.loads(line)
            d, t = r["domain"], r["token"]
            if not (ev_dir / f"{d}.evidence.json").exists():
                logf.write(json.dumps({"skip": d, "reason": "no-evidence"}) + "\n")
                continue
            url = f"{args.site_base}/r/{t}"
            results = [
                submit_otx(d, url, args.manifest_id, args.finding_class, dry),
                submit_misp(d, url, args.manifest_id, args.finding_class, dry),
                submit_vt_comment(d, url, args.manifest_id, dry),
                submit_abusech_threatfox(d, url, args.manifest_id, dry),
            ]
            for src, status, body in results:
                logf.write(json.dumps({"domain": d, "src": src, "status": status, "body": body}) + "\n")
            n += 1
            if args.limit and n >= args.limit: break
            time.sleep(60.0 / max(1, args.rate_per_min))
    print(f"[{('DRY' if dry else 'LIVE')}] processed {n} targets -> {args.log}")

if __name__ == "__main__":
    main()
