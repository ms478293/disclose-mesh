#!/usr/bin/env python3
"""umbrella_advisory.py — build ONE CSAF + OSV doc listing all targets.

Generates:
  advisories/MSK-2026-CVD-MESH/csaf.json   (umbrella CSAF 2.1, branches per target)
  advisories/MSK-2026-CVD-MESH/osv.json    (single OSV record, affected[] = all targets)
  advisories/MSK-2026-CVD-MESH/finding.json
"""
from __future__ import annotations
import json, sys, time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = ROOT / "inputs" / "targets_with_tokens.jsonl"
OUT = ROOT / "advisories" / "MSK-2026-CVD-MESH"
OUT.mkdir(parents=True, exist_ok=True)

now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
AID = "MSK-2026-CVD-MESH"
SITE = "https://saviourr.org"

print(f"reading targets…", flush=True)
domains = []
with open(TARGETS) as f:
    for line in f:
        try:
            r = json.loads(line); d = r.get("domain")
            if d: domains.append((d, r.get("token","")))
        except: pass
print(f"  {len(domains):,} targets", flush=True)

# CSAF: branches per target. CSAF 2.1 doesn't cap branch count.
print("building CSAF…", flush=True)
branches = []
for d, tok in domains:
    branches.append({
        "category": "vendor",
        "name": d,
        "branches": [{
            "category": "product_name",
            "name": d,
            "product": {
                "name": d,
                "product_id": f"CSAFPID-{tok[:12] or d.replace('.','-')}"
            }
        }]
    })

csaf = {
    "document": {
        "category": "csaf_security_advisory",
        "csaf_version": "2.1",
        "title": "Coordinated Vulnerability Disclosure — multi-target advisory (DISCLOSE-MESH)",
        "lang": "en",
        "publisher": {
            "category": "user",
            "name": "MSK Security Research",
            "namespace": SITE,
            "contact_details": f"{SITE}/.well-known/security.txt"
        },
        "tracking": {
            "id": AID, "version": "1", "status": "interim",
            "initial_release_date": now, "current_release_date": now,
            "generator": {"engine": {"name": "umbrella_advisory.py", "version": "1.0"}, "date": now},
            "revision_history": [{"number":"1","date":now,"summary":"Initial multi-target release"}]
        },
        "distribution": {
            "tlp": {"label": "AMBER"},
            "text": "Per-target finding details available via DNS-TXT verification at https://saviourr.org/r/<token>. ISO/IEC 29147 + RFC 9116 + TLP:AMBER."
        },
        "references": [
            {"category":"self","summary":"DISCLOSE-MESH","url":f"{SITE}/uam-1.json"},
            {"category":"external","summary":"security.txt","url":f"{SITE}/.well-known/security.txt"}
        ],
        "notes": [
            {"category":"summary","title":"Summary","text":f"Coordinated disclosure covering {len(domains)} targets. Each target has a unique verification token; finding blob is released after target proves domain control via DNS-TXT challenge."},
            {"category":"legal_disclaimer","title":"TLP","text":"AMBER — limited disclosure to recipients within recipient organizations on a need-to-know basis."}
        ]
    },
    "product_tree": {"branches": branches},
    "vulnerabilities": [{
        "title": "Coordinated multi-target advisory",
        "ids": [{"system_name":"DISCLOSE-MESH","text":AID}],
        "notes": [{"category":"description","title":"Description","text":"Per-target finding details retrievable via the DISCLOSE-MESH verification protocol."}],
        "product_status": {"known_affected": [b["branches"][0]["product"]["product_id"] for b in branches]}
    }]
}

csaf_path = OUT / "csaf.json"
csaf_path.write_text(json.dumps(csaf, separators=(",",":")))
print(f"  CSAF -> {csaf_path} ({csaf_path.stat().st_size/1024/1024:.1f} MB)", flush=True)

# OSV
print("building OSV…", flush=True)
osv = {
    "schema_version": "1.6.0",
    "id": AID,
    "modified": now,
    "published": now,
    "summary": "Coordinated Vulnerability Disclosure — multi-target (DISCLOSE-MESH)",
    "details": f"Coordinated disclosure under ISO/IEC 29147 covering {len(domains)} targets. Each target has a unique token; per-target findings released after DNS-TXT verification at https://saviourr.org/r/<token>.",
    "affected": [
        {"package": {"ecosystem": "Domain", "name": d}, "ranges":[{"type":"GIT","events":[{"introduced":"0"}]}], "database_specific": {"token": tok}}
        for d, tok in domains
    ],
    "references": [
        {"type":"REPORT","url":f"{SITE}/uam-1.json"},
        {"type":"WEB","url":f"{SITE}/.well-known/security.txt"},
        {"type":"ADVISORY","url":f"{SITE}/securityadvisory.jsonld"},
    ],
    "credits": [{"name":"MSK Security Research","contact":[f"{SITE}/.well-known/security.txt"]}]
}
osv_path = OUT / "osv.json"
osv_path.write_text(json.dumps(osv, separators=(",",":")))
print(f"  OSV -> {osv_path} ({osv_path.stat().st_size/1024/1024:.1f} MB)", flush=True)

# Finding stub
finding = {
    "advisory_id": AID,
    "summary": "Multi-target coordinated disclosure umbrella",
    "researcher_name": "MSK Security Research",
    "site": SITE,
    "published": now,
    "tlp": "AMBER",
    "target_count": len(domains)
}
(OUT / "finding.json").write_text(json.dumps(finding, indent=2))
print(f"  finding -> {OUT}/finding.json", flush=True)

print(f"done. AID={AID}", flush=True)
