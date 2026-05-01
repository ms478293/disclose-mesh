#!/usr/bin/env python3
"""
Multi-schema advisory generator. Produces ONE source advisory simultaneously
serializable as OSV, CSAF 2.1, and OpenVEX. Outputs go to disk for PR/submission.

Usage: per-finding, not per-target. One advisory may affect many domains;
the published artifact references the per-target index without leaking it.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

def osv_record(meta):
    return {
        "schema_version": "1.6.0",
        "id": meta["advisory_id"],
        "modified": datetime.now(timezone.utc).isoformat(),
        "published": meta["published"],
        "summary": meta["summary"],
        "details": meta["details"],
        "severity": [{"type": "CVSS_V4", "score": meta["cvss_v4"]}],
        "affected": [{"package": {"name": p, "ecosystem": "Web"}} for p in meta.get("affected_purls", [])],
        "references": [{"type": "ADVISORY", "url": meta["site"]+"/uam-1.json"}],
        "credits": [{"name": meta["researcher_name"], "type": "REPORTER",
                     "contact": [f"mailto:security@{meta['researcher_domain']}", f"orcid:{meta['orcid']}"]}],
    }

def csaf_record(meta):
    return {
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.1",
            "title": meta["summary"],
            "publisher": {"category": "user", "name": meta["researcher_name"],
                          "namespace": f"https://{meta['researcher_domain']}"},
            "tracking": {"id": meta["advisory_id"], "version": "1",
                         "status": "final",
                         "initial_release_date": meta["published"],
                         "current_release_date": datetime.now(timezone.utc).isoformat(),
                         "revision_history": [{"number": "1", "date": meta["published"], "summary": "initial"}]},
            "distribution": {"tlp": {"label": "WHITE"}},
        },
        "vulnerabilities": [{
            "title": meta["summary"],
            "ids": [{"system_name": "DISCLOSE-MESH", "text": meta["advisory_id"]}],
            "notes": [{"category": "description", "text": meta["details"], "title": "Description"}],
            "scores": [{"cvss_v4": {"vectorString": meta["cvss_v4"], "baseScore": meta["cvss_score"]}}],
            "references": [{"category": "external", "url": meta["site"]+"/uam-1.json", "summary": "UAM-1 manifest"}],
        }],
    }

def vex_record(meta):
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://{meta['researcher_domain']}/vex/{meta['advisory_id']}",
        "author": meta["researcher_name"],
        "role": "researcher",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": 1,
        "tooling": "DISCLOSE-MESH",
        "statements": [{
            "vulnerability": {"name": meta["advisory_id"]},
            "products": [{"@id": p} for p in meta.get("affected_purls", [])],
            "status": "affected",
            "action_statement": f"Verify ownership at {meta['site']}/r/<token>; coordinated disclosure pending.",
        }],
    }

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--meta-json", required=True, help="advisory metadata file")
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/advisories"))
    args = a.parse_args()
    meta = json.loads(Path(args.meta_json).read_text())
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    aid = meta["advisory_id"]
    (out/f"{aid}.osv.json").write_text(json.dumps(osv_record(meta), indent=2))
    (out/f"{aid}.csaf.json").write_text(json.dumps(csaf_record(meta), indent=2))
    (out/f"{aid}.vex.json").write_text(json.dumps(vex_record(meta), indent=2))
    print(f"[+] wrote OSV / CSAF 2.1 / OpenVEX -> {out}/{aid}.*")

if __name__ == "__main__":
    main()
