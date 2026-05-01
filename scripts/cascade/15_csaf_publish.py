#!/usr/bin/env python3
"""
Generate a CSAF 2.1 advisory file and append it to the ROLIE feed managed
by scripts/csaf/build_provider_metadata.py. After publishing, request
listing on the BSI / CISA aggregators.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--meta-json", required=True)
    a.add_argument("--csaf-dir", default=str(Path.home()/"disclose-mesh/manifest/csaf"))
    args = a.parse_args()
    meta = json.loads(Path(args.meta_json).read_text())
    out = Path(args.csaf_dir); out.mkdir(parents=True, exist_ok=True)
    aid = meta["advisory_id"]
    csaf_path = out / "advisories" / f"{aid}.json"
    csaf_path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.1",
            "title": meta["summary"],
            "publisher": {"category": "user", "name": meta["researcher_name"],
                          "namespace": meta["site"]},
            "tracking": {"id": aid, "version": "1", "status": "final",
                         "initial_release_date": meta["published"],
                         "current_release_date": datetime.now(timezone.utc).isoformat(),
                         "revision_history": [{"number":"1","date":meta["published"],"summary":"initial"}]},
            "distribution": {"tlp": {"label": "WHITE"}},
        },
        "vulnerabilities": [{
            "title": meta["summary"],
            "ids": [{"system_name": "DISCLOSE-MESH", "text": aid}],
            "notes": [{"category": "description", "title": "Description", "text": meta["details"]}],
            "scores": [{"cvss_v4": {"vectorString": meta["cvss_v4"], "baseScore": meta["cvss_score"]}}],
            "references": [{"category":"external","url":meta["site"]+"/uam-1.json","summary":"UAM-1 manifest"}],
        }],
    }
    csaf_path.write_text(json.dumps(doc, indent=2))
    # update ROLIE feed
    feed_path = out / "all.json"
    if feed_path.exists():
        feed = json.loads(feed_path.read_text())
        entry = {
            "id": f"{meta['site']}/.well-known/csaf/advisories/{aid}.json",
            "title": meta["summary"],
            "updated": datetime.now(timezone.utc).isoformat(),
            "link": [{"rel": "self", "href": f"{meta['site']}/.well-known/csaf/advisories/{aid}.json"}],
            "content": {"type": "application/json", "src": f"{meta['site']}/.well-known/csaf/advisories/{aid}.json"},
            "format": {"schema": "https://docs.oasis-open.org/csaf/csaf/v2.1/csaf-v2.1.json", "version": "2.1"},
        }
        feed["feed"]["entry"].append(entry)
        feed["feed"]["updated"] = datetime.now(timezone.utc).isoformat()
        feed_path.write_text(json.dumps(feed, indent=2))
    print(f"[+] {csaf_path}")
    print(f"[+] feed updated -> {feed_path}")
    print("Submit listing: https://docs.oasis-open.org/csaf/csaf/v2.1/")

if __name__ == "__main__":
    main()
