#!/usr/bin/env python3
"""
Generates per-ecosystem PR contents for the OSV ring:
  - github/advisory-database (community contributions)
  - pypa/advisory-database
  - rustsec/advisory-db
  - rubysec/ruby-advisory-db
  - golang/vulndb (proposal form)

Prints one prepared PR body + an OSV record per ecosystem applicable to the
finding. Operator forks each repo and opens the PR.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--meta-json", required=True, help="advisory metadata (same format as 07_osv_csaf_vex)")
    a.add_argument("--ecosystems", default="github,pypa,rustsec,rubysec",
                   help="comma-separated subset")
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/osv-prs"))
    args = a.parse_args()
    meta = json.loads(Path(args.meta_json).read_text())
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    ecos = [e.strip() for e in args.ecosystems.split(",") if e.strip()]
    for eco in ecos:
        d = out / eco; d.mkdir(parents=True, exist_ok=True)
        body = f"""# OSV advisory submission — {meta['advisory_id']}

Submitted by independent researcher {meta['researcher_name']} (ORCID {meta['orcid']}).

This is a coordinated disclosure under the DISCLOSE-MESH protocol. Per-target
findings are released only after domain-ownership verification + senior-contact
reply. The finding class is shared across affected packages; per-target details
remain private until each affected operator initiates contact.

- Manifest: {meta['site']}/uam-1.json
- Severity: CVSSv4 {meta['cvss_score']}
- Researcher PGP / Sigstore identity: see manifest

Please file the OSV record under the {eco} ecosystem. The OSV YAML/JSON has been
prepared at `osv.json` in this directory.
"""
        record = {
            "schema_version": "1.6.0",
            "id": meta["advisory_id"],
            "modified": datetime.now(timezone.utc).isoformat(),
            "published": meta["published"],
            "summary": meta["summary"],
            "details": meta["details"],
            "severity": [{"type": "CVSS_V4", "score": meta["cvss_v4"]}],
            "affected": [{"package": {"name": p, "ecosystem": eco}} for p in meta.get("affected_purls", [])],
            "references": [{"type": "ADVISORY", "url": meta["site"]+"/uam-1.json"}],
            "credits": [{"name": meta["researcher_name"], "type": "REPORTER",
                         "contact": [f"mailto:security@{meta['researcher_domain']}", f"orcid:{meta['orcid']}"]}],
        }
        (d / "PR_BODY.md").write_text(body)
        (d / "osv.json").write_text(json.dumps(record, indent=2))
    print(f"[+] PR materials -> {out}/{{ecosystem}}/")

if __name__ == "__main__":
    main()
