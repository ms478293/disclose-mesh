#!/usr/bin/env python3
"""
Stand up a CSAF 2.1 Trusted Provider profile.
After you publish provider-metadata.json + the ROLIE feed, request inclusion at:
  - BSI aggregator: https://wid.cert-bund.de/portal/api/securityadvisory/csaf-aggregator
  - CISA listing:  https://www.cisa.gov/csaf
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--site-base", required=True)
    a.add_argument("--researcher-name", required=True)
    a.add_argument("--pgp-fpr-file", required=True)
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/csaf"))
    args = a.parse_args()
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    tpl_path = Path(__file__).parent / "provider-metadata.template.json"
    s = tpl_path.read_text()
    s = (s.replace("REPLACE_WITH_SITE_BASE", args.site_base)
           .replace("REPLACE_WITH_NOW", datetime.now(timezone.utc).isoformat())
           .replace("REPLACE_WITH_RESEARCHER_NAME", args.researcher_name)
           .replace("REPLACE_WITH_PGP_FINGERPRINT", Path(args.pgp_fpr_file).read_text().strip()))
    pm = out / "provider-metadata.json"; pm.write_text(s)
    # ROLIE feed wrapper
    feed = {
        "feed": {
            "id": f"{args.site_base}/.well-known/csaf/feeds/all.json",
            "title": "DISCLOSE-MESH coordinated disclosures",
            "link": [{"rel": "self", "href": f"{args.site_base}/.well-known/csaf/feeds/all.json"}],
            "category": [{"scheme": "urn:ietf:params:rolie:category:information-type", "term": "csaf"}],
            "updated": datetime.now(timezone.utc).isoformat(),
            "entry": []
        }
    }
    (out / "all.json").write_text(json.dumps(feed, indent=2))
    print(f"[+] {pm}")
    print(f"[+] {out/'all.json'}")
    print("Publish at /.well-known/csaf/provider-metadata.json and /.well-known/csaf/feeds/all.json")

if __name__ == "__main__":
    main()
