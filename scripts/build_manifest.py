#!/usr/bin/env python3
"""Build UAM-1 manifest from researcher identity + advisory metadata."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--researcher-name", required=True)
    a.add_argument("--orcid", required=True)
    a.add_argument("--pgp-fpr-file", required=True)
    a.add_argument("--oidc-issuer", default="https://github.com/login/oauth")
    a.add_argument("--researcher-domain", required=True)
    a.add_argument("--site-base", required=True)
    a.add_argument("--finding-class", required=True)
    a.add_argument("--severity", default="high", choices=["low","medium","high","critical"])
    a.add_argument("--passive", action="store_true")
    a.add_argument("--out", default=str(Path.home()/"disclose-mesh/manifest/uam-1.json"))
    args = a.parse_args()

    fpr = Path(args.pgp_fpr_file).read_text().strip()
    body = {
        "schema_version": "uam-1",
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "researcher": {
            "name": args.researcher_name,
            "orcid": args.orcid,
            "pgp_fingerprint": fpr,
            "sigstore_oidc_issuer": args.oidc_issuer,
            "researcher_domain": args.researcher_domain,
        },
        "publication": {},
        "advisory": {
            "finding_class": args.finding_class,
            "severity": args.severity,
            "disclosure_policy": "private-on-verification",
            "vuln_class_passive": args.passive,
        },
        "delivery": {
            "site_base": args.site_base,
            "verification_method": "dns-txt",
            "release_gate": "post-verification-only",
        },
        "schemas_attested": {
            "osv": True, "csaf_2_1": True, "openvex": True,
            "a2a_agent_card_ext": True, "rekor_v2": True, "zenodo_doi": True,
        },
        "signatures": {"sigstore_bundle": "", "pgp_armored": ""},
    }
    canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    body["manifest_id"] = "sha256:" + hashlib.sha256(canon).hexdigest()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(body, indent=2))
    print(f"[+] manifest: {args.out}")
    print(f"[+] manifest_id: {body['manifest_id']}")

if __name__ == "__main__":
    main()
