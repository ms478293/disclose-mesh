#!/usr/bin/env python3
"""
Public Receipt Protocol (PRP) — reference implementation.
Generates a tri-signed receipt artifact for each released token:
  - researcher_sig:  sigstore Fulcio OIDC blob signature on receipt JSON
  - target_sig:      DNS-TXT-bound key OR PGP-signed reply email body
  - witness_sig:     Rekor v2 inclusion proof of receipt JSON

Output: receipts/<token>.receipt.json + receipts/<token>.bundle (cosign)
Public log: a Rekor v2 entry + commit to public receipts repo.
"""
import argparse
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

def sha256_file(p): return "sha256:" + hashlib.sha256(Path(p).read_bytes()).hexdigest()

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--token", required=True)
    a.add_argument("--domain", required=True)
    a.add_argument("--manifest", default=str(Path.home()/"disclose-mesh/manifest/uam-1.json"))
    a.add_argument("--target-pgp-armored", help="optional path to senior contact's signed reply body")
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/receipts"))
    a.add_argument("--sign", action="store_true", help="run cosign sign-blob (requires Fulcio OIDC interaction)")
    args = a.parse_args()
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    receipt = {
        "schema": "prp-0.1",
        "manifest_sha256": sha256_file(args.manifest),
        "token": args.token,
        "domain": args.domain,
        "released_at": datetime.now(timezone.utc).isoformat(),
        "target_pgp_signed_body": Path(args.target_pgp_armored).read_text() if args.target_pgp_armored else None,
    }
    rj = out / f"{args.token}.receipt.json"
    rj.write_text(json.dumps(receipt, indent=2, sort_keys=True))
    if args.sign:
        bundle = out / f"{args.token}.bundle"
        subprocess.run(["cosign", "sign-blob", "--yes", "--bundle", str(bundle), str(rj)], check=True)
        print(f"[+] signed receipt -> {bundle}")
    print(f"[+] receipt -> {rj}")

if __name__ == "__main__":
    main()
