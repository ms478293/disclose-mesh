#!/usr/bin/env python3
"""
euvd_submit.py — Build an EUVD (ENISA EU Vulnerability Database) submission
package for an MSK advisory. Output is a zipfile at /tmp/euvd-submissions/<msk-id>.zip
containing the CSAF 2.1 JSON and a README. Operator manually uploads via
the EUVD web form / national CSIRT route.

Usage: euvd_submit.py <MSK-YYYY-NNNN>
"""
from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


README_TEMPLATE = """\
EUVD Submission Package
=======================

Advisory ID: {msk_id}
Publisher:   MSK Security Research
Namespace:   https://saviourr.org
Contact:     https://saviourr.org/.well-known/security.txt
PGP:         E99E899CCBE3B8EE37631D3354DE70513B5ADA07

Files in this package
---------------------

- {msk_id}.csaf.json   CSAF 2.1 advisory (OASIS / EUVD-compliant)

How to submit
-------------

1. Visit https://euvd.enisa.europa.eu/ (or your national CSIRT submission
   portal post Sept 2026).
2. Choose "Submit advisory (CSAF)".
3. Upload {msk_id}.csaf.json.
4. Reference UAM-1 manifest at https://saviourr.org/uam-1.json
   for chain-of-custody and PGP signing proof.

This advisory is also available via:
- CSAF Trusted Provider feed:
    https://saviourr.org/.well-known/csaf/feeds/all.json
- Direct CSAF document:
    https://saviourr.org/.well-known/csaf/advisories/{msk_id}.json
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("msk_id")
    ap.add_argument("--out-dir", default="/tmp/euvd-submissions")
    args = ap.parse_args()

    msk = args.msk_id
    src = ROOT / "advisories" / msk / "csaf.json"
    if not src.is_file():
        raise SystemExit(f"missing CSAF for {msk}: {src}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    zpath = out_dir / f"{msk}.zip"

    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{msk}.csaf.json", src.read_text())
        z.writestr("README.txt", README_TEMPLATE.format(msk_id=msk))

    print(f"[+] EUVD package: {zpath}")
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            print(f"    {info.filename:30s}  {info.file_size:>8d} bytes")
    print(f"[i] upload manually: https://euvd.enisa.europa.eu/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
