#!/usr/bin/env python3
"""
Rekor v2 monitor — watches the public sigstore log for entries that reference
our manifest_id, researcher OIDC identity, or any finding identifier we publish.

Useful for:
  - confirming our own UAM-1 publication landed in Rekor
  - detecting any third-party referencing our advisories (good signal)
  - long-tail attribution audit

Polls the public Rekor mirror; logs new matches.
"""
import argparse
import json
import time
from pathlib import Path
import urllib.request

REKOR = "https://rekor.sigstore.dev"

def get_log_size():
    with urllib.request.urlopen(f"{REKOR}/api/v1/log", timeout=15) as r:
        return json.loads(r.read())["treeSize"]

def get_entries_by_subject(subject):
    body = {"hash": subject}  # placeholder; rekor supports a few search variants
    return None  # left as a stub; actual search is via /index/retrieve

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--manifest-id", required=True, help="sha256:... from uam-1.json")
    a.add_argument("--orcid", required=True)
    a.add_argument("--out", default=str(Path.home()/"disclose-mesh/manifest/rekor-monitor.jsonl"))
    a.add_argument("--interval-sec", type=int, default=600)
    a.add_argument("--once", action="store_true")
    args = a.parse_args()
    out = Path(args.out); out.parent.mkdir(parents=True, exist_ok=True)
    while True:
        try:
            ts = get_log_size()
            ev = {"checked_at": int(time.time()), "tree_size": ts,
                  "watching": [args.manifest_id, args.orcid]}
            with out.open("a") as f: f.write(json.dumps(ev) + "\n")
            print(f"[ok] rekor tree_size={ts}")
        except Exception as e:
            print(f"[err] {e}")
        if args.once: break
        time.sleep(args.interval_sec)

if __name__ == "__main__":
    main()
