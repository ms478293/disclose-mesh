#!/usr/bin/env python3
"""
Builds the public DISCLOSE-MESH feed consumed by Receiver clients (WP plugin
and SaaS-carrier integrations).

The feed contains ONLY:
  - hashed domain identifiers (sha256 of lowercased apex)
  - manifest URL
  - per-token URL pointer

It does NOT contain plaintext target lists, findings, or evidence.
"""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--targets-jsonl", required=True)
    a.add_argument("--site-base", required=True)
    a.add_argument("--manifest-id", required=True)
    a.add_argument("--out", default=str(Path.home()/"disclose-mesh/site/feed.v1.json"))
    args = a.parse_args()
    idx = []
    with open(args.targets_jsonl) as f:
        for line in f:
            r = json.loads(line)
            d, t = r["domain"].strip().lower(), r["token"]
            idx.append({
                "domain_hash": hashlib.sha256(d.encode()).hexdigest(),
                "manifest": f"{args.site_base}/uam-1.json",
                "token_url": f"{args.site_base}/r/{t}",
            })
    feed = {
        "schema": "disclose-mesh-feed/v1",
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "manifest_id": args.manifest_id,
        "site_base": args.site_base,
        "count": len(idx),
        "index": idx,
    }
    p = Path(args.out); p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(feed, separators=(",", ":")))
    print(f"[+] feed: {p}  ({len(idx)} entries)")

if __name__ == "__main__":
    main()
