#!/usr/bin/env python3
"""
CAA contactemail / iodef extractor (RFC 8657).
Owner-published cert-ops contact bypasses the abuse-triage queue.
"""
import argparse
import json
import time
from pathlib import Path
import urllib.request

def caa(domain):
    try:
        with urllib.request.urlopen(
            f"https://cloudflare-dns.com/dns-query?name={domain}&type=CAA",
            timeout=10
        ) as r:
            return json.loads(r.read())
    except Exception:
        return {}

def parse_caa(j):
    out = {"contactemail": [], "contactphone": [], "iodef": []}
    for a in (j.get("Answer") or []):
        s = a.get("data", "")
        if "contactemail" in s:
            for token in s.split('"'):
                if "@" in token: out["contactemail"].append(token)
        elif "contactphone" in s:
            for token in s.split('"'):
                if token.startswith("+") or token.replace(" ", "").isdigit():
                    out["contactphone"].append(token)
        elif "iodef" in s:
            for token in s.split('"'):
                if "://" in token or token.startswith("mailto:"):
                    out["iodef"].append(token)
    return out

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--targets-jsonl", required=True)
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/caa"))
    a.add_argument("--rate-per-min", type=int, default=60)
    a.add_argument("--limit", type=int, default=0)
    args = a.parse_args()
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(args.targets_jsonl) as f:
        for line in f:
            r = json.loads(line)
            d = r["domain"]
            target = out / f"{d}.caa.json"
            if target.exists():
                n += 1; continue
            target.write_text(json.dumps(parse_caa(caa(d)), indent=2))
            n += 1
            if args.limit and n >= args.limit: break
            time.sleep(60.0 / max(1, args.rate_per_min))
    print(f"[+] CAA enriched {n} -> {out}")

if __name__ == "__main__":
    main()
