#!/usr/bin/env python3
"""
Standalone DNS-TXT challenge verifier. Mirrors the Worker's logic for offline checks.
Used by the inbound triage workflow before flipping the release flag.
"""
import argparse
import json
import sys
import urllib.request

def has_txt(domain, expected):
    url = f"https://cloudflare-dns.com/dns-query?name=_disclose-mesh.{domain}&type=TXT"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"accept":"application/dns-json"}), timeout=15) as r:
            j = json.loads(r.read())
    except Exception as e:
        return False, str(e)
    for a in j.get("Answer", []):
        if expected in a.get("data", ""):
            return True, a["data"]
    return False, "challenge not found"

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--domain", required=True)
    p.add_argument("--challenge", required=True)
    args = p.parse_args()
    ok, info = has_txt(args.domain, args.challenge)
    print(json.dumps({"domain": args.domain, "verified": ok, "info": info}))
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
