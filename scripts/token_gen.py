#!/usr/bin/env python3
"""
DISCLOSE-MESH token generator.
Per-target token = HMAC-SHA256(researcher_secret, target_domain).
Token revealed only via per-channel probe; site requires DNS-TXT
ownership proof before releasing PGP-encrypted finding blob.
"""
import argparse
import hmac
import hashlib
import json
import sys
from pathlib import Path

def token_for(secret: bytes, domain: str) -> str:
    d = domain.strip().lower().rstrip(".")
    return hmac.new(secret, d.encode(), hashlib.sha256).hexdigest()[:32]

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--secret-file", required=True, help="path to researcher secret (32+ bytes)")
    p.add_argument("--targets", required=True, help="newline-delimited domains")
    p.add_argument("--out", required=True, help="output JSONL: {domain, token, challenge}")
    args = p.parse_args()

    secret = Path(args.secret_file).read_bytes().strip()
    if len(secret) < 32:
        sys.exit("secret must be >=32 bytes")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(args.targets) as f, out.open("w") as o:
        for line in f:
            d = line.strip()
            if not d or d.startswith("#"):
                continue
            t = token_for(secret, d)
            challenge = "disclose-mesh-verify=" + hashlib.sha256(t.encode()).hexdigest()[:24]
            o.write(json.dumps({"domain": d, "token": t, "challenge": challenge}) + "\n")
            n += 1
    print(f"generated {n} tokens -> {out}")

if __name__ == "__main__":
    main()
