#!/usr/bin/env python3
"""
Encrypt per-target finding blobs to researcher's PGP key.
Plaintext finding files NEVER leave the researcher's machine.
Encrypted blobs go to R2 keyed by token; Worker releases only on DNS-TXT verify.
Per-finding release stays MANUAL: only after senior contact replies.
"""
import argparse
import json
import subprocess
from pathlib import Path

def encrypt_to_pgp(plaintext_bytes: bytes, recipient_fpr: str) -> bytes:
    p = subprocess.run(
        ["gpg", "--batch", "--yes", "--armor", "--trust-model", "always",
         "--recipient", recipient_fpr, "--encrypt"],
        input=plaintext_bytes, capture_output=True, check=True)
    return p.stdout

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--tokens-jsonl", required=True)
    a.add_argument("--findings-dir", required=True, help="dir of {domain}.json finding files")
    a.add_argument("--out-dir", required=True)
    a.add_argument("--fpr-file", required=True)
    args = a.parse_args()

    fpr = Path(args.fpr_file).read_text().strip()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    findings = Path(args.findings_dir)

    n = 0
    with open(args.tokens_jsonl) as f:
        for line in f:
            r = json.loads(line)
            d, t = r["domain"], r["token"]
            src = findings / f"{d}.json"
            if not src.exists():
                continue
            enc = encrypt_to_pgp(src.read_bytes(), fpr)
            (out / f"{t}.asc").write_bytes(enc)
            n += 1
    print(f"encrypted {n} blobs -> {out}")

if __name__ == "__main__":
    main()
