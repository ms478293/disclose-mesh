#!/usr/bin/env python3
"""
Solana NFT airdrop scaffold — per-target advisory NFTs to public corp treasury wallets.
Costs ~$0.0005/mint × ~10k = $5 total. Treasury teams' Fireblocks/Coinbase Custody
alerts fire on receipt.

Drafts the metadata + per-recipient mint plan. On-chain execution requires a
funded SOL wallet + --confirm. Uses Metaplex Bubblegum for compressed NFTs (cNFTs)
to amortize cost across thousands of recipients.
"""
import argparse
import json
import os
import sys
from pathlib import Path

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--airdrop-json", required=True, help="output of 05_economic_pull_triad")
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/economic/solana"))
    a.add_argument("--confirm", action="store_true")
    args = a.parse_args()
    drops = json.loads(Path(args.airdrop_json).read_text())
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    # metadata files for IPFS upload
    for i, d in enumerate(drops):
        (out / f"meta-{i:05d}.json").write_text(json.dumps(d["metadata"], indent=2))
    plan = [{"recipient": d["wallet"], "metadata": f"meta-{i:05d}.json", "domain": d["domain"]}
            for i, d in enumerate(drops)]
    (out / "airdrop-plan.json").write_text(json.dumps(plan, indent=2))
    print(f"[+] {len(drops)} metadata files + plan -> {out}")
    if not args.confirm:
        print("[DRY] Next steps:")
        print("  1) pin metadata to IPFS (e.g. NFT.Storage, Pinata)")
        print("  2) create cNFT tree:  metaplex-foundry create-tree --max-depth 14 --canopy-depth 11")
        print("  3) for each plan row: metaplex-foundry mint --tree <tree> --recipient <wallet> --uri <ipfs>")
        print("  4) re-run with --confirm to record completed drops in receipts/")
        return
    if not os.environ.get("SOLANA_PRIVATE_KEY"):
        sys.exit("set SOLANA_PRIVATE_KEY for funded mint authority")
    print("[!] live mint not implemented — invoke metaplex-foundry against airdrop-plan.json.")

if __name__ == "__main__":
    main()
