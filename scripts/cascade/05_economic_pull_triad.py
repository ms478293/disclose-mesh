#!/usr/bin/env python3
"""
Economic-pull triad scaffolding.
  (a) Polymarket: market creation requests for top public-co targets ($200 seed, recoverable)
  (b) Solana airdrop: per-target NFT pointing to advisory page (~$5 for 10k)
  (c) Reverse-bounty page Stripe Issuing wiring (cap $50–500)

Outputs a STAGING file per primitive. Actual submission/airdrop/charge is gated
behind --confirm AND requires the operator's funded keys.
"""
import argparse
import json
from pathlib import Path

POLYMARKET_TEMPLATE = {
    "category": "Cybersecurity",
    "tags": ["disclose-mesh", "coordinated-disclosure", "8-K", "cyber-incident"],
    "resolution_source": "SEC EDGAR — Form 8-K Item 1.05 filings within 30 days",
    "liquidity_seed_usd": 20,  # 10 markets × $20 = $200
    "outcome": ["YES", "NO"],
    "rules": "YES if {target} files an 8-K Item 1.05 or equivalent material-cybersecurity disclosure within 30 calendar days of market creation; NO otherwise.",
}

SOLANA_NFT_METADATA = {
    "name": "DISCLOSE-MESH Advisory",
    "description": "Per-target advisory token. Visit URL to verify domain ownership and initiate disclosure.",
    "external_url": None,  # filled per-target
    "attributes": [
        {"trait_type": "type", "value": "coordinated-disclosure"},
        {"trait_type": "researcher_orcid", "value": None},
        {"trait_type": "manifest_id", "value": None},
    ],
    "properties": {"category": "advisory", "creators": []},
}

REVERSE_BOUNTY_TERMS = """## Reverse-Bounty Terms (Pull-Prize)

The first one thousand verified senior contacts (CISO / CTO / owner-of-record)
at affected organizations who:

1. Prove control of an affected domain via DNS-TXT challenge at the per-token URL, AND
2. Email security@<researcher_domain> from a domain-bound mailbox referencing the token, AND
3. Have not previously claimed,

receive a single $0.50 USD Stripe Issuing virtual gift card as proof-of-acknowledgment.

Cap: $500 USD total (1,000 × $0.50). Researcher reserves the right to suspend
the program once the cap is reached. Card is non-transferable, non-redeemable
for cash, expires 90 days after issuance.

Purpose: cryptographically bind a verifiable acknowledgment receipt to the
DISCLOSE-MESH log entry, demonstrating two-way consummated notice.
"""

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--top-publicco", required=True, help="newline-delimited ticker:domain — top 5–10 high-profile US public cos")
    a.add_argument("--top-crypto-treasury", required=True, help="newline-delimited wallet:domain — public corp treasury wallets")
    a.add_argument("--site-base", required=True)
    a.add_argument("--manifest-id", required=True)
    a.add_argument("--orcid", required=True)
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/economic"))
    args = a.parse_args()
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)

    # (a) Polymarket
    poly = []
    with open(args.top_publicco) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"): continue
            ticker, domain = line.split(":", 1)
            t = dict(POLYMARKET_TEMPLATE)
            t["question"] = f"Will {ticker} file an SEC 8-K Item 1.05 cyber-incident disclosure within 30 days?"
            t["tags"] = t["tags"] + [ticker.lower(), domain.lower()]
            poly.append(t)
    (out/"polymarket-markets.json").write_text(json.dumps(poly, indent=2))

    # (b) Solana airdrop manifest
    drops = []
    with open(args.top_crypto_treasury) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"): continue
            wallet, domain = line.split(":", 1)
            md = json.loads(json.dumps(SOLANA_NFT_METADATA))
            md["external_url"] = f"{args.site_base}/r/<token-for-{domain}>"
            md["attributes"][1]["value"] = args.orcid
            md["attributes"][2]["value"] = args.manifest_id
            md["name"] = f"DISCLOSE-MESH Advisory — {domain}"
            drops.append({"wallet": wallet, "domain": domain, "metadata": md})
    (out/"solana-airdrop.json").write_text(json.dumps(drops, indent=2))

    # (c) Reverse-bounty terms doc
    (out/"reverse-bounty-terms.md").write_text(REVERSE_BOUNTY_TERMS.replace("<researcher_domain>", args.site_base.replace("https://","").replace("http://","")))

    print(f"[+] {out}/polymarket-markets.json   ({len(poly)} markets, ~$200 seed)")
    print(f"[+] {out}/solana-airdrop.json       ({len(drops)} treasury drops, ~$5)")
    print(f"[+] {out}/reverse-bounty-terms.md   ($0.50 × cap 1000 = $500)")
    print("Submission requires funded operator keys + --confirm in downstream tools.")

if __name__ == "__main__":
    main()
