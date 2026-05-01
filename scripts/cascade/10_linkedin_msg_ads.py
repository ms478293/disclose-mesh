#!/usr/bin/env python3
"""
LinkedIn Message Ads top-200 CXX scaffold.
Generates a Matched Audience CSV (top-N domains) + ad-creative JSON.
Operator runs the actual upload + campaign through LinkedIn Campaign Manager
since LinkedIn requires a logged-in advertising account; can't be done headless.

$0.50–1.00 / verified inbox delivery × ~200 = ~$100–200.
"""
import argparse
import csv
import json
from pathlib import Path

CREATIVE = {
    "headline": "Independent security advisory for your domain",
    "intro_message": (
        "Hello {first_name},\n\n"
        "I'm an independent security researcher (ORCID {orcid}). A finding "
        "affecting your organization is documented in a cryptographically-"
        "signed advisory. I'm reaching out because you are listed as a senior "
        "contact for {company}.\n\n"
        "Findings are released only after you (a) prove control of {domain} "
        "via a DNS-TXT challenge and (b) reply from a domain-bound mailbox.\n\n"
        "Token URL: {site}/r/<your-token>\n"
        "Manifest:  {site}/uam-1.json\n\n"
        "If you'd prefer not to receive this, no action needed and we'll "
        "suppress further outreach.\n\n"
        "— DISCLOSE-MESH"
    ),
    "cta_label": "View advisory",
    "cta_url": "{site}/",
}

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--top-domains", required=True, help="newline-delimited domains, ranked top → bottom")
    a.add_argument("--limit", type=int, default=200)
    a.add_argument("--site-base", required=True)
    a.add_argument("--orcid", required=True)
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/linkedin"))
    args = a.parse_args()
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    # Matched Audience CSV (per LinkedIn spec — Company List)
    mau = out / "matched-audience-companies.csv"
    with mau.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["companydomain"])
        n = 0
        with open(args.top_domains) as src:
            for line in src:
                d = line.strip()
                if not d or d.startswith("#"): continue
                w.writerow([d])
                n += 1
                if n >= args.limit: break
    # creative
    creative = json.loads(json.dumps(CREATIVE))
    creative["intro_message"] = creative["intro_message"].format(
        first_name="{first_name}", orcid=args.orcid, company="{company_name}",
        domain="{company_domain}", site=args.site_base)
    creative["cta_url"] = creative["cta_url"].format(site=args.site_base)
    (out/"creative.json").write_text(json.dumps(creative, indent=2))
    print(f"[+] {mau}  ({n} companies)")
    print(f"[+] {out}/creative.json")
    print("Operator: upload to LinkedIn Campaign Manager > Audiences > Matched Audiences > Company List")
    print("Targeting filter: Seniority = CXX/VP, Function = IT/Security, Company List = uploaded")
    print("Format: Conversation Ad / Message Ad. Budget cap $100. Bid floor $0.50/send.")

if __name__ == "__main__":
    main()
