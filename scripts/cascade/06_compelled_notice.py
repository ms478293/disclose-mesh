#!/usr/bin/env python3
"""
Compelled-notice top 5k (legal-mandated owner notification SLAs).
Drafts (does NOT auto-file) per-target packages for:
  - ICANN WDPRS WHOIS-accuracy complaint (where genuine)
  - HackerOne Disclosure Assistance / Bugcrowd VDP submission
  - CERT/CC VINCE coordinator submission (top 200)
  - EU/EEA DPA online complaint portals (per-jurisdiction)
  - US state AG consumer-protection / data-breach divisions
  - CFPB Consumer Complaint (financial-services targets)

Output: per-target JSON dossier the operator reviews & files.
"""
import argparse
import json
from pathlib import Path

DPAS = {
    "GB": ("ICO", "https://ico.org.uk/make-a-complaint/"),
    "FR": ("CNIL", "https://www.cnil.fr/en/plaintes"),
    "DE": ("BfDI", "https://www.bfdi.bund.de/EN/Home/home_node.html"),
    "IT": ("Garante", "https://www.gpdp.it/"),
    "ES": ("AEPD", "https://www.aepd.es/"),
    "IE": ("DPC", "https://www.dataprotection.ie/"),
    "NL": ("AP",  "https://autoriteitpersoonsgegevens.nl/en"),
    "BE": ("APD", "https://www.autoriteprotectiondonnees.be/"),
    "AT": ("DSB", "https://www.dsb.gv.at/"),
    "DK": ("Datatilsynet", "https://www.datatilsynet.dk/english"),
}
US_STATE_AGS = {
    "CA": "https://oag.ca.gov/contact/consumer-complaint-against-business-or-company",
    "NY": "https://ag.ny.gov/file-online-complaint",
    "IL": "https://illinoisattorneygeneral.gov/consumers/index.html",
    "MA": "https://www.mass.gov/how-to/file-a-consumer-complaint",
    "TX": "https://www.texasattorneygeneral.gov/consumer-protection",
    "WA": "https://www.atg.wa.gov/file-complaint",
}

DRAFT_TEMPLATES = {
    "ICANN_WDPRS": "WHOIS data-accuracy complaint for {domain}: registrant contact appears inaccurate. Reference UAM-1 manifest {manifest_id}.",
    "VINCE": "Coordinated vulnerability disclosure submission for {domain}. Researcher ORCID {orcid}. Manifest {manifest_id}. Token URL {site}/r/{token}.",
    "DPA": "Article 77 GDPR complaint regarding security exposure affecting personal data at {domain}. UAM-1 manifest {manifest_id}.",
    "STATE_AG": "Consumer-protection notice — security vulnerability at {domain} potentially affecting state residents. UAM-1 manifest {manifest_id}.",
    "CFPB": "Consumer Complaint Database submission — financial-services data exposure at {domain}. UAM-1 manifest {manifest_id}.",
    "H1_VDP": "Disclosure Assistance request for {domain}; no public bug-bounty program located. Manifest {manifest_id}, token {site}/r/{token}.",
}

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--targets-jsonl", required=True)
    a.add_argument("--site-base", required=True)
    a.add_argument("--manifest-id", required=True)
    a.add_argument("--orcid", required=True)
    a.add_argument("--top-n", type=int, default=5000)
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/compelled"))
    args = a.parse_args()
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)

    n = 0
    with open(args.targets_jsonl) as f:
        for line in f:
            r = json.loads(line)
            d, t = r["domain"], r["token"]
            ctx = {"domain": d, "token": t, "site": args.site_base,
                   "manifest_id": args.manifest_id, "orcid": args.orcid}
            dossier = {
                "domain": d,
                "token": t,
                "drafts": {k: v.format(**ctx) for k, v in DRAFT_TEMPLATES.items()},
                "portals": {
                    "ICANN_WDPRS": "https://www.icann.org/wicf",
                    "VINCE": "https://kb.cert.org/vince/",
                    "DPAs": DPAS,
                    "US_STATE_AGS": US_STATE_AGS,
                    "CFPB": "https://www.consumerfinance.gov/complaint/",
                    "H1_VDP": "https://hackerone.com/disclosure-assistance",
                },
                "filing_status": "DRAFT — not yet submitted; operator must review jurisdictional fit and authentic facts before filing",
            }
            (out / f"{d}.json").write_text(json.dumps(dossier, indent=2))
            n += 1
            if n >= args.top_n: break
    print(f"[+] drafted {n} compelled-notice dossiers -> {out}")

if __name__ == "__main__":
    main()
