#!/usr/bin/env python3
"""dpa_eu.py — Layer 8 — EU Data Protection Authority compelled-notice.

Detect EU-touching domains via TLD; route to corresponding DPA.
DPA contacts as published on official sites (May 2026 verified).

Targets without an EU TLD are skipped — operator should pre-tag findings
with `eu_touching: true` for cookie/policy-detected EU exposure to force
inclusion (this script honors that flag).
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR)

CHANNEL = "dpa_eu"

DPAS = {
    "fr": ("CNIL (France)", "plaintes@cnil.fr"),
    "de": ("BfDI (Germany)", "poststelle@bfdi.bund.de"),
    "es": ("AEPD (Spain)", "internacional@aepd.es"),
    "it": ("Garante (Italy)", "protocollo@gpdp.it"),
    "uk": ("ICO (UK)", "casework@ico.org.uk"),
    "nl": ("AP (Netherlands)", "info@autoriteitpersoonsgegevens.nl"),
    "be": ("APD (Belgium)", "contact@apd-gba.be"),
    "pl": ("UODO (Poland)", "kancelaria@uodo.gov.pl"),
    "ie": ("DPC (Ireland)", "info@dataprotection.ie"),
    "at": ("DSB (Austria)", "dsb@dsb.gv.at"),
    "se": ("IMY (Sweden)", "imy@imy.se"),
    "dk": ("Datatilsynet (Denmark)", "dt@datatilsynet.dk"),
    "fi": ("Tietosuoja (Finland)", "tietosuoja@om.fi"),
    "pt": ("CNPD (Portugal)", "geral@cnpd.pt"),
    "gr": ("HDPA (Greece)", "contact@dpa.gr"),
    "cz": ("UOOU (Czechia)", "posta@uoou.cz"),
    "hu": ("NAIH (Hungary)", "ugyfelszolgalat@naih.hu"),
    "ro": ("ANSPDCP (Romania)", "anspdcp@dataprotection.ro"),
    "eu": ("EDPS (EU institutions)", "edps@edps.europa.eu"),
}


def tld_of(domain: str) -> str:
    return domain.rsplit(".", 1)[-1].lower()


def recipient_for(rec):
    tld = tld_of(rec["domain"])
    if tld in DPAS:
        return DPAS[tld][1]
    if rec.get("eu_touching"):
        return DPAS["eu"][1]
    return None


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        to = recipient_for(rec)
        if to is None:
            emit_receipt(logf, rec["domain"], CHANNEL, "-",
                         {}, "skipped_not_eu", args.live)
            continue
        body = boilerplate(rec["domain"], rec["token"],
                           rec.get("finding_summary", ""),
                           rec.get("finding_severity", "unknown"),
                           rec.get("evidence_url", ""))
        body += ("\n\nGDPR reference: this notice is provided under the "
                 "supervisory authority's Article 57(1)(f) duty to handle "
                 "complaints. The disclosure is coordinated and not yet "
                 "public. CSAF feed: https://saviourr.org/csaf/")
        payload = {"from": OPERATOR, "to": to,
                   "subject": f"DPA notification — coordinated vulnerability disclosure — {rec['domain']}",
                   "body": body}
        status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
        emit_receipt(logf, rec["domain"], CHANNEL, to, payload, status, args.live)
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
