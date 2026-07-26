#!/usr/bin/env python3
"""state_ag_us.py — Layer 8 — US State Attorney General compelled-notice.

Detection: target tagged with `us_state: <2-letter>` OR domain registrant
state from RDAP (operator pre-tags). If no state, falls back to a
multi-recipient federal-route to the National Association of Attorneys
General (naag).

Hard-coded contact addresses are the public consumer-protection / data-
breach intake mailboxes published as of May 2026.
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR)

CHANNEL = "state_ag_us"

# State -> (name, intake email). Public consumer / data-breach intake.
AGS = {
    "AL": ("Alabama AG", "consumerinterest@alabamaag.gov"),
    "AK": ("Alaska AG", "attorney.general@alaska.gov"),
    "AZ": ("Arizona AG", "consumerinfo@azag.gov"),
    "AR": ("Arkansas AG", "oag@arkansasag.gov"),
    "CA": ("California AG", "privacy@doj.ca.gov"),
    "CO": ("Colorado AG", "attorney.general@coag.gov"),
    "CT": ("Connecticut AG", "attorney.general@ct.gov"),
    "DE": ("Delaware AG", "attorney.general@delaware.gov"),
    "FL": ("Florida AG", "oag.civil.eserve@myfloridalegal.com"),
    "GA": ("Georgia AG", "consumer@law.ga.gov"),
    "HI": ("Hawaii AG", "hawaiiag@hawaii.gov"),
    "ID": ("Idaho AG", "consumerprotection@ag.idaho.gov"),
    "IL": ("Illinois AG", "webmaster@atg.state.il.us"),
    "IN": ("Indiana AG", "constituent@atg.in.gov"),
    "IA": ("Iowa AG", "consumer@ag.iowa.gov"),
    "KS": ("Kansas AG", "general@ag.ks.gov"),
    "KY": ("Kentucky AG", "attorney.general@ky.gov"),
    "LA": ("Louisiana AG", "consumerinfo@ag.louisiana.gov"),
    "ME": ("Maine AG", "consumer.mediation@maine.gov"),
    "MD": ("Maryland AG", "idtheft@oag.state.md.us"),
    "MA": ("Massachusetts AG", "ago@state.ma.us"),
    "MI": ("Michigan AG", "miag@michigan.gov"),
    "MN": ("Minnesota AG", "ag.replies@ag.state.mn.us"),
    "MS": ("Mississippi AG", "msag@ago.state.ms.us"),
    "MO": ("Missouri AG", "attorney.general@ago.mo.gov"),
    "MT": ("Montana AG", "contactdoj@mt.gov"),
    "NE": ("Nebraska AG", "ago.consumer@nebraska.gov"),
    "NV": ("Nevada AG", "aginfo@ag.nv.gov"),
    "NH": ("New Hampshire AG", "doj-cpb@doj.nh.gov"),
    "NJ": ("New Jersey AG", "askconsumeraffairs@dca.lps.state.nj.us"),
    "NM": ("New Mexico AG", "consumerprotection@nmag.gov"),
    "NY": ("New York AG", "info@ag.ny.gov"),
    "NC": ("North Carolina AG", "consumer@ncdoj.gov"),
    "ND": ("North Dakota AG", "ndag@nd.gov"),
    "OH": ("Ohio AG", "consumer@ohioattorneygeneral.gov"),
    "OK": ("Oklahoma AG", "consumerprotection@oag.ok.gov"),
    "OR": ("Oregon AG", "consumer.hotline@doj.state.or.us"),
    "PA": ("Pennsylvania AG", "info@attorneygeneral.gov"),
    "RI": ("Rhode Island AG", "ag@riag.ri.gov"),
    "SC": ("South Carolina AG", "info@scag.gov"),
    "SD": ("South Dakota AG", "consumerhelp@state.sd.us"),
    "TN": ("Tennessee AG", "consumer.affairs@ag.tn.gov"),
    "TX": ("Texas AG", "consumeremergency@oag.texas.gov"),
    "UT": ("Utah AG", "uag@agutah.gov"),
    "VT": ("Vermont AG", "ago.cap@vermont.gov"),
    "VA": ("Virginia AG", "mailoag@oag.state.va.us"),
    "WA": ("Washington AG", "securitybreach@atg.wa.gov"),
    "WV": ("West Virginia AG", "consumer@wvago.gov"),
    "WI": ("Wisconsin AG", "doj@doj.state.wi.us"),
    "WY": ("Wyoming AG", "ag.consumer@wyo.gov"),
    "DC": ("DC AG", "oag@dc.gov"),
}
NAAG_FALLBACK = "info@naag.org"


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        # Detection: explicit us_state tag OR .us TLD with no other signal
        st = (rec.get("us_state") or "").upper()
        is_us = st or rec["domain"].endswith(".us") or rec.get("us_domiciled")
        if not is_us:
            emit_receipt(logf, rec["domain"], CHANNEL, "-",
                         {}, "skipped_not_us", args.live)
            continue
        if st in AGS:
            recipients = [AGS[st][1]]
        else:
            recipients = [NAAG_FALLBACK]
        body = boilerplate(rec["domain"], rec["token"],
                           rec.get("finding_summary", ""),
                           rec.get("finding_severity", "unknown"),
                           rec.get("evidence_url", ""))
        body += ("\n\nState data-breach notification statute reference: this is "
                 "a coordinated security disclosure provided to your office "
                 "in advance of any required notice. CSAF feed: https://saviourr.org/csaf/")
        for to in recipients:
            payload = {"from": OPERATOR, "to": to,
                       "subject": f"State AG notification — vulnerability disclosure — {rec['domain']}",
                       "body": body}
            status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
            emit_receipt(logf, rec["domain"], CHANNEL, to, payload, status, args.live)
            update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
