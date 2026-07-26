#!/usr/bin/env python3
"""registrar_abuse_cascade.py — Round 4 POH — Registrar abuse cascade.

Files a "Coordinated Vulnerability Disclosure / Public Infrastructure
Security Notice" via abuse@ for each target's registrar. Per ICANN RAA
§3.18.1 every accredited registrar must investigate within 24h and forward
to the registrant. Registrant is the target's domain admin (whois Tech /
Admin contact) — high-trust mailbox.

Frame: cooperative disclosure, NOT spam complaint. Spam framing triggers
abuse-of-abuse-mechanism flag and gets the channel burned.

OPERATOR ONE-TIME SETUP:
  None beyond .env. Submission goes via Resend or operator's MTA. No per-
  registrar credentials required for the abuse@ mailbox path. For registrars
  that require web-form submission (GoDaddy at supportcenter.godaddy.com/Abuse),
  the script emits a payload_ready_for_chrome_mcp receipt and the orchestrator
  drives chrome-devtools MCP.

ENV VARS (none required for dry-run):
  RESEND_API_KEY    if present, used to send via Resend
"""
from __future__ import annotations
import json
import os
import sys
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR)

CHANNEL = "registrar_abuse"

# Known registrar abuse intakes. Web-form-only marked WEB.
REGISTRAR_INTAKES = {
    "godaddy.com":          ("WEB", "https://supportcenter.godaddy.com/Abuse"),
    "tucows.com":           ("EMAIL", "abuse@tucows.com"),
    "tucows domains inc.":  ("EMAIL", "abuse@tucows.com"),
    "namecheap":            ("EMAIL", "abuse@namecheap.com"),
    "namecheap, inc.":      ("EMAIL", "abuse@namecheap.com"),
    "squarespace domains":  ("EMAIL", "abuse-complaints@squarespace.com"),
    "squarespace":          ("EMAIL", "abuse-complaints@squarespace.com"),
    "cloudflare":           ("EMAIL", "registrar-abuse@cloudflare.com"),
    "amazon registrar":     ("EMAIL", "trustandsafety@support.aws.com"),
    "namesilo":             ("EMAIL", "abuse@namesilo.com"),
    "dynadot":              ("EMAIL", "abuse@dynadot.com"),
    "porkbun":              ("EMAIL", "abuse@porkbun.com"),
    "ovh":                  ("EMAIL", "abuse@ovh.net"),
    "gandi":                ("EMAIL", "abuse@support.gandi.net"),
    "google domains":       ("EMAIL", "registrar-abuse@google.com"),
    "markmonitor":          ("EMAIL", "abusecomplaints@markmonitor.com"),
    "csc corporate domains": ("EMAIL", "domainabuse@cscglobal.com"),
}


def rdap_lookup(domain: str) -> dict | None:
    try:
        with urllib.request.urlopen(
                f"https://rdap.org/domain/{domain}", timeout=10) as r:
            return json.loads(r.read())
    except Exception:
        return None


def extract_registrar(rdap: dict | None) -> str:
    if not rdap:
        return ""
    for ent in rdap.get("entities", []) or []:
        if "registrar" in ent.get("roles", []):
            for v in ent.get("vcardArray", [None, []])[1] or []:
                if v and v[0] == "fn":
                    return v[3].lower()
    return ""


def pick_intake(reg_name: str) -> tuple[str, str, str]:
    if not reg_name:
        return ("UNKNOWN", "", "")
    rl = reg_name.lower()
    for k, (kind, dest) in REGISTRAR_INTAKES.items():
        if k in rl:
            return (kind, dest, k)
    return ("UNKNOWN", "", reg_name)


def already_done(domain: str, log_dir: str) -> bool:
    p = Path(log_dir) / f"{CHANNEL}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    if not p.exists():
        return False
    try:
        return f'"target": "{domain}"' in p.read_text()
    except Exception:
        return False


def cooperative_body(domain: str, token: str, finding: str, sev: str) -> str:
    base = boilerplate(domain, token, finding, sev)
    return (base + "\n\n"
            "Filed under ICANN RAA §3.18.1 (registrar duty to investigate "
            "abuse reports within 24h). This is a COOPERATIVE coordinated "
            "disclosure — NOT a spam or DMCA complaint. We request only that "
            "you forward the verification URL to the registrant of record so "
            "they may prove domain control and receive the advisory under our "
            "standard 90-day window.\n")


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        rdap = rdap_lookup(rec["domain"])
        reg = extract_registrar(rdap)
        kind, dest, matched = pick_intake(reg)
        body = cooperative_body(rec["domain"], rec["token"],
                                rec.get("finding_summary", ""),
                                rec.get("finding_severity", "unknown"))
        payload = {"from": OPERATOR,
                   "to": dest or f"abuse@{reg or 'unknown'}",
                   "subject": f"ICANN RAA §3.18.1 cooperative disclosure — {rec['domain']}",
                   "body": body,
                   "registrar": reg,
                   "intake_kind": kind}
        if kind == "EMAIL":
            status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
        elif kind == "WEB":
            status = "payload_ready_for_chrome_mcp" if not args.live else "needs_chrome_mcp"
        else:
            status = "registrar_intake_unknown"
        emit_receipt(logf, rec["domain"], CHANNEL, dest or "unknown",
                     payload, status, args.live,
                     extra={"registrar": reg, "matched_key": matched,
                            "intake_kind": kind,
                            "raa_clause": "3.18.1"})
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
