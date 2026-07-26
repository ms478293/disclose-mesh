#!/usr/bin/env python3
"""securityscorecard.py — Layer 3 — SSC dispute submission.

Reference: https://help.securityscorecard.com/hc/en-us/articles/360042716453
Public API: https://platform.securityscorecard.io/disputes-api  (auth via API key)

If env SSC_API_KEY is present + --live, POSTs JSON to the disputes API.
Otherwise dry-run prints the exact payload.
"""
from __future__ import annotations
import json
import os
import sys
import urllib.request
import urllib.error
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, token_url, update_kv_receipt)

CHANNEL = "securityscorecard"
API_BASE = "https://api.securityscorecard.io"


def _from_env(key: str):
    v = os.environ.get(key)
    if v: return v
    p = Path(__file__).resolve().parents[2] / ".env"
    if p.exists():
        for line in p.read_text().splitlines():
            if line.startswith(f"{key}="):
                return line.split("=",1)[1].strip().strip('"').strip("'")
    return None


def add_to_portfolio(domain: str, portfolio_id: str, api_key: str) -> tuple[str, str]:
    url = f"{API_BASE}/portfolios/{portfolio_id}/companies/{domain}"
    req = urllib.request.Request(url,
        headers={"Authorization": f"Token {api_key}"}, method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return f"http_{r.status}", r.read().decode("utf-8","ignore")[:200]
    except urllib.error.HTTPError as e:
        return f"http_{e.code}", e.read().decode("utf-8","ignore")[:200]
    except Exception as e:
        return "err", str(e)[:200]


def build_payload(rec: dict) -> dict:
    return {
        "domain": rec["domain"],
        "portfolio_action": "add_with_disclosure_pointer",
        "verification_url": token_url(rec["token"]),
        "comments": boilerplate(rec["domain"], rec["token"],
            rec.get("finding_summary",""), rec.get("finding_severity","info"),
            rec.get("evidence_url","")),
    }


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    api_key = _from_env("SSC_API_KEY") or _from_env("SECURITYSCORECARD_API_KEY")
    portfolio_id = _from_env("SSC_PORTFOLIO_ID")
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        payload = build_payload(rec)
        if args.live and api_key and portfolio_id:
            status, _ = add_to_portfolio(rec["domain"], portfolio_id, api_key)
        elif args.live:
            status = "blocked_no_api_key" if not api_key else "blocked_no_portfolio"
        else:
            status = "dry_run_payload_ready"
        emit_receipt(logf, rec["domain"], CHANNEL,
                     f"{API_BASE}/portfolios/{portfolio_id or 'unknown'}",
                     payload, status, args.live)
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
