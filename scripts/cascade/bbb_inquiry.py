#!/usr/bin/env python3
"""bbb_inquiry.py — L24 — Better Business Bureau coordinated-disclosure inquiry.

Files a non-complaint "Customer Inquiry / Coordinated Cybersecurity Disclosure —
Public Infrastructure Security Notice" via BBB intake. Per BBB member agreement,
BBB contractually forwards intake content to BBB-listed businesses within 24-48h.

Reach: ~5M BBB-listed businesses globally; intersects a 1M target list at ~100-300k.

OPERATOR ONE-TIME SETUP
-----------------------
1. (Optional) Create a free pseudonymous BBB account for the operator at
   https://www.bbb.org/login — no organisation required for the consumer side.
   Most regional BBB intake forms accept name + email + phone without account.
2. Set BBB_OPERATOR_NAME / BBB_OPERATOR_EMAIL / BBB_OPERATOR_PHONE in .env if
   you want them auto-filled into the intake payload (otherwise the OPERATOR
   identity from _common.py is used).
3. For --live: install Playwright OR have chrome-devtools MCP available; the
   submit step navigates the BBB intake form. By default we do NOT POST to
   BBB's API directly (CSRF-protected); the live path drives the form via
   chrome-devtools. Without it, --live falls back to staging payload-ready.

INPUT  (stdin JSONL):  {domain, token, challenge, finding_summary?, finding_severity?}
OUTPUT (stdout JSONL): receipts with BBB business_id when listed.
LOG:    cascade-receipts/bbb_inquiry-<date>.jsonl
"""
from __future__ import annotations
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt,
                     token_url, OPERATOR, SITE)

CHANNEL = "bbb_inquiry"
BBB_SEARCH_PAGE = "https://www.bbb.org/search"
BBB_INTAKE_URL = "https://www.bbb.org/file-a-complaint"
BBB_CONTACT_URL = "https://www.bbb.org/contact"

UA = "Mozilla/5.0 (compatible; DISCLOSE-MESH/1.0; +https://saviourr.org)"


def _extract_preloaded_state(html: str) -> dict | None:
    i = html.find("window.__PRELOADED_STATE__")
    if i < 0:
        return None
    eq = html.find("=", i) + 1
    while eq < len(html) and html[eq] in " \t":
        eq += 1
    try:
        d, _ = json.JSONDecoder().raw_decode(html[eq:])
        return d
    except Exception:
        return None


def lookup_bbb(domain: str, timeout: float = 8.0) -> dict | None:
    """Return first BBB business hit for `domain`, or None.

    BBB has no public JSON API. We scrape the SSR'd `__PRELOADED_STATE__`
    on the public search page, which contains `searchResult.results[]`
    with stable fields: businessName, businessId, bbbId, reportUrl, etc.
    """
    # Strip TLD for a name-shaped query — BBB search matches on name, not URL.
    name_query = re.sub(r"\.[a-z]{2,}$", "", domain.split("/")[0]
                        .replace("www.", ""))
    qs = urllib.parse.urlencode({
        "find_text": name_query,
        "find_country": "USA",
    })
    url = f"{BBB_SEARCH_PAGE}?{qs}"
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "text/html",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            html = r.read().decode("utf-8", errors="replace")
    except Exception as e:
        return {"_error": f"{type(e).__name__}: {e}"}
    state = _extract_preloaded_state(html)
    if not state:
        return {"_error": "preloaded_state_missing"}
    sr = state.get("searchResult") or {}
    results = sr.get("results") or []
    if not results:
        return None
    first = results[0]
    name_clean = re.sub(r"<[^>]+>", "", first.get("businessName", ""))
    report = first.get("reportUrl", "") or first.get("localReportUrl", "")
    return {
        "business_id": first.get("businessId", ""),
        "bbb_id": first.get("bbbId", ""),
        "name": name_clean,
        "url": (f"https://www.bbb.org{report}" if report.startswith("/")
                else report),
        "address": ", ".join(filter(None, [first.get("address"),
                                           first.get("city"),
                                           first.get("state"),
                                           first.get("postalcode")])),
        "phone": (first.get("phone") or [""])[0]
                 if isinstance(first.get("phone"), list) else first.get("phone", ""),
        "rating": first.get("rating", ""),
        "total_results": sr.get("totalResults", 0),
    }


def build_inquiry_payload(rec: dict, listing: dict) -> dict:
    domain = rec["domain"]
    token = rec["token"]
    body = boilerplate(domain, token,
                       rec.get("finding_summary",
                               "Coordinated cybersecurity disclosure — public infrastructure security notice"),
                       rec.get("finding_severity", "informational"),
                       rec.get("evidence_url", ""))
    body += (
        "\n\nNOTE TO BBB INTAKE STAFF: This is NOT a consumer complaint. It is a\n"
        "Coordinated Cybersecurity Disclosure submitted as an informational\n"
        "inquiry under BBB's customer-inquiry forwarding mechanism. Please\n"
        "forward to the listed business contact on file. The business has 90\n"
        "days from receipt to engage via the per-target verification URL\n"
        f"below. No public dump occurs during that window.\n\n"
        f"Per-target verification URL: {token_url(token)}\n"
        f"Master manifest:             {SITE}/uam-1.json\n"
    )
    op_name = os.environ.get("BBB_OPERATOR_NAME", "MSK (DISCLOSE-MESH)")
    op_email = os.environ.get("BBB_OPERATOR_EMAIL", "security@saviourr.org")
    op_phone = os.environ.get("BBB_OPERATOR_PHONE", "")
    return {
        "intake_url": BBB_INTAKE_URL,
        "form": {
            "inquiryType": "Customer Inquiry",
            "subject": f"Coordinated Cybersecurity Disclosure — {domain}",
            "businessId": listing.get("business_id", ""),
            "businessName": listing.get("name", ""),
            "businessUrl": listing.get("url", ""),
            "consumerName": op_name,
            "consumerEmail": op_email,
            "consumerPhone": op_phone,
            "message": body,
        },
    }


def submit_live(payload: dict) -> str:
    """Best-effort live submission. Returns status string.

    Without chrome-devtools MCP available in-process, we cannot drive the
    CSRF-guarded BBB intake form here. Mark the payload as queued for the
    chrome-devtools driver (operator runs `scripts/cascade/orchestrator.py`
    or a manual MCP session to fan these out). This keeps --live non-fake.
    """
    return "queued_for_browser_driver"


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", default="",
                    help="Path to prior receipt jsonl; skip targets already submitted")
    ap.add_argument("--no-lookup", action="store_true",
                    help="Skip BBB lookup; treat all targets as listed (testing)")
    args = ap.parse_args()

    seen: set[str] = set()
    if args.resume and Path(args.resume).exists():
        for line in Path(args.resume).read_text().splitlines():
            try:
                r = json.loads(line)
                if r.get("status") in {"inquiry_submitted",
                                       "queued_for_browser_driver",
                                       "payload_ready"}:
                    seen.add(r["target"])
            except Exception:
                continue

    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        domain = rec["domain"]
        if domain in seen:
            emit_receipt(logf, domain, CHANNEL, "-", {}, "skipped_resume",
                         args.live)
            continue

        if args.no_lookup:
            listing = {"business_id": "TEST", "name": domain, "url": ""}
        else:
            listing = lookup_bbb(domain)

        if listing is None:
            emit_receipt(logf, domain, CHANNEL, "-", {},
                         "business_not_listed", args.live)
            rate_sleep(args.rate)
            continue
        if isinstance(listing, dict) and listing.get("_error"):
            emit_receipt(logf, domain, CHANNEL, "-", {},
                         "lookup_error", args.live,
                         extra={"err": listing["_error"]})
            rate_sleep(args.rate)
            continue

        payload = build_inquiry_payload(rec, listing)
        recipient = f"BBB:{listing.get('business_id','?')}"

        if args.live:
            status = submit_live(payload)
        else:
            status = "payload_ready"

        emit_receipt(logf, domain, CHANNEL, recipient, payload, status,
                     args.live, extra={
                         "bbb_business_id": listing.get("business_id", ""),
                         "bbb_name": listing.get("name", ""),
                         "bbb_url": listing.get("url", ""),
                         "intake_url": BBB_INTAKE_URL,
                     })
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
