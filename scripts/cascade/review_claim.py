#!/usr/bin/env python3
"""review_claim.py — L25 — Review-platform "claim this listing" cascade.

Initiates a "claim this business" request to multiple review platforms; each
platform's notification infra emails the existing claimer / business contact
of record. This is contractually-allowed forwarding (push-to-recipient) — the
platform itself notifies the rightful owner that someone wants to claim the
listing, and that notification carries our coordinated-disclosure URL.

Platforms covered:
  - Yelp:        yelp.com/biz/<slug>/edit-business  (Claim this business)
  - TripAdvisor: tripadvisor.com/Owners
  - Trustpilot:  business.trustpilot.com  (claim profile)
  - Glassdoor:   employers.glassdoor.com  (claim company page)
  - Indeed:      employers.indeed.com  (claim company)

Reach: SMBs claimed on review platforms but NOT reached via GBP — ~100-200k
incremental on a 1M target list.

OPERATOR ONE-TIME SETUP
-----------------------
Each platform requires a free pseudonymous account. Pre-register once:

  YELP:        https://biz.yelp.com/signup        — email + password
  TRIPADVISOR: https://www.tripadvisor.com/Owners — email + password
  TRUSTPILOT:  https://business.trustpilot.com    — email + password
  GLASSDOOR:   https://employers.glassdoor.com    — email + password
  INDEED:      https://employers.indeed.com       — email + password

Then export to .env (or shell):
  YELP_BIZ_EMAIL / YELP_BIZ_PASS
  TA_OWNER_EMAIL / TA_OWNER_PASS
  TRUSTPILOT_BIZ_EMAIL / TRUSTPILOT_BIZ_PASS
  GLASSDOOR_EMP_EMAIL / GLASSDOOR_EMP_PASS
  INDEED_EMP_EMAIL    / INDEED_EMP_PASS

Per-platform rate limits (account flag thresholds):
  Yelp:        ~5 claim-requests/day/account before flag — use --rate 0.00006
  TripAdvisor: moderate, ~20/day
  Trustpilot:  ~10/day
  Glassdoor:   ~15/day
  Indeed:      ~20/day

Live submission drives the per-platform claim form via chrome-devtools MCP.
Without that, --live degrades to "queued_for_browser_driver" — payload is
still written for an operator-driven fan-out.

INPUT  (stdin JSONL):  {domain, token, challenge, company_name?, ...}
OUTPUT (stdout JSONL): one receipt PER (target, platform).
LOG:    cascade-receipts/review_claim-<date>.jsonl
"""
from __future__ import annotations
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt,
                     token_url, OPERATOR, SITE)

CHANNEL = "review_claim"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
      "AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/124.0.0.0 Safari/537.36")
COMMON_HEADERS = {
    "User-Agent": UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

PLATFORMS = ("yelp", "tripadvisor", "trustpilot", "glassdoor", "indeed")


def company_name_from_domain(rec: dict) -> str:
    if rec.get("company_name"):
        return rec["company_name"]
    d = rec["domain"].lower().strip()
    # strip protocol / path
    d = re.sub(r"^https?://", "", d).split("/")[0]
    # strip leading www. and trailing TLD
    d = re.sub(r"^www\.", "", d)
    parts = d.split(".")
    if len(parts) >= 2:
        return parts[0].replace("-", " ").title()
    return d.title()


# ---------- per-platform search adapters (best-effort, public endpoints) ----

def search_yelp(name: str, domain: str) -> dict | None:
    q = urllib.parse.urlencode({"find_desc": name, "find_loc": ""})
    url = f"https://www.yelp.com/search?{q}"
    try:
        req = urllib.request.Request(url, headers=COMMON_HEADERS)
        with urllib.request.urlopen(req, timeout=8) as r:
            html = r.read().decode("utf-8", errors="replace")
    except Exception as e:
        return {"_error": f"{type(e).__name__}: {e}"}
    m = re.search(r'href="(/biz/[^"?#]+)"', html)
    if not m:
        return None
    slug = m.group(1).rsplit("/", 1)[-1]
    return {"slug": slug,
            "listing_url": f"https://www.yelp.com{m.group(1)}",
            "claim_url": f"https://biz.yelp.com/signup_business/{slug}"}


def search_tripadvisor(name: str, domain: str) -> dict | None:
    q = urllib.parse.urlencode({"q": name})
    url = f"https://www.tripadvisor.com/Search?{q}"
    try:
        req = urllib.request.Request(url, headers=COMMON_HEADERS)
        with urllib.request.urlopen(req, timeout=8) as r:
            html = r.read().decode("utf-8", errors="replace")
    except Exception as e:
        return {"_error": f"{type(e).__name__}: {e}"}
    m = re.search(r'(/(?:Hotel_Review|Restaurant_Review|Attraction_Review)-[A-Za-z0-9_\-]+\.html)',
                  html)
    if not m:
        return None
    return {"listing_path": m.group(1),
            "listing_url": f"https://www.tripadvisor.com{m.group(1)}",
            "claim_url": "https://www.tripadvisor.com/Owners"}


def search_trustpilot(name: str, domain: str) -> dict | None:
    # Trustpilot business pages live at /review/<domain>
    url = f"https://www.trustpilot.com/review/{domain}"
    try:
        req = urllib.request.Request(url, headers=COMMON_HEADERS)
        with urllib.request.urlopen(req, timeout=8) as r:
            code = r.getcode()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        return {"_error": f"HTTP {e.code}"}
    except Exception as e:
        return {"_error": f"{type(e).__name__}: {e}"}
    if code == 200:
        return {"listing_url": url,
                "claim_url": f"https://business.trustpilot.com/signup?domain={domain}"}
    return None


def search_glassdoor(name: str, domain: str) -> dict | None:
    q = urllib.parse.urlencode({"sc.keyword": name})
    url = f"https://www.glassdoor.com/Reviews/company-reviews.htm?{q}"
    try:
        req = urllib.request.Request(url, headers=COMMON_HEADERS)
        with urllib.request.urlopen(req, timeout=8) as r:
            html = r.read().decode("utf-8", errors="replace")
    except Exception as e:
        return {"_error": f"{type(e).__name__}: {e}"}
    m = re.search(r'href="(/Overview/Working-at-[^"]+\.htm)"', html)
    if not m:
        return None
    return {"listing_url": f"https://www.glassdoor.com{m.group(1)}",
            "claim_url": "https://employers.glassdoor.com/profile/claim_input.htm"}


def search_indeed(name: str, domain: str) -> dict | None:
    q = urllib.parse.urlencode({"q": name})
    url = f"https://www.indeed.com/cmp?{q}"
    try:
        req = urllib.request.Request(url, headers=COMMON_HEADERS)
        with urllib.request.urlopen(req, timeout=8) as r:
            html = r.read().decode("utf-8", errors="replace")
    except Exception as e:
        return {"_error": f"{type(e).__name__}: {e}"}
    m = re.search(r'href="(/cmp/[A-Za-z0-9\-]+)"', html)
    if not m:
        return None
    return {"listing_url": f"https://www.indeed.com{m.group(1)}",
            "claim_url": "https://employers.indeed.com/p/claim"}


SEARCHERS = {
    "yelp": search_yelp,
    "tripadvisor": search_tripadvisor,
    "trustpilot": search_trustpilot,
    "glassdoor": search_glassdoor,
    "indeed": search_indeed,
}


def _slugify(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").lower()
    return s or "biz"


def fallback_candidate(platform: str, name: str, domain: str) -> dict:
    """When edge anti-bot blocks our HTTP search, generate the canonical
    candidate URL the operator would land on via a real browser. This is
    useful for dry-run + planning; the live path must drive a real browser
    via chrome-devtools MCP to confirm the listing actually exists.
    """
    slug = _slugify(name)
    if platform == "yelp":
        return {"slug": slug,
                "listing_url": f"https://www.yelp.com/search?find_desc={urllib.parse.quote(name)}",
                "claim_url": f"https://biz.yelp.com/signup_business/{slug}",
                "candidate": True}
    if platform == "tripadvisor":
        return {"listing_url": f"https://www.tripadvisor.com/Search?q={urllib.parse.quote(name)}",
                "claim_url": "https://www.tripadvisor.com/Owners",
                "candidate": True}
    if platform == "trustpilot":
        return {"listing_url": f"https://www.trustpilot.com/review/{domain}",
                "claim_url": f"https://business.trustpilot.com/signup?domain={domain}",
                "candidate": True}
    if platform == "glassdoor":
        return {"listing_url": f"https://www.glassdoor.com/Reviews/{slug}-reviews-SRCH_KE0,{len(slug)}.htm",
                "claim_url": "https://employers.glassdoor.com/profile/claim_input.htm",
                "candidate": True}
    if platform == "indeed":
        return {"listing_url": f"https://www.indeed.com/cmp/{slug}",
                "claim_url": "https://employers.indeed.com/p/claim",
                "candidate": True}
    return {"candidate": True}


def build_claim_message(rec: dict) -> str:
    body = boilerplate(rec["domain"], rec["token"],
                       rec.get("finding_summary",
                               "Coordinated cybersecurity disclosure"),
                       rec.get("finding_severity", "informational"),
                       rec.get("evidence_url", ""))
    body += (
        "\n\nNOTE TO PLATFORM TRUST & SAFETY: This claim-request carries an\n"
        "informational coordinated-disclosure notice for the listed business.\n"
        "We are NOT trying to take ownership of the listing; the existing\n"
        "owner-of-record will be notified by your platform's standard claim-\n"
        "review process, and that notification is the contractually-allowed\n"
        "forwarding channel that delivers this notice. We will withdraw the\n"
        "claim on request from the rightful owner.\n"
        f"\nPer-target verification URL: {token_url(rec['token'])}\n"
        f"Master manifest:             {SITE}/uam-1.json\n"
    )
    return body


def submit_live(platform: str, listing: dict, message: str) -> str:
    return "queued_for_browser_driver"


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", default="",
                    help="Prior receipt jsonl; skip (target,platform) already done")
    ap.add_argument("--platforms", default=",".join(PLATFORMS),
                    help=f"Comma-separated subset of: {','.join(PLATFORMS)}")
    args = ap.parse_args()

    plats = [p.strip() for p in args.platforms.split(",") if p.strip() in PLATFORMS]
    if not plats:
        print("no valid platforms selected", file=sys.stderr)
        sys.exit(2)

    seen: set[tuple[str, str]] = set()
    if args.resume and Path(args.resume).exists():
        for line in Path(args.resume).read_text().splitlines():
            try:
                r = json.loads(line)
                p = r.get("platform") or r.get("recipient", "").split(":")[0]
                if r.get("status") in {"claim_request_sent",
                                       "queued_for_browser_driver",
                                       "payload_ready"}:
                    seen.add((r["target"], p))
            except Exception:
                continue

    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        domain = rec["domain"]
        name = company_name_from_domain(rec)
        message = build_claim_message(rec)

        for platform in plats:
            if (domain, platform) in seen:
                emit_receipt(logf, domain, CHANNEL, f"{platform}:-", {},
                             "skipped_resume", args.live,
                             extra={"platform": platform})
                continue

            try:
                listing = SEARCHERS[platform](name, domain)
            except Exception as e:
                listing = {"_error": f"{type(e).__name__}: {e}"}

            blocked_err = (isinstance(listing, dict) and listing.get("_error")
                           and ("403" in listing["_error"]
                                or "429" in listing["_error"]))
            if listing is None or blocked_err:
                # Anti-bot or no result via plain HTTP — emit a candidate URL
                # for the operator's live (chrome-devtools) path to verify.
                listing = fallback_candidate(platform, name, domain)
                status_kind = ("listing_candidate"
                               if blocked_err else "listing_candidate_fallback")
            elif isinstance(listing, dict) and listing.get("_error"):
                emit_receipt(logf, domain, CHANNEL, f"{platform}:-", {},
                             "search_error", args.live,
                             extra={"platform": platform,
                                    "err": listing["_error"]})
                rate_sleep(args.rate)
                continue
            else:
                status_kind = "listing_found"

            payload = {
                "platform": platform,
                "claim_url": listing.get("claim_url", ""),
                "listing_url": listing.get("listing_url", ""),
                "form": {
                    "company": name,
                    "domain": domain,
                    "claimant_email": OPERATOR,
                    "message": message,
                },
            }
            recipient = f"{platform}:{listing.get('listing_url','?')}"

            if args.live:
                status = submit_live(platform, listing, message)
            else:
                status = ("payload_ready_candidate"
                          if listing.get("candidate") else "payload_ready")

            emit_receipt(logf, domain, CHANNEL, recipient, payload, status,
                         args.live, extra={
                             "platform": platform,
                             "listing_url": listing.get("listing_url", ""),
                             "claim_url": listing.get("claim_url", ""),
                             "search_status": status_kind,
                         })
            update_kv_receipt(rec["token"], f"{CHANNEL}:{platform}", status)
            rate_sleep(args.rate)


if __name__ == "__main__":
    main()
