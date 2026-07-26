#!/usr/bin/env python3
"""
DISCLOSE-MESH cascade L22 — POS vendor Connection-request cascade.

Initiates per-merchant Connection / OAuth-authorization requests on POS-vendor
partner platforms.  Each request triggers the vendor's OWN email + in-dashboard
notification to the merchant — i.e., the disclosure rides the vendor's
contractually-bound forwarding pipe (registrar-abuse pattern), pseudonymous-safe.

Platforms
---------
- Square     OAuth Application Authorization (developer.squareup.com)
             dry-run: emits authorization URL
             live:    requires OPERATOR-registered Square Developer app (free,
                      pseudonymous OK).  Set SQUARE_CLIENT_ID env.
- Toast      Partner Integration request (partner.toasttab.com).
             live:    requires Toast Partner account (intake form, free).
- Clover     App Marketplace developer Connection-request (developer.clover.com).
             live:    requires Clover Developer account (free, pseudonymous OK).
             Set CLOVER_APP_ID env.
- Lightspeed Retail Partner Connect API (cloud.lightspeedapp.com).
             live:    requires Lightspeed Partner client_id.
             Set LIGHTSPEED_CLIENT_ID env.
- Shopify POS — covered by existing Shopify family scripts; not duplicated.

For dry-run mode (default): generate the per-merchant link / payload only.
No live API calls.  Operator review every payload before flipping --live.

Input
-----
JSONL on stdin:  {"domain": ..., "token": ..., "merchant_id": ...,
                  "merchant_email": ..., "platform": "square|toast|clover|lightspeed"}
If "platform" is omitted, fan-out to ALL platforms is emitted.

Output
------
Receipt JSONL on stdout + cascade-receipts/pos-<date>.jsonl,
plus KV update at receipt:<token>:pos when ADMIN_TOKEN is set.

Usage
-----
  cat merchants.jsonl | python3 scripts/cascade/pos_cascade.py [--live] [--rate N]
"""
from __future__ import annotations

import os
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, emit_receipt, open_log, rate_sleep,
                     read_jsonl, token_url, update_kv_receipt, OPERATOR)

CHANNEL = "pos"

SCOPES = {
    "square":     "MERCHANT_PROFILE_READ ITEMS_READ",
    "clover":     "MERCHANT_R",
    "lightspeed": "employee:all",
}


def square_auth_url(token: str, merchant_id: str) -> str:
    cid = os.environ.get("SQUARE_CLIENT_ID", "DRYRUN_SQUARE_CLIENT_ID")
    qs = urllib.parse.urlencode({
        "client_id": cid,
        "scope": SCOPES["square"],
        "session": "false",
        "state": token,
        "redirect_uri": "https://saviourr.org/r/callback/square",
    })
    return f"https://connect.squareup.com/oauth2/authorize?{qs}"


def clover_auth_url(token: str, merchant_id: str) -> str:
    aid = os.environ.get("CLOVER_APP_ID", "DRYRUN_CLOVER_APP_ID")
    qs = urllib.parse.urlencode({
        "client_id": aid,
        "merchant_id": merchant_id,
        "state": token,
        "redirect_uri": "https://saviourr.org/r/callback/clover",
    })
    return f"https://www.clover.com/oauth/authorize?{qs}"


def lightspeed_auth_url(token: str, merchant_id: str) -> str:
    cid = os.environ.get("LIGHTSPEED_CLIENT_ID", "DRYRUN_LS_CLIENT_ID")
    qs = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": cid,
        "scope": SCOPES["lightspeed"],
        "state": token,
    })
    return f"https://cloud.lightspeedapp.com/oauth/authorize.php?{qs}"


def toast_partner_payload(token: str, merchant_id: str, merchant_email: str) -> dict:
    return {
        "form": "https://partners.toasttab.com/integration-request",
        "fields": {
            "partner_name": "DISCLOSE-MESH",
            "partner_contact": OPERATOR,
            "restaurant_id": merchant_id,
            "restaurant_contact": merchant_email,
            "request_type": "coordinated_security_disclosure",
            "advisory_url": token_url(token),
        },
    }


def build(platform: str, rec: dict) -> dict:
    token = rec["token"]
    mid = rec.get("merchant_id", rec.get("domain", ""))
    memail = rec.get("merchant_email", "")
    if platform == "square":
        return {"platform": "square", "auth_url": square_auth_url(token, mid),
                "merchant_id": mid, "advisory_url": token_url(token),
                "live_requires": "SQUARE_CLIENT_ID env (operator app, free)"}
    if platform == "toast":
        p = toast_partner_payload(token, mid, memail)
        p.update({"platform": "toast", "merchant_id": mid,
                  "advisory_url": token_url(token),
                  "live_requires": "Toast Partner account (intake form)"})
        return p
    if platform == "clover":
        return {"platform": "clover", "auth_url": clover_auth_url(token, mid),
                "merchant_id": mid, "advisory_url": token_url(token),
                "live_requires": "CLOVER_APP_ID env (operator app, free)"}
    if platform == "lightspeed":
        return {"platform": "lightspeed", "auth_url": lightspeed_auth_url(token, mid),
                "merchant_id": mid, "advisory_url": token_url(token),
                "live_requires": "LIGHTSPEED_CLIENT_ID env"}
    raise ValueError(f"unknown POS platform: {platform}")


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)

    all_platforms = ["square", "toast", "clover", "lightspeed"]
    for rec in read_jsonl():
        plats = [rec["platform"]] if rec.get("platform") else all_platforms
        for plat in plats:
            try:
                payload = build(plat, rec)
            except ValueError as e:
                emit_receipt(logf, rec.get("domain", "?"), CHANNEL, plat,
                             {"error": str(e)}, "skipped_unknown_platform", args.live)
                continue
            recipient = f"{plat}:{payload['merchant_id']}"
            if args.live:
                # live: only auth-URL emit; actual API calls require operator OAuth.
                # Marked planned-action so witness chain captures intent.
                status = "planned_action_requires_operator_oauth"
            else:
                status = "payload_ready_dry_run"
            emit_receipt(logf, rec.get("domain", payload["merchant_id"]),
                         CHANNEL, recipient, payload, status, args.live,
                         extra={"platform": plat})
            update_kv_receipt(rec["token"], CHANNEL, status)
            rate_sleep(args.rate)


if __name__ == "__main__":
    main()
