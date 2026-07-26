#!/usr/bin/env python3
"""
DISCLOSE-MESH cascade L23 — accounting-platform accountant-invitation cascade.

Generates accountant-invitation requests on cloud-accounting platforms.  Each
platform sends an invitation email FROM ITS OWN INFRA to the existing admin,
who must explicitly Approve.  Disclosure rides the platform's contractually
bound pipe (registrar-abuse pattern); the operator stays pseudonymous.

NOTE: this is a notification-only flow — recipient must affirmatively accept
before any access is granted.  We never actually pull books; the invitation
itself contains the advisory URL in the optional message field.

Platforms & operator-setup
--------------------------
- QuickBooks Online   Intuit IPP / Accountant Connect "send invite".
                      Operator: free QBO Accountant account (pseudonymous OK).
                      Rate: ~50 invites/day/account empirically.
                      Acceptance: admin clicks "Approve" in Intuit email.
                      Live: set QBO_OAUTH_TOKEN env.
- Xero                Xero Practice Manager "Invite Client".
                      Operator: free Xero Partner account.
                      Rate: ~100/day.
                      Live: set XERO_OAUTH_TOKEN.
- Wave Accounting     "Invite as collaborator".
                      Operator: free Wave Pro account.
                      Rate: undocumented; assume ~30/day.
                      Live: set WAVE_OAUTH_TOKEN.
- FreshBooks          "Invite team member".
                      Operator: free FreshBooks Accountant Hub.
                      Rate: ~50/day.
                      Live: set FRESHBOOKS_OAUTH_TOKEN.
- Sage Cloud          Accountant invite via Sage for Accountants.
                      Operator: requires Sage Partner registration.
                      Rate: ~50/day.
                      Live: set SAGE_OAUTH_TOKEN.
- Zoho Books          "Invite collaborator".
                      Operator: free Zoho account.
                      Rate: ~75/day.
                      Live: set ZOHO_OAUTH_TOKEN.

Input
-----
JSONL on stdin:  {"domain": ..., "token": ..., "admin_email": ...,
                  "platform": "qbo|xero|wave|freshbooks|sage|zoho"}
If "platform" omitted, fan-out to ALL platforms is emitted.

Output
------
Receipt JSONL on stdout + cascade-receipts/accounting-<date>.jsonl,
plus KV update at receipt:<token>:accounting when ADMIN_TOKEN is set.

DRY-RUN ONLY by default — no live invites without --live AND OAuth tokens.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, emit_receipt, open_log, rate_sleep,
                     read_jsonl, token_url, update_kv_receipt, OPERATOR)

CHANNEL = "accounting"

PLATFORMS = {
    "qbo":        {"oauth_env": "QBO_OAUTH_TOKEN",        "rate_per_day": 50,
                   "api": "https://quickbooks.api.intuit.com/v3/company/{realm}/preferences",
                   "invite_endpoint": "https://accountants.intuit.com/api/v1/invitations",
                   "acceptance": "Admin clicks Approve in Intuit email"},
    "xero":       {"oauth_env": "XERO_OAUTH_TOKEN",       "rate_per_day": 100,
                   "invite_endpoint": "https://api.xero.com/practicemanager/3.1/clients/invite",
                   "acceptance": "Admin clicks Accept in Xero email"},
    "wave":       {"oauth_env": "WAVE_OAUTH_TOKEN",       "rate_per_day": 30,
                   "invite_endpoint": "https://gql.waveapps.com/graphql/public",
                   "acceptance": "Admin clicks Approve in Wave email"},
    "freshbooks": {"oauth_env": "FRESHBOOKS_OAUTH_TOKEN", "rate_per_day": 50,
                   "invite_endpoint": "https://api.freshbooks.com/auth/api/v1/users/business_invitations",
                   "acceptance": "Admin clicks Accept in FreshBooks email"},
    "sage":       {"oauth_env": "SAGE_OAUTH_TOKEN",       "rate_per_day": 50,
                   "invite_endpoint": "https://api.accounting.sage.com/v3.1/users",
                   "acceptance": "Admin clicks Accept in Sage email"},
    "zoho":       {"oauth_env": "ZOHO_OAUTH_TOKEN",       "rate_per_day": 75,
                   "invite_endpoint": "https://www.zohoapis.com/books/v3/users",
                   "acceptance": "Admin clicks Accept in Zoho email"},
}

INVITE_MESSAGE = (
    "Coordinated security disclosure — DISCLOSE-MESH.  Per-target advisory: {url}.  "
    "Operator: {op}.  Manifest: https://saviourr.org/uam-1.json.  "
    "This invitation is notification-only; no books are accessed unless you "
    "explicitly accept.  90-day responsible disclosure window applies."
)


def build_payload(platform: str, rec: dict) -> dict:
    cfg = PLATFORMS[platform]
    msg = INVITE_MESSAGE.format(url=token_url(rec["token"]), op=OPERATOR)
    return {
        "platform": platform,
        "endpoint": cfg["invite_endpoint"],
        "method": "POST",
        "body": {
            "invitee_email": rec.get("admin_email", ""),
            "invitee_role": "accountant",
            "message": msg,
            "advisory_url": token_url(rec["token"]),
        },
        "auth_required": cfg["oauth_env"],
        "rate_limit_per_day": cfg["rate_per_day"],
        "acceptance_flow": cfg["acceptance"],
    }


def main():
    ap = base_argparser(CHANNEL)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)

    for rec in read_jsonl():
        plats = [rec["platform"]] if rec.get("platform") else list(PLATFORMS.keys())
        for plat in plats:
            if plat not in PLATFORMS:
                emit_receipt(logf, rec.get("domain", "?"), CHANNEL, plat,
                             {"error": "unknown platform"},
                             "skipped_unknown_platform", args.live)
                continue
            payload = build_payload(plat, rec)
            cfg = PLATFORMS[plat]
            if args.live:
                if not os.environ.get(cfg["oauth_env"]):
                    status = "blocked_missing_oauth"
                else:
                    # Defensively keep dry-run-only; live API call deferred to
                    # operator-supervised post-processor.  Witness chain still
                    # records the planned action.
                    status = "planned_action_requires_operator_oauth"
            else:
                status = "payload_ready_dry_run"
            recipient = f"{plat}:{rec.get('admin_email', '?')}"
            emit_receipt(logf, rec.get("domain", "?"), CHANNEL, recipient,
                         payload, status, args.live,
                         extra={"platform": plat})
            update_kv_receipt(rec["token"], CHANNEL, status)
            rate_sleep(args.rate)


if __name__ == "__main__":
    main()
