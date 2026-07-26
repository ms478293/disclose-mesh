#!/usr/bin/env python3
"""m365_guest.py — Round 4 POH — Microsoft 365 / Azure AD external guest invite.

For each target, sends an Azure AD B2B guest invitation to security@<target>.
Microsoft emails the invitee from invites@microsoft.com via the operator's
tenant. By default Azure AD also notifies the recipient's tenant admin
(Conditional Access / external collab settings) — high-trust mailbox surface.

Optionally enrolls them as Teams external guest, which causes a notification
to the target tenant's Teams admin if external federation is enabled.

OPERATOR ONE-TIME SETUP:
  1. Free Microsoft 365 Developer tenant: developer.microsoft.com/microsoft-365/dev-program
     OR M365 Business Basic trial (one month free).
  2. Register an Azure AD app: portal.azure.com → App registrations → New
       Permission: User.Invite.All (Application, admin-consent).
  3. Generate a client secret. Acquire a token via client_credentials flow.
       Store as MS_GRAPH_TOKEN (or MS_TENANT_ID + MS_CLIENT_ID + MS_CLIENT_SECRET
       for the script to refresh on each run).
  4. Rate cap 30/min; Microsoft Graph 429s at sustained ~100/min and
     suspends the tenant if guest invite abuse is flagged (~500/day cap).

ENV VARS (none required for dry-run):
  MS_GRAPH_TOKEN           bearer token (preferred for one-shot)
  MS_TENANT_ID, MS_CLIENT_ID, MS_CLIENT_SECRET   for refresh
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
                     rate_sleep, update_kv_receipt, token_url, SITE)

CHANNEL = "m365_guest"


def get_token() -> str | None:
    t = os.environ.get("MS_GRAPH_TOKEN")
    if t:
        return t
    tid = os.environ.get("MS_TENANT_ID")
    cid = os.environ.get("MS_CLIENT_ID")
    sec = os.environ.get("MS_CLIENT_SECRET")
    if not (tid and cid and sec):
        return None
    try:
        import urllib.parse
        body = urllib.parse.urlencode({
            "client_id": cid, "client_secret": sec,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials"}).encode()
        req = urllib.request.Request(
            f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token",
            data=body, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())["access_token"]
    except Exception:
        return None


def already_done(domain: str, log_dir: str) -> bool:
    p = Path(log_dir) / f"{CHANNEL}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    if not p.exists():
        return False
    try:
        return f'"target": "{domain}"' in p.read_text()
    except Exception:
        return False


def invite(token_str: str, domain: str, dm_token: str, live: bool) -> tuple[str, str]:
    invitee = f"security@{domain}"
    body = {
        "invitedUserEmailAddress": invitee,
        "inviteRedirectUrl": token_url(dm_token),
        "sendInvitationMessage": True,
        "invitedUserMessageInfo": {
            "customizedMessageBody":
                f"Coordinated security disclosure for {domain}. Please open "
                f"the link to verify domain control and review the advisory. "
                f"— DISCLOSE-MESH ({SITE})"
        },
    }
    if not live:
        return "payload_ready_for_msgraph", json.dumps(body)
    if not token_str:
        return "no_msgraph_token", ""
    try:
        req = urllib.request.Request(
            "https://graph.microsoft.com/v1.0/invitations",
            data=json.dumps(body).encode(), method="POST",
            headers={"Authorization": f"Bearer {token_str}",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return "sent", r.read().decode()[:200]
    except urllib.error.HTTPError as e:
        return f"http_{e.code}", e.read().decode()[:200]
    except Exception as e:
        return "exc", str(e)[:200]


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()
    if args.rate > (30.0 / 60.0):
        args.rate = 30.0 / 60.0
    logf = open_log(CHANNEL, args.log_dir)
    tok = get_token() if args.live else None
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        status, info = invite(tok or "", rec["domain"], rec["token"], args.live)
        emit_receipt(logf, rec["domain"], CHANNEL,
                     f"security@{rec['domain']}",
                     {"action": "azure_b2b_invite"}, status, args.live,
                     extra={"trigger": "ms_emails_invitee+optional_tenant_admin",
                            "redirect": token_url(rec["token"])})
        update_kv_receipt(rec["token"], CHANNEL, status)
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
