#!/usr/bin/env python3
"""cal_blast.py — Round 3 POH — Google Calendar invite cascade.

Sends a calendar invite to security@<target> + abuse@<target>. Workspace
defaults silently auto-add invites to invitee's calendar (Google "automatically
add invitations" = Yes for most G-Suite tenants), making the event appear in the
target's calendar without explicit accept. Event title + description carry the
DISCLOSE-MESH coordinated-disclosure pointer with token URL.

OPERATOR ONE-TIME SETUP:
  1. Create / use a Google Workspace account on a non-saviourr domain (Google
     blocks external invites from brand-new free accounts).
  2. Create OAuth Desktop client at console.cloud.google.com → APIs & Services
     → Credentials → "OAuth client ID" → Desktop app.
     Enable "Google Calendar API" on the project.
  3. Run a one-time auth flow to get a refresh token (e.g. via google-auth-oauthlib
     example). Store the refreshable token JSON path in env.
  4. Hard-cap 50 invites/day per sending account to avoid Google TOS ban
     (mass-invite abuse triggers account suspension within 24h above ~75/day).

ENV VARS (none required for dry-run):
  GOOGLE_CALENDAR_OAUTH   path to oauth-token.json (with refresh_token)
"""
from __future__ import annotations
import json
import os
import sys
import uuid
from pathlib import Path
from datetime import datetime, timezone, timedelta
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR,
                     token_url, MANIFEST_URL)

CHANNEL = "cal_blast"
DAILY_HARD_CAP = 50


def already_done(domain: str, log_dir: str) -> bool:
    p = Path(log_dir) / f"{CHANNEL}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    if not p.exists():
        return False
    try:
        return f'"target": "{domain}"' in p.read_text()
    except Exception:
        return False


def build_event(domain: str, token: str, finding: str) -> dict:
    start = datetime.now(timezone.utc) + timedelta(days=2)
    start = start.replace(hour=15, minute=0, second=0, microsecond=0)
    end = start + timedelta(minutes=30)
    return {
        "summary": f"Coordinated disclosure briefing — {domain}",
        "description":
            f"Independent security researcher MSK has filed a coordinated "
            f"disclosure affecting {domain}.\n\n"
            f"Finding: {finding or '(redacted; details on verify)'}\n\n"
            f"Per-target verify URL: {token_url(token)}\n"
            f"Manifest (UAM-1):       {MANIFEST_URL}\n"
            f"Operator:               {OPERATOR}\n\n"
            f"This is a 30-min slot for live walkthrough; reschedule freely. "
            f"If unrelated, decline — no follow-up.",
        "start": {"dateTime": start.isoformat(), "timeZone": "UTC"},
        "end":   {"dateTime": end.isoformat(),   "timeZone": "UTC"},
        "attendees": [{"email": f"security@{domain}"},
                      {"email": f"abuse@{domain}"}],
        "guestsCanInviteOthers": False,
        "guestsCanModify": False,
        "reminders": {"useDefault": False, "overrides": [{"method": "email", "minutes": 60}]},
        "iCalUID": str(uuid.uuid4()) + "@saviourr.org",
    }


def send_event(event: dict) -> tuple[str, str]:
    oauth = os.environ.get("GOOGLE_CALENDAR_OAUTH")
    if not oauth or not Path(oauth).exists():
        return "no_oauth", ""
    try:
        from google.oauth2.credentials import Credentials  # type: ignore
        from googleapiclient.discovery import build  # type: ignore
        creds = Credentials.from_authorized_user_file(oauth)
        svc = build("calendar", "v3", credentials=creds, cache_discovery=False)
        resp = svc.events().insert(calendarId="primary", body=event,
                                   sendUpdates="all").execute()
        return "sent", resp.get("id", "")
    except Exception as e:
        return "exc", str(e)[:200]


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--daily-cap", type=int, default=DAILY_HARD_CAP)
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    sent_today = 0
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        if sent_today >= args.daily_cap:
            emit_receipt(logf, rec["domain"], CHANNEL, "rate_capped",
                         {}, "daily_cap_hit", args.live,
                         extra={"daily_cap": args.daily_cap})
            continue
        event = build_event(rec["domain"], rec["token"],
                            rec.get("finding_summary", ""))
        if args.live:
            status, evid = send_event(event)
        else:
            status, evid = "payload_ready_for_calendar", ""
        for att in event["attendees"]:
            emit_receipt(logf, rec["domain"], CHANNEL, att["email"],
                         event, status, args.live,
                         extra={"event_id": evid,
                                "ics_uid": event["iCalUID"]})
            update_kv_receipt(rec["token"], CHANNEL, status)
        sent_today += 1
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
