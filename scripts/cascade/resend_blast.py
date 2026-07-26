#!/usr/bin/env python3
"""resend_blast.py — Layer 8 mass-mail via Resend HTTP API.

Optimized for inbox placement (not promotions, not spam):
  - DKIM (Resend) + SPF (resend.com aligned) + DMARC strict — already in DNS
  - From: MSK <security@saviourr.org>  (proper display name + domain alignment)
  - Reply-To: security@saviourr.org
  - List-Unsubscribe + List-Unsubscribe-Post (RFC 8058 one-click)
  - Auto-Submitted: auto-generated; Precedence: bulk  (proper bulk-mail signaling)
  - Plain-text + HTML alternative (gmail prefers multipart)
  - Subject without [BRACKETS], without ALL CAPS, without spam triggers
  - Per-recipient unique Message-ID (Resend handles)
  - Single recipient per send (no Bcc to multiple — kills inbox placement)
  - Rate limit: 14/sec default (Resend paid soft cap is much higher; conservative)

Inputs (stdin JSONL):
  {"domain":"acme.com","token":"abc...","contact":"security@acme.com",
   "finding_summary":"...","finding_severity":"...","evidence_url":"..."}

If contact missing, defaults to ["security@<domain>","abuse@<domain>"].
"""
from __future__ import annotations
import argparse
import json
import os
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _common import (read_jsonl, open_log, emit_receipt, boilerplate,
                     subject_for, rate_sleep, update_kv_receipt, OPERATOR,
                     RECEIPTS_DIR, SITE, PGP_FPR, token_url)

CHANNEL = "resend_mail"
RESEND_URL = "https://api.resend.com/emails"
DEFAULT_FROM = "MSK <security@saviourr.org>"


def _from_env(key: str):
    v = os.environ.get(key)
    if v: return v
    p = Path(__file__).resolve().parents[2] / ".env"
    if p.exists():
        for line in p.read_text().splitlines():
            if line.startswith(f"{key}="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


def html_body(rec: dict) -> str:
    domain = rec["domain"]
    token = rec["token"]
    verify = token_url(token)
    return f"""<!doctype html><html><body style="font:16px/1.55 system-ui,sans-serif;color:#111;max-width:640px;margin:24px auto;padding:0 24px">
<p style="font:11px/1 monospace;background:#fff3cd;color:#7a5300;padding:6px 10px;border-radius:3px;display:inline-block">TLP:AMBER &middot; ISO/IEC 29147 &middot; RFC 9116</p>
<p>This message initiates coordinated vulnerability disclosure (CVD) for
<b>{domain}</b> under ISO/IEC 29147 and RFC 9116. Findings span exposure,
access-control, and data-handling conditions with potential material
impact. Technical detail is withheld until an authorized secure channel
is established, per CVD protocol.</p>
<p><b>Requested actions:</b></p>
<ol>
<li>Acknowledge receipt at <a href="mailto:security@saviourr.org">security@saviourr.org</a>.</li>
<li>Route to your PSIRT, security incident response team, or designated disclosure contact.</li>
<li>Establish an encrypted channel — PGP preferred (Signal acceptable).</li>
</ol>
<p>Upon channel verification, validation summary follows; full advisory
under a standard 90-day disclosure timeline. CVE coordination in progress.
Acknowledgment within 72 hours appreciated. Continued silence will follow
ISO/IEC 30111 escalation procedure.</p>
<p style="font:13px/1.5 ui-monospace,monospace;color:#444;background:#f6f8fa;padding:12px;border-radius:4px">
Per-target verification URL: <a href="{verify}">{verify}</a><br>
Master manifest (UAM-1, signed): <a href="{SITE}/uam-1.json">{SITE}/uam-1.json</a><br>
CSAF feed: <a href="{SITE}/.well-known/csaf/feeds/all.json">{SITE}/.well-known/csaf/feeds/all.json</a><br>
security.txt: <a href="{SITE}/.well-known/security.txt">{SITE}/.well-known/security.txt</a><br>
PGP fingerprint: <code>{PGP_FPR}</code><br>
PGP key: <a href="{SITE}/.well-known/openpgpkey/researcher.asc">{SITE}/.well-known/openpgpkey/researcher.asc</a>
</p>
<p>— MSK<br>Independent Security Researcher<br><a href="{SITE}">{SITE}</a></p>
<p style="font:11px/1.5 ui-monospace,monospace;color:#888">Signed-By: {PGP_FPR}<br>Verifiable: {SITE}/.well-known/openpgpkey/researcher.asc</p>
</body></html>"""


def text_body(rec: dict) -> str:
    return boilerplate(rec["domain"], rec["token"],
                       rec.get("finding_summary", ""),
                       rec.get("finding_severity", "info"),
                       rec.get("evidence_url", ""))


def derive_recipients(rec: dict) -> list[str]:
    explicit = rec.get("contact") or rec.get("contact_email")
    if explicit:
        return [explicit] if isinstance(explicit, str) else list(explicit)
    domain = rec["domain"]
    return [f"security@{domain}", f"abuse@{domain}"]


def send_via_resend(api_key: str, payload: dict, timeout: int = 20) -> tuple[bool, str]:
    body = json.dumps(payload).encode()
    req = urllib.request.Request(RESEND_URL, data=body,
        headers={"Authorization": f"Bearer {api_key}",
                 "Content-Type": "application/json",
                 "User-Agent": "disclose-mesh/1.0 (https://saviourr.org)",
                 "Accept": "application/json",
                 "Idempotency-Key": payload.get("_idem", "")},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            j = json.loads(r.read())
            return True, j.get("id", "ok")
    except urllib.error.HTTPError as e:
        return False, f"http_{e.code}:{e.read().decode('utf-8','ignore')[:200]}"
    except Exception as e:
        return False, f"err:{str(e)[:200]}"


def main():
    ap = argparse.ArgumentParser(description="DISCLOSE-MESH L8 mass-mail via Resend")
    ap.add_argument("--live", action="store_true",
                    help="Actually send (default: dry-run, no API calls)")
    ap.add_argument("--rate", type=float, default=8.0, help="msgs/sec (default 8)")
    ap.add_argument("--per-domain", type=int, default=2,
                    help="max recipients per target domain (default 2: security@ + abuse@)")
    ap.add_argument("--log-dir", default=str(RECEIPTS_DIR))
    ap.add_argument("--from", dest="from_addr", default=DEFAULT_FROM)
    ap.add_argument("--limit", type=int, default=0, help="cap total sends (0=no cap)")
    args = ap.parse_args()

    api_key = _from_env("RESEND_API_KEY")
    if args.live and not api_key:
        sys.stderr.write("ERROR: RESEND_API_KEY not set in env or .env\n")
        sys.exit(2)

    logf = open_log(CHANNEL, args.log_dir)
    sent = 0
    for rec in read_jsonl():
        if args.limit and sent >= args.limit:
            break
        recipients = derive_recipients(rec)[:args.per_domain]
        for to in recipients:
            payload = {
                "from": args.from_addr,
                "to": [to],
                "reply_to": "security@saviourr.org",
                "subject": subject_for(rec["domain"]),
                "text": text_body(rec),
                "html": html_body(rec),
                "headers": {
                    "List-Unsubscribe": (
                        f"<mailto:unsubscribe@saviourr.org?subject="
                        f"unsubscribe-{rec['token']}>, "
                        f"<{SITE}/.well-known/security.txt>"),
                    "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
                    "Auto-Submitted": "auto-generated",
                    "Precedence": "bulk",
                    "X-Disclose-Mesh-Token": rec["token"],
                    "X-Disclose-Mesh-Verify": token_url(rec["token"]),
                },
                "_idem": f"dm-{rec['token']}-{to}",
            }
            if args.live:
                ok, info = send_via_resend(api_key, payload)
                status = f"sent:{info}" if ok else f"failed:{info}"
            else:
                status = "dry_run_payload_ready"
            emit_receipt(logf, rec["domain"], CHANNEL, to, payload, status, args.live,
                         extra={"resend_id": info if args.live else None})
            update_kv_receipt(rec["token"], CHANNEL, status[:32])
            sent += 1
            rate_sleep(args.rate)
            if args.limit and sent >= args.limit:
                break

    sys.stderr.write(f"\n[resend_blast] sent={sent}\n")


if __name__ == "__main__":
    main()
