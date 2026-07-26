"""Shared helpers for per-channel cascade submitters.

All Layer 3/4/8 channel scripts use this for:
  - JSONL stdin reading
  - Receipt JSONL stdout + per-channel log file
  - --dry-run / --live / --rate plumbing
  - Token URL formatting
  - PGP fingerprint loading
  - Optional KV update via worker admin API

Keep dependencies stdlib-only. No external libs.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

ROOT = Path(__file__).resolve().parents[2]
RECEIPTS_DIR = ROOT / "cascade-receipts"
PGP_FPR = "E99E899CCBE3B8EE37631D3354DE70513B5ADA07"
SITE = "https://saviourr.org"
MANIFEST_URL = f"{SITE}/uam-1.json"
OPERATOR = "MSK <security@saviourr.org>"


def token_url(token: str) -> str:
    return f"{SITE}/r/{token}"


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def payload_hash(payload) -> str:
    if not isinstance(payload, (bytes, str)):
        payload = json.dumps(payload, sort_keys=True)
    if isinstance(payload, str):
        payload = payload.encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def read_jsonl(stream=sys.stdin) -> Iterator[dict]:
    for line in stream:
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue


def base_argparser(channel: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=f"DISCLOSE-MESH cascade submitter — {channel}")
    p.add_argument("--live", action="store_true", help="Actually submit (default: dry-run)")
    p.add_argument("--rate", type=float, default=1.0, help="Submissions per second cap")
    p.add_argument("--log-dir", default=str(RECEIPTS_DIR))
    return p


def open_log(channel: str, log_dir: str):
    p = Path(log_dir)
    p.mkdir(parents=True, exist_ok=True)
    fp = p / f"{channel}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    return fp.open("a")


def emit_receipt(logf, target: str, channel: str, recipient: str,
                 payload, status: str, live: bool, extra: dict | None = None):
    rec = {
        "ts": now_iso(),
        "target": target,
        "channel": channel,
        "recipient": recipient,
        "payload_hash": payload_hash(payload),
        "status": status,
        "mode": "live" if live else "dry_run",
    }
    if extra:
        rec.update(extra)
    line = json.dumps(rec)
    sys.stdout.write(line + "\n")
    sys.stdout.flush()
    logf.write(line + "\n")
    logf.flush()


def subject_for(domain: str) -> str:
    return f"Coordinated Vulnerability Disclosure — {domain}"


def boilerplate(domain: str, token: str, summary: str, severity: str,
                evidence_url: str = "") -> str:
    """Senior-CISO-grade CVD message. ISO/IEC 29147 + RFC 9116 + TLP:AMBER.

    Designed to land at PSIRT / SOC of F500 + mid-market and pass the
    'is-this-a-real-researcher' filter in <5 seconds. Quiet competence,
    no urgency theater, correct industry framing.
    """
    return f"""Subject: {subject_for(domain)}

This message initiates coordinated vulnerability disclosure (CVD) for
{domain} under ISO/IEC 29147 and RFC 9116. Classification: TLP:AMBER.

Findings span exposure, access-control, and data-handling conditions
with potential material impact. Technical detail is withheld until an
authorized secure channel is established, per CVD protocol.

Requested actions:

  1. Acknowledge receipt at this address.
  2. Route to your PSIRT, security incident response team, or designated
     disclosure contact.
  3. Establish an encrypted channel — PGP preferred (Signal acceptable).

Upon channel verification I will share a validation summary, followed by
full advisory under a standard 90-day disclosure timeline. CVE
coordination is in progress.

Per-target verification URL: {token_url(token)}
Master manifest (UAM-1):     {MANIFEST_URL}
CSAF advisory feed:          {SITE}/.well-known/csaf/feeds/all.json
security.txt:                {SITE}/.well-known/security.txt
Researcher PGP fingerprint:  {PGP_FPR}
Researcher PGP key:          {SITE}/.well-known/openpgpkey/researcher.asc
Encrypted contact form:      {SITE}/  (right-side, browser-side PGP)

Acknowledgment within 72 hours is appreciated. Continued silence will
follow ISO/IEC 30111 escalation procedure.

— MSK
Independent Security Researcher
{SITE}

Signed-By: {PGP_FPR}
Verifiable: {SITE}/.well-known/openpgpkey/researcher.asc
{('Evidence ref: ' + evidence_url) if evidence_url else ''}"""


def rate_sleep(rate: float):
    if rate > 0:
        time.sleep(1.0 / rate)


def update_kv_receipt(token: str, channel: str, status: str):
    """Best-effort KV update via worker admin API. Silent fail."""
    admin_token = os.environ.get("ADMIN_TOKEN")
    if not admin_token:
        return
    import urllib.request
    import urllib.error
    try:
        body = json.dumps({"key": f"receipt:{token}:{channel}",
                           "value": json.dumps({"status": status, "ts": now_iso()})}).encode()
        req = urllib.request.Request(
            f"{SITE}/api/admin/kv-put",
            data=body,
            headers={"Authorization": f"Bearer {admin_token}",
                     "Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass
