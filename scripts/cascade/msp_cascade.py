#!/usr/bin/env python3
"""
DISCLOSE-MESH cascade L21 — MSP platform notification cascade.

Pushes coordinated-disclosure notifications to MSP / RMM / PSA platforms which
contractually forward security advisories to the MSP partners that manage the
affected SMB infrastructure.  This is the "registrar abuse cascade" pattern:
push-to-platform, platform-fans-out-via-existing-pipe.  Pseudonymous-safe; no
exploit detail in the payload, only token URLs.

Targets (current intake addresses, researched 2026-05-01):
  - ConnectWise        security@connectwise.com  (CVD program; form at connectwise.com/security)
  - Kaseya/Datto/ITGlue abuse@kaseya.com
  - Atera              abuse@atera.com
  - Syncro             security@syncromsp.com
  - NinjaOne           security@ninjaone.com
  - Auvik              security@auvik.com
  - Pax8               security@pax8.com

Operator setup
--------------
None.  All targets accept inbound email at published security/abuse addresses.
Live mode emits payload records compatible with mass_mail_blast.py for SES
relay; webhook / CVD-form posts are not auto-fired — operator review only.

Input
-----
JSONL on stdin, one target per line:  {"domain": ..., "token": ..., ...}
Targets are batched (default 1000 per platform per day) and a single
notification email is generated per platform that lists every target's token
URL.  One platform per day max (multi-day ramp recommended).

Output
------
Receipt JSONL on stdout + cascade-receipts/msp-<date>.jsonl, plus optional KV
update at receipt:<token>:msp via /api/admin/kv-put when ADMIN_TOKEN is set.

Usage
-----
  cat targets.jsonl | python3 scripts/cascade/msp_cascade.py [--live] [--rate N]
                                                             [--batch 1000]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _common import (RECEIPTS_DIR, MANIFEST_URL, OPERATOR, PGP_FPR, SITE,
                     base_argparser, emit_receipt, open_log, payload_hash,
                     rate_sleep, read_jsonl, token_url, update_kv_receipt)

CHANNEL = "msp"

PLATFORMS = [
    # name, intake-email, intake-form-url, reach-est-managed-smb
    ("connectwise", "security@connectwise.com",   "https://www.connectwise.com/company/trust/security",       "~150k SMB endpoints"),
    ("kaseya",      "abuse@kaseya.com",            "https://www.kaseya.com/legal/security-vulnerability-disclosure/", "~250k SMB endpoints (incl. Datto/ITGlue)"),
    ("atera",       "abuse@atera.com",             "https://www.atera.com/security/",                          "~80k SMB endpoints"),
    ("syncro",      "security@syncromsp.com",      "https://syncromsp.com/security/",                          "~40k SMB endpoints"),
    ("ninjaone",    "security@ninjaone.com",       "https://www.ninjaone.com/trust/",                          "~120k SMB endpoints"),
    ("auvik",       "security@auvik.com",          "https://www.auvik.com/security/",                          "~50k SMB networks"),
    ("pax8",        "security@pax8.com",           "https://www.pax8.com/en-us/legal/security/",               "~200k SMB tenants"),
]

SUBJECT = "[Coordinated Disclosure] Security advisory affecting infrastructure managed by your platform partners"


def build_body(platform_name: str, batch: list[dict]) -> str:
    lines = [
        f"Hello {platform_name} security team,",
        "",
        "This is a coordinated vulnerability disclosure notification from",
        f"DISCLOSE-MESH (operator: {OPERATOR}, PGP {PGP_FPR}).",
        "",
        "We are observing a security advisory class (UAM-1 manifest) that affects",
        "infrastructure managed by MSP partners using your platform.  We are NOT",
        "publishing exploit detail.  Per affected target, we have minted a unique",
        "verification URL bound to that target's domain via DNS-TXT challenge and",
        "PGP-signed receipt.",
        "",
        "Per your published Coordinated Vulnerability Disclosure intake, we are",
        "asking that you forward the following per-target advisory URLs to the",
        "MSP partner of record for each domain.  No customer data is required;",
        "the URL itself authenticates the target.",
        "",
        f"Master manifest:  {MANIFEST_URL}",
        f"CSAF feed:        {SITE}/.well-known/csaf/provider-metadata.json",
        f"Researcher PGP:   {PGP_FPR}",
        "",
        f"Targets in this batch: {len(batch)}",
        "",
        "----- BEGIN TARGET LIST -----",
    ]
    for rec in batch:
        lines.append(f"{rec['domain']}\t{token_url(rec['token'])}")
    lines.append("----- END TARGET LIST -----")
    lines += [
        "",
        "90-day responsible disclosure window applies.  Reply via PGP-encrypted",
        "email or via https://saviourr.org/ encrypted contact form.",
        "",
        "— DISCLOSE-MESH",
    ]
    return "\n".join(lines)


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--batch", type=int, default=1000,
                    help="Max targets per platform per notification (default 1000)")
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)

    targets = list(read_jsonl())
    if not targets:
        sys.stderr.write("no targets on stdin; exiting\n")
        return

    for plat_name, email, form_url, reach in PLATFORMS:
        for i in range(0, len(targets), args.batch):
            batch = targets[i:i + args.batch]
            body = build_body(plat_name, batch)
            payload = {
                "from": OPERATOR,
                "to": email,
                "subject": SUBJECT,
                "body": body,
                "platform": plat_name,
                "intake_form": form_url,
                "batch_size": len(batch),
                "reach_est": reach,
            }
            status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
            # one receipt per (platform, target) for fan-out witness
            for rec in batch:
                emit_receipt(logf, rec["domain"], CHANNEL, email,
                             payload, status, args.live,
                             extra={"platform": plat_name})
                update_kv_receipt(rec["token"], CHANNEL, status)
                rate_sleep(args.rate)


if __name__ == "__main__":
    main()
