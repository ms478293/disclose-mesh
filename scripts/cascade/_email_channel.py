"""Generic email-payload channel (used by carrier + compliance + DPA + AG scripts).

Generates per-target email payloads ready to be fed to the MTA worker.
Live mode is delegated to the MTA worker — these scripts only EMIT payload
records; they do not call SMTP/Resend directly.
"""
from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     boilerplate, rate_sleep, update_kv_receipt, OPERATOR)


def run_email_channel(channel: str, recipient_for: callable,
                      subject_template: str = "DISCLOSE-MESH coordinated disclosure — {domain}",
                      extra_body: str = "",
                      from_addr: str = OPERATOR):
    """recipient_for(rec) -> str | list[str] | None.  None means 'skip target'."""
    ap = base_argparser(channel)
    args = ap.parse_args()
    logf = open_log(channel, args.log_dir)
    for rec in read_jsonl():
        recipient = recipient_for(rec)
        if recipient is None:
            emit_receipt(logf, rec.get("domain", "?"), channel, "-",
                         {}, "skipped_not_applicable", args.live)
            continue
        if isinstance(recipient, str):
            recipients = [recipient]
        else:
            recipients = list(recipient)
        body = boilerplate(
            rec["domain"], rec["token"],
            rec.get("finding_summary", ""),
            rec.get("finding_severity", "unknown"),
            rec.get("evidence_url", ""),
        )
        if extra_body:
            body += "\n\n" + extra_body
        for to in recipients:
            payload = {
                "from": from_addr,
                "to": to,
                "subject": subject_template.format(domain=rec["domain"]),
                "body": body,
            }
            status = "payload_ready_for_mta" if not args.live else "queued_for_mta"
            emit_receipt(logf, rec["domain"], channel, to,
                         payload, status, args.live)
            update_kv_receipt(rec["token"], channel, status)
            rate_sleep(args.rate)
