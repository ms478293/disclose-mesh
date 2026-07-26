#!/usr/bin/env python3
"""auto_triage.py — DISCLOSE-MESH inbound reply classifier + draft generator.

Designed to run periodically (cron) OR on-demand. It does NOT use gmail-MCP
directly (that's session-bound). Instead it logs classifications + Telegram
pings; draft generation happens via the MCP-driven session triage that runs
when operator (or this script's webhook) signals new mail.

Behavior:
  1. Read JSONL of new gmail threads (passed via --threads file from session)
  2. Classify each via heuristics
  3. Telegram-ping for PSIRT-ack + hostile + needs-reply
  4. Write classification log to triage-log/

Classifier heuristics (cheap, no LLM):
  PSIRT-ack:    sender contains psirt|security|abuse|cert|csirt + body has
                'thank' OR 'received' OR 'forwarded' OR 'investigating' OR 'cve'
  OOF:          body has 'out of office' OR 'on leave' OR 'autoreply' OR
                'will return' OR 'currently away'
  Bounce:       sender contains mailer-daemon|postmaster|noreply
                AND body has 'undelivered'|'failed'|'bounce'|'rejected'
  Hostile:      body has 'cease'|'desist'|'legal action'|'unauthorized'|
                'extortion'|'gdpr violation'|'report to authorities'
  Needs-info:   body has '?' AND any of 'pgp'|'cve'|'finding'|'evidence'|
                'detail'|'when'|'how'|'severity'
  Default:      'other'
"""
from __future__ import annotations
import argparse
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOG_DIR = ROOT / "triage-log"
LOG_DIR.mkdir(exist_ok=True)


def _env(k):
    v = os.environ.get(k)
    if v: return v
    p = ROOT / ".env"
    if not p.exists(): return None
    for line in p.read_text().splitlines():
        if line.startswith(f"{k}="):
            return line.split("=",1)[1].strip().strip('"').strip("'")
    return None


PATTERNS = {
    "psirt_sender":     re.compile(r"(psirt|security|abuse|cert|csirt|secops|appsec|infosec|soc)@", re.I),
    "psirt_body_strong":re.compile(r"\b(psirt|tracking id|incident id|case (id|number)|forwarded to (our )?(security|psirt|cert)|investigating|opened a (case|ticket)|reviewing (your )?(disclosure|report)|will follow up|will reach out|coordinate)\b", re.I),
    "psirt_body_weak":  re.compile(r"\b(thank you|thanks|received|acknowledge|appreciate|noted)\b", re.I),
    "oof":              re.compile(r"(out of (the )?office|on leave|currently (away|out)|will return|auto[- ]?reply|automatic reply|annual leave|vacation)", re.I),
    "bounce_sender":    re.compile(r"(mailer[- ]?daemon|postmaster@|noreply@|no[- ]?reply@|bounces?@)", re.I),
    "bounce_body":      re.compile(r"(undelivered|delivery failed|message (was )?rejected|recipient (address )?rejected|550 |5\.1\.1 |permanent failure|address not found|user unknown)", re.I),
    "hostile":          re.compile(r"(cease and desist|legal action|unauthori[sz]ed access|extortion|gdpr violation|report to (authorities|police)|will sue|criminal complaint)", re.I),
    "needs_info":       re.compile(r"\?", re.S),
    "info_topic":       re.compile(r"\b(pgp|gpg|cve|cwe|finding|evidence|severity|cvss|exploit|reproduce|remediation|when|how|why|detail|advisory|patch)s?\b", re.I),
}


def classify(sender: str, subject: str, body: str) -> tuple[str, str]:
    s = body or ""
    sub = subject or ""
    snd = sender or ""
    if PATTERNS["bounce_sender"].search(snd) and PATTERNS["bounce_body"].search(s):
        return "bounce", "delivery failure"
    if PATTERNS["oof"].search(s) or PATTERNS["oof"].search(sub):
        return "oof", "auto-responder"
    if PATTERNS["hostile"].search(s):
        return "hostile", "legal/threat language"
    # Strong PSIRT ack signal in body alone is enough
    if PATTERNS["psirt_body_strong"].search(s):
        return "psirt_ack", "strong PSIRT ack language"
    # security mailbox + any ack word
    if PATTERNS["psirt_sender"].search(snd) and PATTERNS["psirt_body_weak"].search(s):
        return "psirt_ack", "security mailbox + ack word"
    if PATTERNS["needs_info"].search(s) and PATTERNS["info_topic"].search(s):
        return "needs_info", "question with technical topic"
    if PATTERNS["psirt_sender"].search(snd):
        return "psirt_likely", "security mailbox, no clear ack signal"
    return "other", "no rule matched"


def telegram_ping(msg: str) -> bool:
    bot = _env("TELEGRAM_BOT_TOKEN")
    chat = _env("TELEGRAM_CHAT_ID")
    if not (bot and chat): return False
    try:
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{bot}/sendMessage",
            data=json.dumps({"chat_id": chat, "text": msg,
                             "disable_web_page_preview": True,
                             "parse_mode": "Markdown"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST")
        urllib.request.urlopen(req, timeout=10).read()
        return True
    except Exception:
        return False


PRIORITY_ORDER = ["hostile", "psirt_ack", "needs_info", "psirt_likely",
                  "other", "oof", "bounce"]


def main():
    ap = argparse.ArgumentParser(description="Classify gmail-fetched threads")
    ap.add_argument("--threads", required=True,
                    help="JSONL file with rows {thread_id, sender, subject, body}")
    ap.add_argument("--ping-on", default="hostile,psirt_ack,needs_info",
                    help="comma-separated categories to telegram-ping")
    args = ap.parse_args()

    ping_set = set(args.ping_on.split(","))
    out_path = LOG_DIR / f"triage-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    counts = {k: 0 for k in PRIORITY_ORDER}
    pings = 0

    with open(args.threads) as f, out_path.open("a") as out:
        for line in f:
            try: t = json.loads(line)
            except: continue
            cat, reason = classify(t.get("sender",""), t.get("subject",""),
                                   t.get("body",""))
            counts[cat] = counts.get(cat,0) + 1
            rec = {"ts": datetime.now(timezone.utc).isoformat(),
                   "thread_id": t.get("thread_id"),
                   "sender": t.get("sender",""),
                   "subject": t.get("subject",""),
                   "category": cat, "reason": reason}
            out.write(json.dumps(rec) + "\n")
            if cat in ping_set:
                msg = (f"*{cat.upper()}* — `{t.get('sender','?')}`\n"
                       f"_{(t.get('subject') or '(no subject)')[:80]}_\n"
                       f"reason: {reason}\n"
                       f"thread: gmail.com/u/0/?#all/{t.get('thread_id','')}")
                if telegram_ping(msg): pings += 1

    summary = {"ts": datetime.now(timezone.utc).isoformat(), "counts": counts,
               "pings_sent": pings, "log": str(out_path)}
    print(json.dumps(summary))
    if any(counts.get(k,0) for k in ("psirt_ack","hostile","needs_info")):
        telegram_ping(f"*Triage run* — {json.dumps(counts)}")


if __name__ == "__main__":
    main()
