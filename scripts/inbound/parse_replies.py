#!/usr/bin/env python3
"""
Inbound reply parser. Reads incoming mail to security@<researcher_domain>,
extracts:
  - referenced token (subject or body)
  - sender domain (must match the token's target after DNS-TXT verify)
  - whether sender has any 'senior' role marker (CISO/CTO/CEO/owner-of-record)
  - whether body is PGP-signed

Output: candidate-release JSONL the operator reviews. Does NOT auto-release.

Reads from mbox or maildir or piped IMAP fetch. Operator decision required.
"""
import argparse
import email
import json
import re
import sys
from email import policy
from pathlib import Path

TOKEN_RE = re.compile(r"\b([a-f0-9]{32})\b")
SENIOR_RE = re.compile(r"(CISO|CSO|CTO|CEO|founder|owner|director\s+of\s+security|head\s+of\s+security|VP[, ]+security|chief)", re.I)

def pgp_signed(body: str) -> bool:
    return "BEGIN PGP SIGNED MESSAGE" in body or "BEGIN PGP SIGNATURE" in body

def parse_msg(raw: bytes):
    msg = email.message_from_bytes(raw, policy=policy.default)
    subj = (msg["subject"] or "")
    frm = (msg["from"] or "")
    sender_email = email.utils.parseaddr(frm)[1].lower()
    sender_domain = sender_email.split("@")[-1] if "@" in sender_email else ""
    text = ""
    if msg.is_multipart():
        for p in msg.walk():
            if p.get_content_type() == "text/plain":
                try: text += p.get_content()
                except Exception: text += p.get_payload(decode=True).decode("utf-8", "ignore")
    else:
        try: text = msg.get_content()
        except Exception: text = msg.get_payload()
    tok = TOKEN_RE.search(subj + " " + text)
    senior = SENIOR_RE.search(text + " " + (msg.get("X-Sender-Title", "") or ""))
    return {
        "from": sender_email,
        "from_domain": sender_domain,
        "subject": subj,
        "token": tok.group(1) if tok else None,
        "senior_marker": bool(senior),
        "pgp_signed": pgp_signed(text),
        "body_excerpt": text[:600],
    }

def iter_mbox(path: Path):
    import mailbox
    for m in mailbox.mbox(str(path)):
        yield m.as_bytes()

def iter_maildir(path: Path):
    import mailbox
    for m in mailbox.Maildir(str(path)):
        yield m.as_bytes()

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--mbox", help="path to mbox file")
    a.add_argument("--maildir", help="path to Maildir directory")
    a.add_argument("--stdin", action="store_true", help="read RFC822 message from stdin (one)")
    a.add_argument("--tokens-jsonl", required=True, help="for verifying token belongs to sender's domain")
    a.add_argument("--out", default=str(Path.home()/"disclose-mesh/manifest/inbound.jsonl"))
    args = a.parse_args()

    valid = {}
    with open(args.tokens_jsonl) as f:
        for line in f:
            r = json.loads(line)
            valid[r["token"]] = r["domain"].lower()

    out_p = Path(args.out); out_p.parent.mkdir(parents=True, exist_ok=True)
    msgs = []
    if args.stdin: msgs = [sys.stdin.buffer.read()]
    elif args.mbox: msgs = list(iter_mbox(Path(args.mbox)))
    elif args.maildir: msgs = list(iter_maildir(Path(args.maildir)))
    else: sys.exit("provide --mbox or --maildir or --stdin")

    n = 0
    with out_p.open("a") as o:
        for raw in msgs:
            r = parse_msg(raw)
            if r["token"] and r["token"] in valid:
                target = valid[r["token"]]
                r["target_domain"] = target
                r["sender_matches_target"] = (r["from_domain"] == target or r["from_domain"].endswith("." + target))
                r["release_recommended"] = (r["sender_matches_target"] and r["senior_marker"])
            else:
                r["release_recommended"] = False
            o.write(json.dumps(r) + "\n"); n += 1
    print(f"[+] parsed {n} messages -> {out_p}")
    print("Operator: review release_recommended=true rows; if good, run scripts/release_token.sh")

if __name__ == "__main__":
    main()
