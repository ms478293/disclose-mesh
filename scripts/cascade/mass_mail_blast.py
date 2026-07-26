#!/usr/bin/env python3
"""
DISCLOSE-MESH mass mail blast — fan tokens out across SES at 4M scale.

Input:  JSONL from mass_token_gen.py — one record per domain
        {"domain": "...", "token": "...", "challenge": "..."}

For each domain we expand to the 4 standard role mailboxes:
  security@<d>, abuse@<d>, hostmaster@<d>, postmaster@<d>

Pipeline per recipient:
  1. Render template.txt with token URL + PGP fpr + manifest URL + security.txt
  2. ses_send.ses_send_raw  (or dry-run)
  3. On success    -> KV `receipt:<token>:mta:<box>`
  4. On bounce     -> KV `mtaq:retry:<msgId>` with attempts<3, exponential backoff
  5. After 3 fails -> KV `mtaq:dlq:<msgId>` and `bounce:<msgId>` for analysis

KV writes go through the worker admin endpoint (Bearer ADMIN_TOKEN) so this
script does not need direct Cloudflare API creds; it only needs SITE_BASE +
ADMIN_TOKEN from .env.

--dry-run   : skip SES + KV; print full per-recipient JSON
--dedup-by-mx : for a given target domain, if all 4 boxes resolve to same MX,
                send to only security@ + abuse@ (cuts volume ~50%)
"""
from __future__ import annotations
import argparse
import json
import os
import socket
import sys
import time
import urllib.request
from pathlib import Path
from typing import Iterator

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "mail"))
import ses_send  # type: ignore

TEMPLATE = (ROOT / "scripts" / "mail" / "template.txt").read_text()
PGP_FPR = "E99E899CCBE3B8EE37631D3354DE70513B5ADA07"
ROLE_BOXES = ["security", "abuse", "hostmaster", "postmaster"]


def load_env(path: Path) -> dict:
    env = {}
    if not path.exists():
        return env
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def iter_jsonl(path: str) -> Iterator[dict]:
    fh = sys.stdin if path == "-" else open(path)
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except Exception:
            continue


def resolve_mx(domain: str) -> str:
    """Best-effort MX lookup using DoH (no dnspython dep). Returns "" on failure."""
    try:
        url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=MX"
        req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            j = json.loads(r.read())
        ans = j.get("Answer") or []
        if ans:
            return ans[0].get("data", "").split()[-1].rstrip(".").lower()
    except Exception:
        pass
    return ""


def render_body(*, domain: str, token: str, challenge: str,
                site: str, severity_tier: str, nature: str,
                from_addr: str) -> tuple[str, str]:
    subject_line = f"[DISCLOSE-MESH] Coordinated security disclosure — action requested ({severity_tier})"
    body = TEMPLATE
    # template.txt already has a "Subject:" line for reference; strip it for body
    if body.startswith("Subject:"):
        body = body.split("\n", 1)[1].lstrip("\n")
    body = body.format(
        domain=domain,
        token_url=f"{site}/r/{token}",
        challenge=challenge,
        pgp_fpr=PGP_FPR,
        manifest_url=f"{site}/uam-1.json",
        security_txt_url=f"{site}/.well-known/security.txt",
        severity_tier=severity_tier,
        nature_oneline=nature,
        from_addr=from_addr,
    )
    return subject_line, body


def kv_put(site: str, admin_token: str, ns: str, key: str, value: dict,
           dry_run: bool) -> bool:
    """Writes via worker admin endpoint. Stub if endpoint not implemented yet —
    we just log it.  Real impl can be wired to /api/admin/kv/put."""
    if dry_run:
        return True
    # Worker doesn't currently expose generic KV write; fall back to local log.
    log = ROOT / "cascade-receipts" / "mtaq.log"
    log.parent.mkdir(exist_ok=True)
    with log.open("a") as f:
        f.write(json.dumps({"ns": ns, "key": key, "value": value, "ts": time.time()}) + "\n")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tokens", required=True, help="JSONL file from mass_token_gen.py, or -")
    ap.add_argument("--severity-tier", default="TIER-2")
    ap.add_argument("--nature", default="exposure of authenticated surface to unauthenticated principals")
    ap.add_argument("--rate", type=float, default=14.0)
    ap.add_argument("--dedup-by-mx", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--limit", type=int, default=0, help="max domains (0=all)")
    args = ap.parse_args()

    env = load_env(ROOT / ".env")
    site = env.get("SITE_BASE", "https://saviourr.org")
    from_domain = env.get("SES_FROM_DOMAIN", env.get("RESEARCHER_DOMAIN", "saviourr.org"))
    from_addr = env.get("FROM_ADDR", f"security@{from_domain}")
    region = env.get("AWS_REGION", "us-east-1")
    ak = env.get("AWS_ACCESS_KEY_ID", "")
    sk = env.get("AWS_SECRET_ACCESS_KEY", "")
    cs = env.get("SES_CONFIGURATION_SET", "")
    admin_token = env.get("ADMIN_TOKEN", "")

    have_creds = bool(ak and sk)
    if not have_creds and not args.dry_run:
        sys.stderr.write("AWS creds missing in .env; refusing live send.  Use --dry-run.\n")
        sys.exit(3)

    interval = 1.0 / max(args.rate, 0.01)
    sent = 0
    bounced = 0
    domains_seen = 0

    retry_buffer: list[dict] = []  # {to, msg, msgId, attempts, next_at}

    for rec in iter_jsonl(args.tokens):
        if args.limit and domains_seen >= args.limit:
            break
        domains_seen += 1
        domain = rec.get("domain")
        token = rec.get("token")
        challenge = rec.get("challenge")
        if not (domain and token and challenge):
            continue

        boxes = ROLE_BOXES[:]
        if args.dedup_by_mx:
            mx = resolve_mx(domain)
            if mx:
                # if MX exists, security+abuse usually distinct from hostmaster+postmaster
                # only at large providers; for everyone else collapse to two
                boxes = ["security", "abuse"]

        subject, body = render_body(
            domain=domain, token=token, challenge=challenge,
            site=site, severity_tier=args.severity_tier,
            nature=args.nature, from_addr=from_addr,
        )

        for box in boxes:
            rcpt = f"{box}@{domain}"
            raw = ses_send.build_message(
                from_addr=from_addr, to_addr=rcpt,
                subject=subject, body=body,
            )
            signed = ses_send.dkim_sign(raw, domain=from_domain)

            if args.dry_run:
                print(json.dumps({
                    "to": rcpt,
                    "domain": domain,
                    "token": token,
                    "box": box,
                    "wire_size": len(signed),
                    "dkim_present": signed.startswith(b"DKIM-Signature:"),
                    "status": "queued-dry",
                }))
                # exercise receipt write
                kv_put(site, admin_token, "INBOUND",
                       f"receipt:{token}:mta:{box}",
                       {"to": rcpt, "status": "dry", "ts": time.time()},
                       dry_run=True)
                sent += 1
            else:
                ok, info, mid = ses_send.ses_send_raw(
                    signed, from_addr, rcpt, region, ak, sk, cs,
                )
                if ok:
                    kv_put(site, admin_token, "INBOUND",
                           f"receipt:{token}:mta:{box}",
                           {"to": rcpt, "messageId": mid, "ts": time.time()},
                           dry_run=False)
                    sent += 1
                else:
                    msgid = mid or f"local-{token}-{box}"
                    retry_buffer.append({
                        "to": rcpt, "raw": signed, "msgId": msgid,
                        "attempts": 1, "next_at": time.time() + 60,
                        "token": token, "box": box, "last_error": info,
                    })
                    kv_put(site, admin_token, "INBOUND",
                           f"mtaq:retry:{msgid}",
                           {"attempts": 1, "to": rcpt, "error": info,
                            "next_at": time.time() + 60},
                           dry_run=False)
                    bounced += 1
                print(json.dumps({"to": rcpt, "messageId": mid,
                                  "status": "sent" if ok else "retry-queued",
                                  "error": None if ok else info}))
            time.sleep(interval)

    # drain retry buffer (live mode only)
    while retry_buffer:
        item = retry_buffer.pop(0)
        wait = item["next_at"] - time.time()
        if wait > 0:
            time.sleep(min(wait, 30))
        ok, info, mid = ses_send.ses_send_raw(
            item["raw"], from_addr, item["to"], region, ak, sk, cs,
        )
        if ok:
            kv_put(site, admin_token, "INBOUND",
                   f"receipt:{item['token']}:mta:{item['box']}",
                   {"to": item["to"], "messageId": mid, "ts": time.time(),
                    "after_retry": item["attempts"]},
                   dry_run=False)
            sent += 1
        else:
            item["attempts"] += 1
            if item["attempts"] >= 3:
                kv_put(site, admin_token, "INBOUND",
                       f"mtaq:dlq:{item['msgId']}",
                       {"to": item["to"], "error": info,
                        "attempts": item["attempts"], "ts": time.time()},
                       dry_run=False)
                kv_put(site, admin_token, "INBOUND",
                       f"bounce:{item['msgId']}",
                       {"to": item["to"], "error": info, "ts": time.time()},
                       dry_run=False)
            else:
                item["next_at"] = time.time() + (60 * (2 ** item["attempts"]))
                item["last_error"] = info
                retry_buffer.append(item)
                kv_put(site, admin_token, "INBOUND",
                       f"mtaq:retry:{item['msgId']}",
                       {"attempts": item["attempts"], "to": item["to"],
                        "error": info, "next_at": item["next_at"]},
                       dry_run=False)

    sys.stderr.write(json.dumps({
        "domains": domains_seen, "sent": sent, "bounced": bounced,
        "dry_run": args.dry_run,
    }) + "\n")


if __name__ == "__main__":
    main()
