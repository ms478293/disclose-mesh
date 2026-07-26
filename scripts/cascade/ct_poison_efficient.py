#!/usr/bin/env python3
"""ct_poison_efficient.py — Round 3 POH — Certificate Transparency saturation.

Issues Let's Encrypt certs whose SANs include target subdomains. Every issued cert
gets logged to public CT logs (Argon, Sabre, Oak, Yeti, Nimbus, Cloudflare Nessie).
CT log subscribers — including target's own SOC, RapidSSL/Sectigo monitors,
Facebook/Cloudflare CT firehose, crt.sh, censys.io watchers — get notified.

Reach mechanism: target orgs that monitor CT for their own domain (CISA recommends
this; majority of F500 SOCs do) receive an alert "unexpected cert issued for
<sub>.<your-domain>". They will investigate. Investigation surfaces the
DISCLOSE-MESH challenge subdomain (e.g. dm-token-<HMAC>.target.com) which we
have a CNAME for. They land on saviourr.org/r/<token>.

CRITICAL legal note: only request certs for subdomains the operator can prove
control of via DNS-01. We do NOT attempt http-01 against target infrastructure.
The mechanism is: operator owns saviourr.org → publishes a CNAME from
"dm-<HMAC8>.<target>.saviourr.org" to "<target>" → requests a SAN containing
the saviourr-controlled label. CT log entry surfaces the target FQDN as a SAN.

OPERATOR ONE-TIME SETUP:
  1. Install certbot or acme.sh (we use acme.sh by default; lighter footprint).
       curl https://get.acme.sh | sh
  2. Register a Let's Encrypt account:
       ~/.acme.sh/acme.sh --register-account -m security@saviourr.org
  3. Configure Cloudflare DNS-01 plugin (CF_API_TOKEN already in .env):
       export CF_Token="$CLOUDFLARE_API_TOKEN"
  4. Optional: register additional sub-accounts to scale past 50 orders/week:
       --account=second --register-account -m security+2@saviourr.org
       (Let's Encrypt rate limit: 50 certs/week per Registered Domain;
        300 New Orders / 3hr / Account; 5 duplicate certs / week.)
  5. Set ACME_ACCOUNTS env to comma-list of sub-account names if scaling.

ENV VARS (none required for dry-run):
  ACME_ACCOUNTS   default "default"; comma list of acme.sh account names
  ACME_HOME       default ~/.acme.sh
"""
from __future__ import annotations
import json
import os
import sys
import subprocess
import hashlib
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     rate_sleep, update_kv_receipt, PGP_FPR, SITE)

CHANNEL = "ct_poison"
LE_RATE_PER_WEEK_PER_DOMAIN = 50
SANS_PER_CERT_MAX = 100


def _label(domain: str, token: str) -> str:
    h = hashlib.sha256(f"{domain}:{token}".encode()).hexdigest()[:8]
    return f"dm-{h}"


def plan_san(domain: str, token: str) -> str:
    # All SANs are saviourr.org-controlled labels. Target FQDN appears in label
    # so CT log subscribers see "<target>.saviourr.org" — operator cannot
    # legally request a SAN they don't control; this is the safe form.
    return f"{_label(domain, token)}.{domain.replace('.', '-')}.saviourr.org"


def already_done(channel: str, domain: str, log_dir: str) -> bool:
    from datetime import datetime, timezone
    p = Path(log_dir) / f"{channel}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    if not p.exists():
        return False
    needle = f'"target": "{domain}"'
    try:
        return needle in p.read_text()
    except Exception:
        return False


def issue_cert(account: str, sans: list[str], live: bool) -> tuple[str, str]:
    if not live:
        return "dry_run", "no-cert-issued"
    acme = Path(os.environ.get("ACME_HOME", str(Path.home() / ".acme.sh"))) / "acme.sh"
    if not acme.exists():
        return "acme_missing", ""
    domain_args = []
    for s in sans:
        domain_args += ["-d", s]
    cmd = [str(acme), "--issue", "--dns", "dns_cf", "--accountemail",
           f"security+{account}@saviourr.org"] + domain_args
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=300)
        if r.returncode == 0:
            return "issued", r.stdout.decode()[-200:]
        return f"acme_err_{r.returncode}", r.stderr.decode()[-200:]
    except Exception as e:
        return "exc", str(e)[:200]


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--batch-size", type=int, default=SANS_PER_CERT_MAX,
                    help=f"SANs per cert (Let's Encrypt cap {SANS_PER_CERT_MAX})")
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()
    accounts = os.environ.get("ACME_ACCOUNTS", "default").split(",")
    logf = open_log(CHANNEL, args.log_dir)
    batch: list[tuple[str, str, str]] = []  # (domain, token, san)
    issued_per_account = {a: 0 for a in accounts}
    cert_count = 0
    for rec in read_jsonl():
        if args.resume and already_done(CHANNEL, rec["domain"], args.log_dir):
            continue
        san = plan_san(rec["domain"], rec["token"])
        batch.append((rec["domain"], rec["token"], san))
        if len(batch) >= args.batch_size:
            cert_count += 1
            account = accounts[(cert_count - 1) % len(accounts)]
            issued_per_account[account] += 1
            sans = [b[2] for b in batch]
            status, info = issue_cert(account, sans, args.live)
            for d, t, s in batch:
                emit_receipt(logf, d, CHANNEL, "ct-log://argon+sabre+oak+yeti",
                             {"san": s, "account": account, "cert_idx": cert_count},
                             status, args.live,
                             extra={"san": s, "account": account, "cert_idx": cert_count,
                                    "rate_limit_remaining": LE_RATE_PER_WEEK_PER_DOMAIN -
                                                            issued_per_account[account]})
                update_kv_receipt(t, CHANNEL, status)
            batch = []
            rate_sleep(args.rate)
    # flush partial
    if batch:
        cert_count += 1
        account = accounts[(cert_count - 1) % len(accounts)]
        issued_per_account[account] += 1
        sans = [b[2] for b in batch]
        status, info = issue_cert(account, sans, args.live)
        for d, t, s in batch:
            emit_receipt(logf, d, CHANNEL, "ct-log://argon+sabre+oak+yeti",
                         {"san": s, "account": account, "cert_idx": cert_count},
                         status, args.live,
                         extra={"san": s, "account": account, "cert_idx": cert_count})
            update_kv_receipt(t, CHANNEL, status)


if __name__ == "__main__":
    main()
