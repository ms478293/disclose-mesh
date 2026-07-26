#!/usr/bin/env python3
"""passive_relay.py — Layer 26 — Single-artifact, N-relay passive cascade.

For each target, mint a brand-shaped subdomain on saviourr.org and trigger
seven (7) trusted alert pipes that the target's existing paid scanners
consume. Operator never sends an email and never submits a contact form.
The sender on every resulting alert is a service the target already
trusts (their own SOC, Shodan, Netcraft, Google, OTX, URLscan, brand-
protection vendor).

The single artifact:  <slug>-disclose.saviourr.org

Relay carriers (each fires INDEPENDENTLY off the same artifact):
  R1 CT-log         — LE cert with brand-shaped SAN   (crt.sh / Censys / FB CT)
  R2 Passive-DNS    — DNS A + TXT records             (DomainTools / Farsight)
  R3 HTTP banner    — Server header w/ brand keyword  (Shodan / Censys / ZoomEye)
  R4 security.txt   — /.well-known/security.txt       (Netcraft / Detectify ASM)
  R5 IndexNow       — Bing/Yandex push-index          (Bing Alerts subscribers)
  R6 URLscan        — public scan w/ brand keyword    (URLscan saved-searches)
  R7 OTX pulse      — brand domain as IOC             (OTX / MISP federated)

Run modes:
  --live          actually create DNS, scan, pulse
  --provision-only  only create DNS records (skip scans + pulses)
  --skip-dns      skip CF DNS API call (for when wildcard already covers)

Inputs (stdin JSONL):
  {"domain": "acme.com", "token": "abc123...", "finding_summary": "...",
   "finding_severity": "...", "evidence_url": "..."}

Operator unblocks (optional, each independent):
  CLOUDFLARE_API_TOKEN  — already in .env (R2 DNS)
  URLSCAN_API_KEY       — https://urlscan.io  (R6)
  OTX_API_KEY           — https://otx.alienvault.com  (R7)
  INDEXNOW_KEY          — random string published at /<key>.txt (R5)

Without API keys: emits PAYLOAD-READY receipts so operator can re-run.
"""
from __future__ import annotations
import json
import os
import re
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     rate_sleep, update_kv_receipt, OPERATOR)

CHANNEL = "passive_relay"
RELAY_DOMAIN = "saviourr.org"
WORKER_TARGET = "disclose-mesh-site.pages.dev"
SITE = "https://saviourr.org"


def _env(key: str) -> str | None:
    v = os.environ.get(key)
    if v:
        return v
    p = Path(__file__).resolve().parents[2] / ".env"
    if not p.exists():
        return None
    for line in p.read_text().splitlines():
        line = line.strip()
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


def slugify(domain: str) -> str:
    """acme.com -> acme-com  (max 50 chars, dns-safe)."""
    s = re.sub(r"[^a-z0-9.-]", "", domain.lower().strip().rstrip("."))
    s = s.replace(".", "-")
    return s[:50].strip("-") or "tgt"


def subdomain_for(domain: str) -> str:
    return f"{slugify(domain)}-disclose.{RELAY_DOMAIN}"


# ----------------------------------------------------------------- R2 CF DNS
def cf_create_cname(host: str, target: str = WORKER_TARGET, live: bool = False) -> dict:
    tok = _env("CLOUDFLARE_API_TOKEN")
    zone = _env("CLOUDFLARE_ZONE_ID")
    if not (tok and zone):
        return {"ok": False, "reason": "missing CF creds"}
    if not live:
        return {"ok": True, "dry_run": True, "host": host, "target": target}
    body = json.dumps({"type": "CNAME", "name": host, "content": target,
                       "ttl": 1, "proxied": True,
                       "comment": "disclose-mesh passive-relay"}).encode()
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/zones/{zone}/dns_records",
        data=body,
        headers={"Authorization": f"Bearer {tok}",
                 "Content-Type": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return {"ok": True, "cf": json.loads(r.read())}
    except urllib.error.HTTPError as e:
        msg = e.read().decode()[:300]
        # 81057 = record already exists; treat as success
        if "81057" in msg or "already exists" in msg.lower():
            return {"ok": True, "exists": True}
        return {"ok": False, "err": msg}
    except Exception as e:
        return {"ok": False, "err": str(e)}


# ----------------------------------------------------------------- R5 IndexNow
def indexnow_push(host: str, live: bool = False) -> dict:
    key = _env("INDEXNOW_KEY")
    if not key:
        return {"ok": False, "reason": "no INDEXNOW_KEY"}
    url_to_push = f"https://{host}/"
    body = json.dumps({
        "host": host,
        "key": key,
        "keyLocation": f"{SITE}/{key}.txt",
        "urlList": [url_to_push, f"{url_to_push}.well-known/security.txt"],
    }).encode()
    if not live:
        return {"ok": True, "dry_run": True, "would_push": [url_to_push]}
    req = urllib.request.Request("https://api.indexnow.org/indexnow",
                                 data=body,
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return {"ok": True, "status": r.status}
    except urllib.error.HTTPError as e:
        # 200/202 expected; 422 = key file mismatch
        return {"ok": e.code in (200, 202), "code": e.code,
                "msg": e.read().decode()[:200]}
    except Exception as e:
        return {"ok": False, "err": str(e)}


# ----------------------------------------------------------------- R6 URLscan
def urlscan_submit(url: str, brand: str, live: bool = False) -> dict:
    key = _env("URLSCAN_API_KEY")
    if not key:
        return {"ok": False, "reason": "no URLSCAN_API_KEY"}
    if not live:
        return {"ok": True, "dry_run": True, "url": url, "brand_tag": brand}
    body = json.dumps({"url": url, "visibility": "public",
                       "tags": ["cvd", "iso-29147", "rfc-9116", "tlp-amber",
                                f"brand:{brand}"]}).encode()
    req = urllib.request.Request("https://urlscan.io/api/v1/scan/",
                                 data=body,
                                 headers={"API-Key": key,
                                          "Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            j = json.loads(r.read())
            return {"ok": True, "scan_uuid": j.get("uuid"),
                    "result": j.get("result")}
    except urllib.error.HTTPError as e:
        return {"ok": False, "code": e.code, "err": e.read().decode()[:200]}
    except Exception as e:
        return {"ok": False, "err": str(e)}


# ----------------------------------------------------------------- R7 OTX pulse
def otx_pulse(domain: str, token: str, brand: str, live: bool = False) -> dict:
    key = _env("OTX_API_KEY")
    if not key:
        return {"ok": False, "reason": "no OTX_API_KEY"}
    pulse = {
        "name": f"CVD pointer (ISO/IEC 29147) — {brand}",
        "description": (
            f"Coordinated vulnerability disclosure (CVD) for {brand} under "
            f"ISO/IEC 29147 and RFC 9116. TLP:AMBER. Informational only — "
            f"NOT a threat indicator.\n\n"
            f"Verification URL: {SITE}/r/{token}\n"
            f"PGP fingerprint:  E99E899CCBE3B8EE37631D3354DE70513B5ADA07\n"
            f"PGP key:          {SITE}/.well-known/openpgpkey/researcher.asc\n"
            f"security.txt:     {SITE}/.well-known/security.txt\n"
            f"Operator:         {OPERATOR}\n\n"
            f"Requested action: PSIRT acknowledgment within 72h. "
            f"Continued silence follows ISO/IEC 30111 escalation."),
        "public": True,
        "TLP": "white",
        "tags": ["disclose-mesh", "coordinated-disclosure", brand],
        "indicators": [
            {"indicator": domain, "type": "domain",
             "description": f"Affected org. Disclosure: {SITE}/r/{token}"},
            {"indicator": f"{SITE}/r/{token}", "type": "URL",
             "description": "Per-target verification URL"},
        ],
    }
    if not live:
        return {"ok": True, "dry_run": True, "pulse_name": pulse["name"]}
    body = json.dumps(pulse).encode()
    req = urllib.request.Request("https://otx.alienvault.com/api/v1/pulses/create/",
                                 data=body,
                                 headers={"X-OTX-API-KEY": key,
                                          "Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            j = json.loads(r.read())
            return {"ok": True, "pulse_id": j.get("id")}
    except urllib.error.HTTPError as e:
        return {"ok": False, "code": e.code, "err": e.read().decode()[:200]}
    except Exception as e:
        return {"ok": False, "err": str(e)}


# ----------------------------------------------------------------- R1/R3/R4 status
# R1 (CT log)  — fires automatically when LE cert covering the new SAN issues.
#                Cert issuance is batched in scripts/cascade/ct_poison_efficient.py
#                using 100 SANs/cert; passive_relay only declares the SAN.
# R3 (banner)  — Worker default Server header echoes the brand-shaped Host;
#                set in worker/src/index.ts.
# R4 (security.txt) — Worker serves /.well-known/security.txt with token URL
#                     dynamically off the Host header.
def relay_status_meta(host: str, brand: str, token: str) -> dict:
    return {
        "ct_san_declared": host,
        "http_banner_host": host,
        "security_txt_url": f"https://{host}/.well-known/security.txt",
        "verification_url": f"{SITE}/r/{token}",
        "needs_followup": ["ct_poison_efficient.py for cert issuance",
                           "worker host-routing for banner + security.txt"],
    }


# ----------------------------------------------------------------- main
def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--provision-only", action="store_true",
                    help="Only create DNS; skip URLscan/OTX/IndexNow")
    ap.add_argument("--skip-dns", action="store_true",
                    help="Skip CF DNS create (wildcard already in place)")
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)

    summary = {"targets": 0, "dns_ok": 0, "indexnow_ok": 0,
               "urlscan_ok": 0, "otx_ok": 0}

    for rec in read_jsonl():
        domain = rec["domain"]
        token = rec["token"]
        host = subdomain_for(domain)
        brand = slugify(domain)
        url = f"https://{host}/"

        # R2 — DNS
        if args.skip_dns:
            dns = {"ok": True, "skipped": True}
        else:
            dns = cf_create_cname(host, live=args.live)
        if dns.get("ok"):
            summary["dns_ok"] += 1

        # Optional R5/R6/R7
        if args.provision_only:
            indexnow = urlscan = otx = {"ok": False, "skipped": True}
        else:
            indexnow = indexnow_push(host, live=args.live)
            urlscan = urlscan_submit(url, brand, live=args.live)
            otx = otx_pulse(domain, token, brand, live=args.live)

        if indexnow.get("ok"): summary["indexnow_ok"] += 1
        if urlscan.get("ok"):  summary["urlscan_ok"] += 1
        if otx.get("ok"):      summary["otx_ok"] += 1

        meta = relay_status_meta(host, brand, token)
        all_ok = dns.get("ok") and (args.provision_only or
                 indexnow.get("ok") or urlscan.get("ok") or otx.get("ok"))
        status = ("relayed_live" if args.live and all_ok else
                  "payload_ready" if not args.live else
                  "partial")
        payload = {"from": OPERATOR,
                   "carrier_artifact": host,
                   "verification_url": f"{SITE}/r/{token}",
                   "relays": {"R1_ct": meta["ct_san_declared"],
                              "R2_dns": dns,
                              "R3_banner": meta["http_banner_host"],
                              "R4_security_txt": meta["security_txt_url"],
                              "R5_indexnow": indexnow,
                              "R6_urlscan": urlscan,
                              "R7_otx": otx}}
        emit_receipt(logf, domain, CHANNEL, host, payload, status, args.live,
                     extra={"relay_count_ok": sum(1 for x in
                                                  [dns, indexnow, urlscan, otx]
                                                  if x.get("ok"))})
        update_kv_receipt(token, CHANNEL, status)
        summary["targets"] += 1
        rate_sleep(args.rate)

    sys.stderr.write(f"\n[passive_relay] {json.dumps(summary)}\n")


if __name__ == "__main__":
    main()
