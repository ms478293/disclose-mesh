#!/usr/bin/env python3
"""
DISCLOSE-MESH log-injector receipt -> Cloudflare KV (INBOUND).

For every receipt produced by log_injector.py, write a uniform Receipt
object via the receipt module:
  key:   receipt:<token>:server-log:<ts>
  value: signed receipt JSON (single-party, MSK PGP)

This is the receipt-log referenced in PLAN.md for the future PRP tri-sig.

Usage:
  python log_injector_kv_log.py --receipts receipts.jsonl [--ttl 31536000] [--batch 1000] [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "cascade"))

from receipt import (  # noqa: E402
    DEFAULT_TTL,
    Receipt,
    bulk_write_receipts,
    make_receipt,
)


def load_receipts(path: str) -> list[dict]:
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            if "token" in r:
                out.append(r)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipts", required=True)
    ap.add_argument("--ttl", type=int, default=DEFAULT_TTL)
    ap.add_argument("--batch", type=int, default=1000)
    ap.add_argument("--env", default=".env")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-sign", action="store_true")
    args = ap.parse_args()

    raw = load_receipts(args.receipts)
    if not raw:
        sys.exit("no receipts to log")

    receipts: list[Receipt] = []
    for r in raw:
        status = "ok" if r.get("ok") else "error"
        excerpt = json.dumps({
            "url": r.get("url"),
            "status": r.get("status"),
            "server": r.get("server"),
            "latency_ms": r.get("latency_ms"),
            "error": r.get("error"),
        }, separators=(",", ":"))[:1024]
        rcpt = make_receipt(
            token=r["token"],
            channel="server-log",
            target_domain=r.get("domain", ""),
            artifact=r,  # full record hashed
            status=status,
            response_excerpt=excerpt,
        )
        receipts.append(rcpt)

    print(f"[kv-log] prepared {len(receipts)} receipts (ttl={args.ttl}s)")

    if args.dry_run:
        for r in receipts[:3]:
            print(f"  PUT {r.kv_key()}  id={r.receipt_id[:16]}")
        print("[kv-log] dry-run complete")
        return

    res = bulk_write_receipts(receipts, env_path=args.env, ttl=args.ttl,
                              sign=not args.no_sign, chunk=args.batch)
    print(f"[kv-log] DONE wrote {res['written']}/{res['total']} "
          f"(success={res['success']})")
    if not res["success"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
