#!/usr/bin/env python3
"""receipt-cli: write/read/count/verify cascade receipts."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "cascade"))

from receipt import (  # noqa: E402
    Receipt,
    _kv_get,
    _kv_list_keys,
    bulk_write_receipts,
    make_receipt,
    read_receipts,
    read_signature,
    verify_signature,
    write_receipt,
)


def cmd_write(a):
    r = make_receipt(a.token, a.channel, a.target, a.artifact or "",
                     a.status, response_excerpt=a.response or "")
    res = write_receipt(r, env_path=a.env, ttl=a.ttl, sign=not a.no_sign)
    print(json.dumps({"key": r.kv_key(), "receipt_id": r.receipt_id,
                      "kv": res}, indent=2))
    return 0


def cmd_read(a):
    rs = read_receipts(a.token, env_path=a.env)
    if a.json:
        print(json.dumps([r.to_dict() for r in rs], indent=2))
        return 0
    print(f"# {len(rs)} receipts for token {a.token}")
    for r in rs:
        print(f"[{r.ts_unix}] {r.channel:20s} {r.target_domain:30s} "
              f"{r.status:12s} id={r.receipt_id[:16]}")
        if r.response_excerpt:
            print(f"    > {r.response_excerpt[:120]}")
    return 0


def cmd_count(a):
    keys = _kv_list_keys("receipt:", env_path=a.env)
    by_channel = {}
    for k in keys:
        parts = k.split(":")
        if len(parts) >= 3:
            by_channel[parts[2]] = by_channel.get(parts[2], 0) + 1
    print(json.dumps({"total": len(keys), "by_channel": by_channel}, indent=2))
    return 0


def cmd_verify(a):
    """Find receipt by id by scanning; verify PGP signature."""
    keys = _kv_list_keys("receipt:", env_path=a.env)
    for k in keys:
        raw = _kv_get(k, env_path=a.env)
        if not raw:
            continue
        try:
            j = json.loads(raw)
        except json.JSONDecodeError:
            continue
        rcpt = j.get("receipt") or {}
        if rcpt.get("receipt_id") != a.receipt_id:
            continue
        sig = j.get("signature")
        if not sig:
            print(json.dumps({"found": True, "key": k, "signed": False}))
            return 1
        rj = json.dumps(rcpt, sort_keys=True, separators=(",", ":"))
        ok = verify_signature(rj, sig)
        print(json.dumps({"found": True, "key": k, "signed": True,
                          "verified": ok, "signer": j.get("signer")}, indent=2))
        return 0 if ok else 2
    print(json.dumps({"found": False, "receipt_id": a.receipt_id}))
    return 1


def main():
    ap = argparse.ArgumentParser(description="DISCLOSE-MESH receipt CLI")
    ap.add_argument("--env", default=".env")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("write")
    p.add_argument("token")
    p.add_argument("channel")
    p.add_argument("target")
    p.add_argument("status")
    p.add_argument("--artifact", help="artifact (string/sha256-hex). default empty")
    p.add_argument("--response", help="response excerpt (max 1KB)")
    p.add_argument("--ttl", type=int, default=365 * 24 * 3600)
    p.add_argument("--no-sign", action="store_true")
    p.set_defaults(func=cmd_write)

    p = sub.add_parser("read")
    p.add_argument("token")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_read)

    p = sub.add_parser("count")
    p.set_defaults(func=cmd_count)

    p = sub.add_parser("verify")
    p.add_argument("receipt_id")
    p.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
