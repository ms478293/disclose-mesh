#!/usr/bin/env python3
"""
DISCLOSE-MESH mass-scale token generator + bulk KV loader.

Streams JSONL records {domain, token, challenge} and optionally bulk-uploads
to the Cloudflare KV TARGETS namespace as `tok:<token>` -> {"domain","challenge"}.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path
from typing import Iterable, Iterator, List

import aiohttp

ERR_LOG = "/tmp/mass_token_gen_errors.jsonl"
CF_API = "https://api.cloudflare.com/client/v4"


def load_env(env_path: Path) -> dict:
    env = {}
    if not env_path.exists():
        return env
    for line in env_path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def token_for(secret: bytes, domain: str) -> str:
    d = domain.strip().lower().rstrip(".")
    return hmac.new(secret, d.encode(), hashlib.sha256).hexdigest()[:32]


def challenge_for(token: str) -> str:
    return "disclose-mesh-verify=" + hashlib.sha256(token.encode()).hexdigest()[:24]


def iter_domains(targets_arg: str) -> Iterator[str]:
    f = sys.stdin if targets_arg == "-" else open(targets_arg, "r")
    try:
        for line in f:
            d = line.strip()
            if d and not d.startswith("#"):
                yield d
    finally:
        if f is not sys.stdin:
            f.close()


def gen_records(secret: bytes, domains: Iterable[str], out_path: Path):
    """Stream-write JSONL. Yields each record (dict) too for chaining to upload."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    t0 = time.time()
    last = t0
    with out_path.open("w") as o:
        for d in domains:
            tok = token_for(secret, d)
            ch = challenge_for(tok)
            rec = {"domain": d.strip().lower().rstrip("."), "token": tok, "challenge": ch}
            o.write(json.dumps(rec) + "\n")
            n += 1
            if n % 10000 == 0:
                now = time.time()
                rate = 10000 / max(now - last, 1e-6)
                last = now
                print(f"[gen] {n} records, {rate:.0f}/sec", file=sys.stderr)
            yield rec
    dt = time.time() - t0
    print(f"[gen] done: {n} records in {dt:.2f}s ({n/max(dt,1e-6):.0f}/sec) -> {out_path}",
          file=sys.stderr)


async def fetch_existing_tokens(session: aiohttp.ClientSession, account_id: str,
                                 ns_id: str) -> set:
    """List all tok: keys in the namespace, paginated."""
    keys = set()
    cursor = ""
    url = f"{CF_API}/accounts/{account_id}/storage/kv/namespaces/{ns_id}/keys"
    while True:
        params = {"prefix": "tok:", "limit": "1000"}
        if cursor:
            params["cursor"] = cursor
        async with session.get(url, params=params) as r:
            j = await r.json()
        if not j.get("success"):
            print(f"[resume] list error: {j}", file=sys.stderr)
            break
        for k in j.get("result", []):
            name = k.get("name", "")
            if name.startswith("tok:"):
                keys.add(name[4:])
        cursor = (j.get("result_info") or {}).get("cursor") or ""
        if not cursor:
            break
    return keys


async def upload_batch(session: aiohttp.ClientSession, url: str, batch: List[dict],
                        sem: asyncio.Semaphore, stats: dict):
    async with sem:
        try:
            async with session.put(url, json=batch) as r:
                if r.status >= 300:
                    body = await r.text()
                    raise RuntimeError(f"HTTP {r.status}: {body[:300]}")
                j = await r.json()
                if not j.get("success"):
                    raise RuntimeError(f"CF error: {j.get('errors')}")
            stats["ok_keys"] += len(batch)
        except Exception as e:
            stats["err_batches"] += 1
            stats["err_keys"] += len(batch)
            with open(ERR_LOG, "a") as f:
                for item in batch:
                    f.write(json.dumps({"key": item["key"], "error": str(e)}) + "\n")
        finally:
            stats["done_batches"] += 1


async def upload_records(records_iter, account_id: str, ns_id: str, api_token: str,
                          batch_size: int, parallel: int, ttl_seconds: int,
                          skip_set: set | None) -> dict:
    url = f"{CF_API}/accounts/{account_id}/storage/kv/namespaces/{ns_id}/bulk"
    headers = {"Authorization": f"Bearer {api_token}",
               "Content-Type": "application/json"}
    sem = asyncio.Semaphore(parallel)
    stats = {"ok_keys": 0, "err_keys": 0, "err_batches": 0,
             "done_batches": 0, "total_keys": 0}
    t0 = time.time()
    last = t0
    last_keys = 0
    pending = []
    tasks = []

    timeout = aiohttp.ClientTimeout(total=120)
    conn = aiohttp.TCPConnector(limit=parallel * 2)
    async with aiohttp.ClientSession(headers=headers, timeout=timeout, connector=conn) as session:
        batch = []
        for rec in records_iter:
            if skip_set is not None and rec["token"] in skip_set:
                continue
            value = json.dumps({"domain": rec["domain"], "challenge": rec["challenge"]})
            batch.append({
                "key": f"tok:{rec['token']}",
                "value": value,
                "expiration_ttl": ttl_seconds,
            })
            stats["total_keys"] += 1
            if len(batch) >= batch_size:
                tasks.append(asyncio.create_task(
                    upload_batch(session, url, batch, sem, stats)))
                batch = []
                # keep task list bounded
                if len(tasks) >= parallel * 4:
                    done, pending_set = await asyncio.wait(
                        tasks, return_when=asyncio.FIRST_COMPLETED)
                    tasks = list(pending_set)
                    now = time.time()
                    if now - last >= 2.0:
                        delta = stats["ok_keys"] - last_keys
                        rate = delta / max(now - last, 1e-6)
                        print(f"[upload] {stats['done_batches']} batches, "
                              f"{stats['ok_keys']} keys ok, "
                              f"{rate:.0f} keys/sec, errors={stats['err_keys']}",
                              file=sys.stderr)
                        last = now
                        last_keys = stats["ok_keys"]
        if batch:
            tasks.append(asyncio.create_task(
                upload_batch(session, url, batch, sem, stats)))
        if tasks:
            await asyncio.gather(*tasks)
    stats["elapsed"] = time.time() - t0
    return stats


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--secret-file", default="keys/researcher.secret")
    p.add_argument("--targets", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--upload", action="store_true")
    p.add_argument("--batch-size", type=int, default=5000)
    p.add_argument("--parallel", type=int, default=8)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--ttl-days", type=int, default=90)
    p.add_argument("--resume", action="store_true")
    p.add_argument("--env-file", default=str(Path(__file__).resolve().parent.parent / ".env"))
    args = p.parse_args()

    if args.batch_size > 10000:
        sys.exit("--batch-size max 10000")

    secret = Path(args.secret_file).read_bytes().strip()
    if len(secret) < 32:
        sys.exit("secret must be >=32 bytes")

    out_path = Path(args.out)

    if args.dry_run:
        n = 0
        samples = []
        for d in iter_domains(args.targets):
            tok = token_for(secret, d)
            ch = challenge_for(tok)
            if n < 3:
                samples.append({"domain": d.strip().lower().rstrip("."),
                                "token": tok, "challenge": ch})
            n += 1
        print(json.dumps({"count": n, "samples": samples}, indent=2))
        return

    # Truncate error log
    open(ERR_LOG, "w").close()

    if not args.upload:
        # Just generate JSONL.
        for _ in gen_records(secret, iter_domains(args.targets), out_path):
            pass
        return

    env = load_env(Path(args.env_file))
    account_id = env.get("CLOUDFLARE_ACCOUNT_ID") or os.environ.get("CLOUDFLARE_ACCOUNT_ID")
    api_token = env.get("CLOUDFLARE_API_TOKEN") or os.environ.get("CLOUDFLARE_API_TOKEN")
    ns_id = env.get("KV_TARGETS") or os.environ.get("KV_TARGETS")
    if not (account_id and api_token and ns_id):
        sys.exit("missing CLOUDFLARE_ACCOUNT_ID / CLOUDFLARE_API_TOKEN / KV_TARGETS")

    skip_set: set | None = None
    if args.resume:
        async def _list():
            headers = {"Authorization": f"Bearer {api_token}"}
            timeout = aiohttp.ClientTimeout(total=300)
            async with aiohttp.ClientSession(headers=headers, timeout=timeout) as s:
                return await fetch_existing_tokens(s, account_id, ns_id)
        skip_set = asyncio.run(_list())
        print(f"[resume] {len(skip_set)} existing tok: keys; will skip duplicates",
              file=sys.stderr)

    ttl_seconds = args.ttl_days * 86400
    records = gen_records(secret, iter_domains(args.targets), out_path)
    stats = asyncio.run(upload_records(
        records, account_id, ns_id, api_token,
        args.batch_size, args.parallel, ttl_seconds, skip_set))

    total = stats["total_keys"]
    err_pct = (stats["err_keys"] / total * 100) if total else 0.0
    print(f"[upload] done: {stats['ok_keys']}/{total} keys in "
          f"{stats['elapsed']:.2f}s "
          f"({stats['ok_keys']/max(stats['elapsed'],1e-6):.0f} keys/sec), "
          f"errors={stats['err_keys']} ({err_pct:.2f}%)", file=sys.stderr)
    if total > 0 and err_pct >= 1.0:
        sys.exit(f"error rate {err_pct:.2f}% >= 1%")


if __name__ == "__main__":
    main()
