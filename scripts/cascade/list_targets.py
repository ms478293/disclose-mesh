#!/usr/bin/env python3
"""
DISCLOSE-MESH operator tool: list/query the loaded TARGETS KV tokens.

Reads CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, KV_TARGETS, KV_VERIFIED
from the project .env. State filtering uses prefix layout:
  tok:<token>      -> unverified (target seeded; no proof yet)
  ver:<token>      -> verified
  rel:<token>      -> released
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
from typing import Iterable, List

import aiohttp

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


async def kv_get(session, account_id, ns_id, key) -> str | None:
    url = f"{CF_API}/accounts/{account_id}/storage/kv/namespaces/{ns_id}/values/{key}"
    async with session.get(url) as r:
        if r.status == 404:
            return None
        if r.status >= 300:
            return None
        return await r.text()


async def kv_list_keys(session, account_id, ns_id, prefix: str):
    keys = []
    cursor = ""
    url = f"{CF_API}/accounts/{account_id}/storage/kv/namespaces/{ns_id}/keys"
    while True:
        params = {"prefix": prefix, "limit": "1000"}
        if cursor:
            params["cursor"] = cursor
        async with session.get(url, params=params) as r:
            j = await r.json()
        if not j.get("success"):
            break
        for k in j.get("result", []):
            keys.append(k.get("name"))
        cursor = (j.get("result_info") or {}).get("cursor") or ""
        if not cursor:
            break
    return keys


def make_session(api_token: str) -> aiohttp.ClientSession:
    headers = {"Authorization": f"Bearer {api_token}"}
    timeout = aiohttp.ClientTimeout(total=300)
    return aiohttp.ClientSession(headers=headers, timeout=timeout)


async def cmd_by_domain(env, secret_file: Path, domain: str):
    secret = secret_file.read_bytes().strip()
    tok = token_for(secret, domain)
    async with make_session(env["CLOUDFLARE_API_TOKEN"]) as s:
        val = await kv_get(s, env["CLOUDFLARE_ACCOUNT_ID"], env["KV_TARGETS"], f"tok:{tok}")
    if val is None:
        print(json.dumps({"domain": domain, "token": tok, "found": False}))
        sys.exit(1)
    try:
        data = json.loads(val)
    except Exception:
        data = {"raw": val}
    print(json.dumps({"domain": domain, "token": tok, "found": True, "value": data},
                     indent=2))


async def cmd_count(env):
    async with make_session(env["CLOUDFLARE_API_TOKEN"]) as s:
        keys = await kv_list_keys(s, env["CLOUDFLARE_ACCOUNT_ID"], env["KV_TARGETS"], "tok:")
    print(len(keys))


async def cmd_export(env, fmt: str):
    async with make_session(env["CLOUDFLARE_API_TOKEN"]) as s:
        keys = await kv_list_keys(s, env["CLOUDFLARE_ACCOUNT_ID"], env["KV_TARGETS"], "tok:")
        sem = asyncio.Semaphore(32)

        async def fetch(k):
            async with sem:
                v = await kv_get(s, env["CLOUDFLARE_ACCOUNT_ID"], env["KV_TARGETS"], k)
            return k, v

        results = await asyncio.gather(*(fetch(k) for k in keys))

    rows = []
    for k, v in results:
        token = k[4:] if k.startswith("tok:") else k
        rec = {"token": token, "domain": "", "challenge": ""}
        if v:
            try:
                d = json.loads(v)
                rec["domain"] = d.get("domain", "")
                rec["challenge"] = d.get("challenge", "")
            except Exception:
                pass
        rows.append(rec)

    if fmt == "csv":
        w = csv.DictWriter(sys.stdout, fieldnames=["token", "domain", "challenge"])
        w.writeheader()
        for r in rows:
            w.writerow(r)
    else:
        for r in rows:
            print(json.dumps(r))


async def cmd_state(env, state: str):
    prefix_map = {"unverified": ("tok:", "KV_TARGETS"),
                  "verified": ("ver:", "KV_VERIFIED"),
                  "released": ("rel:", "KV_VERIFIED")}
    if state not in prefix_map:
        sys.exit(f"unknown state: {state}")
    prefix, ns_env = prefix_map[state]
    ns_id = env.get(ns_env)
    if not ns_id:
        sys.exit(f"missing {ns_env} in env")
    async with make_session(env["CLOUDFLARE_API_TOKEN"]) as s:
        keys = await kv_list_keys(s, env["CLOUDFLARE_ACCOUNT_ID"], ns_id, prefix)
    for k in keys:
        print(k)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--by-domain", help="lookup by domain")
    p.add_argument("--count", action="store_true")
    p.add_argument("--export", choices=["csv", "jsonl"])
    p.add_argument("--state", choices=["unverified", "verified", "released"])
    p.add_argument("--secret-file", default="keys/researcher.secret")
    p.add_argument("--env-file",
                   default=str(Path(__file__).resolve().parent.parent.parent / ".env"))
    args = p.parse_args()

    env = load_env(Path(args.env_file))
    for k in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID", "KV_TARGETS"):
        if not env.get(k):
            env[k] = os.environ.get(k, "")
        if not env.get(k):
            sys.exit(f"missing {k}")

    if args.by_domain:
        asyncio.run(cmd_by_domain(env, Path(args.secret_file), args.by_domain))
    elif args.count:
        asyncio.run(cmd_count(env))
    elif args.export:
        asyncio.run(cmd_export(env, args.export))
    elif args.state:
        asyncio.run(cmd_state(env, args.state))
    else:
        sys.exit("specify --by-domain, --count, --export, or --state")


if __name__ == "__main__":
    main()
