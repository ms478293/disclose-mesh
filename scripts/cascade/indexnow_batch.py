#!/usr/bin/env python3
"""indexnow_batch.py — submit all target carrier URLs to Bing/Yandex IndexNow.

API allows up to 10,000 URLs per single call. 507k targets = ~51 calls.
Total time: ~5 min. Free, unlimited.
"""
from __future__ import annotations
import json
import os
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
RELAY_DOMAIN = "saviourr.org"


def _env(k):
    v = os.environ.get(k)
    if v: return v
    p = ROOT / ".env"
    if not p.exists(): return None
    for line in p.read_text().splitlines():
        if line.startswith(f"{k}="):
            return line.split("=",1)[1].strip().strip('"').strip("'")
    return None


def slugify(domain: str) -> str:
    s = re.sub(r"[^a-z0-9.-]", "", domain.lower().strip().rstrip("."))
    return s.replace(".", "-")[:50].strip("-") or "tgt"


def submit_batch(host: str, key: str, key_loc: str, url_list: list[str]) -> tuple[bool, str]:
    body = json.dumps({"host": host, "key": key, "keyLocation": key_loc, "urlList": url_list}).encode()
    req = urllib.request.Request("https://api.indexnow.org/indexnow",
        data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return True, f"http_{r.status}"
    except urllib.error.HTTPError as e:
        return e.code in (200, 202), f"http_{e.code}"
    except Exception as e:
        return False, str(e)[:200]


def main():
    if len(sys.argv) < 2:
        print("usage: indexnow_batch.py <targets.jsonl>", file=sys.stderr); sys.exit(2)
    in_path = Path(sys.argv[1])
    key = _env("INDEXNOW_KEY")
    if not key:
        print("ERROR: INDEXNOW_KEY not set", file=sys.stderr); sys.exit(2)
    key_loc = f"https://{RELAY_DOMAIN}/{key}.txt"
    host = RELAY_DOMAIN

    BATCH = 10_000
    urls = []
    n_total = 0
    n_batches_ok = 0
    n_batches_err = 0
    started = time.time()

    def flush(urls):
        nonlocal n_batches_ok, n_batches_err
        if not urls: return
        ok, info = submit_batch(host, key, key_loc, urls)
        if ok: n_batches_ok += 1
        else: n_batches_err += 1
        sys.stdout.write(f"batch {n_batches_ok+n_batches_err}: {len(urls)} urls -> {info}\n")
        sys.stdout.flush()

    for line in open(in_path):
        try: rec = json.loads(line)
        except: continue
        domain = rec.get("domain")
        if not domain: continue
        slug = slugify(domain)
        urls.append(f"https://{slug}-disclose.{RELAY_DOMAIN}/")
        urls.append(f"https://{slug}-disclose.{RELAY_DOMAIN}/.well-known/security.txt")
        n_total += 2
        if len(urls) >= BATCH:
            flush(urls); urls = []
            time.sleep(0.5)  # gentle pacing

    flush(urls)
    elapsed = time.time() - started
    print(f"\nTotal URLs: {n_total}")
    print(f"Batches OK: {n_batches_ok}, ERR: {n_batches_err}")
    print(f"Elapsed: {elapsed:.1f}s")


if __name__ == "__main__":
    main()
