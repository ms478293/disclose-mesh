#!/usr/bin/env python3
"""
DISCLOSE-MESH server-log injector.

Goal: cause the per-target token URL (https://saviourr.org/r/<token>) to
appear in the target's web access logs, via a single benign HTTP request
per target. Two reach mechanisms in one shot:

  1. UA-embedded:   User-Agent: DISCLOSE-MESH-Notifier/1.0 (https://saviourr.org/r/<token>)
  2. Referer:       Referer: https://saviourr.org/r/<token>   (--include-referer)

No attack surface: HEAD by default, no redirects followed, low rate, per-host
cooldown. Ops/SOC reading their daily access-log review will see the URL
and can resolve the token to retrieve the finding.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Optional

try:
    import aiohttp
except ImportError:
    sys.exit("aiohttp required: pip install aiohttp")


def now_ts() -> float:
    return time.time()


class RateLimiter:
    """Token-bucket-ish global rate cap (req/sec)."""

    def __init__(self, rate: float):
        self.rate = max(0.001, float(rate))
        self.interval = 1.0 / self.rate
        self._lock = asyncio.Lock()
        self._next_slot = time.monotonic()

    async def acquire(self):
        async with self._lock:
            now = time.monotonic()
            if self._next_slot < now:
                self._next_slot = now
            wait = self._next_slot - now
            self._next_slot += self.interval
        if wait > 0:
            await asyncio.sleep(wait)


async def inject_one(
    session: aiohttp.ClientSession,
    record: dict,
    *,
    method: str,
    schemes: list[str],
    timeout: float,
    ua_template: str,
    include_referer: bool,
) -> dict:
    domain = record["domain"]
    token = record["token"]
    token_url = f"https://saviourr.org/r/{token}"
    ua = ua_template.format(token=token)
    headers = {"User-Agent": ua, "Accept": "*/*"}
    if include_referer:
        headers["Referer"] = token_url

    last_err = None
    started = time.monotonic()
    for scheme in schemes:
        url = f"{scheme}://{domain}/"
        t0 = time.monotonic()
        try:
            async with session.request(
                method.upper(),
                url,
                headers=headers,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as resp:
                latency_ms = int((time.monotonic() - t0) * 1000)
                server = resp.headers.get("Server", "")
                status = resp.status
                # backoff handling on 429/503 - one polite retry
                if status in (429, 503):
                    await asyncio.sleep(2.0)
                return {
                    "domain": domain,
                    "token": token,
                    "url": url,
                    "method": method.upper(),
                    "status": status,
                    "server": server,
                    "ua": ua,
                    "referer": token_url if include_referer else None,
                    "latency_ms": latency_ms,
                    "ts": now_ts(),
                    "ok": True,
                }
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as e:
            last_err = f"{type(e).__name__}: {e}"
            continue

    return {
        "domain": domain,
        "token": token,
        "url": None,
        "method": method.upper(),
        "status": 0,
        "server": "",
        "ua": ua,
        "referer": token_url if include_referer else None,
        "latency_ms": int((time.monotonic() - started) * 1000),
        "ts": now_ts(),
        "ok": False,
        "error": last_err,
    }


async def run(args, records: list[dict]):
    schemes = {
        "http": ["http"],
        "https": ["https"],
        "both": ["https", "http"],
    }[args.scheme]

    limiter = RateLimiter(args.rate)
    last_hit: dict[str, float] = {}
    last_hit_lock = asyncio.Lock()

    out_path = Path(args.out_receipts)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    total = len(records)
    successful = 0
    errors = 0
    done = 0
    start_time = time.monotonic()
    progress_lock = asyncio.Lock()
    write_lock = asyncio.Lock()

    sem = asyncio.Semaphore(min(64, max(8, int(args.rate))))

    connector = aiohttp.TCPConnector(limit=64, ssl=False)
    fout = out_path.open("w")
    try:
      async with aiohttp.ClientSession(connector=connector) as session:

        async def worker(rec: dict):
            nonlocal successful, errors, done
            domain = rec["domain"]
            # per-host cooldown
            async with last_hit_lock:
                last = last_hit.get(domain, 0.0)
                wait = (last + args.per_host_delay) - time.monotonic()
                if wait > 0:
                    pass  # release lock before sleep
            if wait > 0:
                await asyncio.sleep(wait)
            async with last_hit_lock:
                last_hit[domain] = time.monotonic()

            await limiter.acquire()
            async with sem:
                receipt = await inject_one(
                    session,
                    rec,
                    method=args.method,
                    schemes=schemes,
                    timeout=args.timeout,
                    ua_template=args.user_agent_template,
                    include_referer=args.include_referer,
                )

            async with write_lock:
                fout.write(json.dumps(receipt) + "\n")
                fout.flush()

            async with progress_lock:
                done += 1
                if receipt["ok"] and 200 <= receipt["status"] < 600:
                    successful += 1
                else:
                    errors += 1
                if done % 1000 == 0 or done == total:
                    elapsed = max(0.001, time.monotonic() - start_time)
                    rate = done / elapsed
                    print(
                        f"[inject] {done}/{total}, {successful} successful, "
                        f"{errors} errors, rate={rate:.1f} req/s",
                        flush=True,
                    )

        await asyncio.gather(*(worker(r) for r in records))
    finally:
        fout.close()

    elapsed = time.monotonic() - start_time
    print(
        f"[inject] DONE {done}/{total}, {successful} successful, {errors} errors, "
        f"elapsed={elapsed:.1f}s -> {out_path}"
    )


def load_tokens(path: str) -> list[dict]:
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            if "domain" in r and "token" in r:
                out.append(r)
    return out


def main():
    p = argparse.ArgumentParser(description="DISCLOSE-MESH server-log injector")
    p.add_argument("--tokens", required=True, help="JSONL from mass_token_gen.py")
    p.add_argument("--out-receipts", required=True, help="output receipts JSONL")
    p.add_argument("--rate", type=float, default=50.0, help="global req/s cap (default 50)")
    p.add_argument("--per-host-delay", type=float, default=60.0,
                   help="min seconds between requests to same host (default 60)")
    p.add_argument(
        "--user-agent-template",
        default="DISCLOSE-MESH-Notifier/1.0 (https://saviourr.org/r/{token})",
    )
    p.add_argument("--include-referer", action="store_true",
                   help="also send Referer: https://saviourr.org/r/<token>")
    p.add_argument("--scheme", choices=["http", "https", "both"], default="both")
    p.add_argument("--method", choices=["head", "get"], default="head")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--max-redirects", type=int, default=0,
                   help="must be 0 - we never follow redirects")
    p.add_argument("--dry-run", action="store_true",
                   help="print first 5 simulated requests, no network")
    args = p.parse_args()

    if args.max_redirects != 0:
        sys.exit("--max-redirects must be 0 (logs must show OUR request)")

    records = load_tokens(args.tokens)
    if not records:
        sys.exit(f"no records in {args.tokens}")

    if args.dry_run:
        print(f"[dry-run] {len(records)} targets loaded; first 5 simulated:")
        schemes = {"http": ["http"], "https": ["https"], "both": ["https", "http"]}[args.scheme]
        for rec in records[:5]:
            ua = args.user_agent_template.format(token=rec["token"])
            url = f"{schemes[0]}://{rec['domain']}/"
            print(f"  {args.method.upper()} {url}")
            print(f"    User-Agent: {ua}")
            if args.include_referer:
                print(f"    Referer: https://saviourr.org/r/{rec['token']}")
        return

    asyncio.run(run(args, records))


if __name__ == "__main__":
    main()
