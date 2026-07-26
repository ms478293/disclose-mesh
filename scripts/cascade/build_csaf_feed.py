#!/usr/bin/env python3
"""
build_csaf_feed.py — Assemble master CSAF 2.1 ROLIE feed at
/.well-known/csaf/feeds/all.json from advisories/<msk-id>/csaf.json,
plus the CSAF Trusted Provider files (provider-metadata.json), and
push them to Cloudflare KV (TARGETS) under keys consumed by the Worker:

    asset:/.well-known/csaf/provider-metadata.json
    asset:/.well-known/csaf/feeds/all.json
    asset:/.well-known/csaf/advisories/<msk-id>.json

The Worker (worker/src/index.ts) serves /.well-known/csaf/* from these
keys verbatim.

Usage:
    python build_csaf_feed.py --advisories-dir advisories \
        [--push] [--dry-run]

Requires `wrangler` (authenticated) for --push.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV = {}
ENV_FILE = ROOT / ".env"
if ENV_FILE.exists():
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        ENV[k] = v

SITE_BASE = ENV.get("SITE_BASE", "https://saviourr.org")
RESEARCHER_DOMAIN = ENV.get("RESEARCHER_DOMAIN", "saviourr.org")
PGP_FPR = "E99E899CCBE3B8EE37631D3354DE70513B5ADA07"
PUBLISHER_NAME = "MSK Security Research"


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_provider_metadata() -> dict:
    return {
        "$schema": "https://docs.oasis-open.org/csaf/csaf/v2.0/provider_json_schema.json",
        "canonical_url": f"{SITE_BASE}/.well-known/csaf/provider-metadata.json",
        "last_updated": now_iso(),
        "list_on_CSAF_aggregators": True,
        "metadata_version": "2.1",
        "mirror_on_CSAF_aggregators": True,
        "publisher": {
            "category": "user",
            "name": PUBLISHER_NAME,
            "namespace": SITE_BASE,
            "contact_details": f"{SITE_BASE}/.well-known/security.txt",
        },
        "role": "csaf_publisher",
        "distributions": [
            {
                "rolie": {
                    "feeds": [
                        {
                            "summary": "DISCLOSE-MESH coordinated disclosures",
                            "tlp_label": "WHITE",
                            "url": f"{SITE_BASE}/.well-known/csaf/feeds/all.json",
                        }
                    ]
                }
            }
        ],
        "public_openpgp_keys": [
            {
                "fingerprint": PGP_FPR,
                "url": f"{SITE_BASE}/.well-known/openpgpkey/researcher.asc",
            }
        ],
    }


def build_rolie_feed(entries: list[dict]) -> dict:
    return {
        "feed": {
            "id": f"{SITE_BASE}/.well-known/csaf/feeds/all.json",
            "title": "DISCLOSE-MESH ROLIE feed",
            "link": [
                {"rel": "self", "href": f"{SITE_BASE}/.well-known/csaf/feeds/all.json"}
            ],
            "category": [
                {"scheme": "urn:ietf:params:rolie:category:information-type", "term": "csaf"}
            ],
            "updated": now_iso(),
            "entry": entries,
        }
    }


def csaf_to_entry(csaf: dict) -> dict:
    aid = csaf["document"]["tracking"]["id"]
    updated = csaf["document"]["tracking"]["current_release_date"]
    pub = csaf["document"]["tracking"]["initial_release_date"]
    title = csaf["document"]["title"]
    href = f"{SITE_BASE}/.well-known/csaf/advisories/{aid}.json"
    return {
        "id": href,
        "title": title,
        "published": pub,
        "updated": updated,
        "link": [{"rel": "self", "href": href}],
        "summary": {"content": title},
        "content": {"type": "application/json", "src": href},
        "format": {
            "schema": "https://docs.oasis-open.org/csaf/csaf/v2.1/csaf-v2.1.json",
            "version": "2.1",
        },
    }


def kv_put(namespace_id: str, key: str, value: str, account_id: str, api_token: str) -> None:
    """PUT a single KV key via Cloudflare API (no wrangler dependency)."""
    import urllib.request

    url = (
        f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
        f"/storage/kv/namespaces/{namespace_id}/values/{urllib.parse.quote(key, safe='')}"
    )
    req = urllib.request.Request(
        url, data=value.encode("utf-8"), method="PUT",
        headers={
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "text/plain",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read().decode("utf-8", "replace")
        if r.status >= 300:
            raise RuntimeError(f"KV PUT failed [{r.status}] {key}: {body}")


def main() -> int:
    import urllib.parse  # noqa: F401  (used inside kv_put)

    ap = argparse.ArgumentParser()
    ap.add_argument("--advisories-dir", default=str(ROOT / "advisories"))
    ap.add_argument("--push", action="store_true", help="Push to Cloudflare KV")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--out-dir", default=str(ROOT / "dist" / "csaf"))
    args = ap.parse_args()

    adv_dir = Path(args.advisories_dir)
    if not adv_dir.is_dir():
        raise SystemExit(f"advisories dir missing: {adv_dir}")

    entries: list[dict] = []
    advisory_blobs: dict[str, str] = {}
    for p in sorted(adv_dir.iterdir()):
        cf = p / "csaf.json"
        if not cf.is_file():
            continue
        csaf = json.loads(cf.read_text())
        entries.append(csaf_to_entry(csaf))
        aid = csaf["document"]["tracking"]["id"]
        advisory_blobs[aid] = json.dumps(csaf, indent=2)

    feed = build_rolie_feed(entries)
    provider = build_provider_metadata()

    out_dir = Path(args.out_dir)
    (out_dir / "feeds").mkdir(parents=True, exist_ok=True)
    (out_dir / "advisories").mkdir(parents=True, exist_ok=True)
    feed_path = out_dir / "feeds" / "all.json"
    pm_path = out_dir / "provider-metadata.json"
    feed_path.write_text(json.dumps(feed, indent=2))
    pm_path.write_text(json.dumps(provider, indent=2))
    for aid, blob in advisory_blobs.items():
        (out_dir / "advisories" / f"{aid}.json").write_text(blob)

    print(f"[+] feed: {feed_path}  ({len(entries)} entries)")
    print(f"[+] provider-metadata: {pm_path}")
    print(f"[+] advisories: {len(advisory_blobs)} files in {out_dir/'advisories'}")

    # Validation: minimal CSAF 2.1 shape checks
    assert feed["feed"]["entry"] == entries
    for aid, blob in advisory_blobs.items():
        d = json.loads(blob)
        assert d["document"]["csaf_version"] == "2.1"
        assert d["document"]["category"] == "csaf_security_advisory"
        assert d["document"]["distribution"]["tlp"]["label"] == "WHITE"

    if args.dry_run or not args.push:
        print("[i] dry-run: not pushing to KV")
        return 0

    api_token = ENV.get("CLOUDFLARE_API_TOKEN") or os.environ.get("CLOUDFLARE_API_TOKEN")
    account_id = ENV.get("CLOUDFLARE_ACCOUNT_ID") or os.environ.get("CLOUDFLARE_ACCOUNT_ID")
    kv_targets = ENV.get("KV_TARGETS") or os.environ.get("KV_TARGETS")
    if not (api_token and account_id and kv_targets):
        raise SystemExit("missing CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID / KV_TARGETS")

    kv_put(kv_targets, "asset:/.well-known/csaf/provider-metadata.json",
           json.dumps(provider, indent=2), account_id, api_token)
    kv_put(kv_targets, "asset:/.well-known/csaf/feeds/all.json",
           json.dumps(feed, indent=2), account_id, api_token)
    for aid, blob in advisory_blobs.items():
        kv_put(kv_targets, f"asset:/.well-known/csaf/advisories/{aid}.json",
               blob, account_id, api_token)
    print(f"[+] pushed {2 + len(advisory_blobs)} keys to KV {kv_targets}")

    # Write a receipt per pushed advisory (csaf-feed channel).
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from receipt import make_receipt, bulk_write_receipts  # type: ignore
        rcpts = []
        for aid, blob in advisory_blobs.items():
            d = json.loads(blob)
            domain = ""
            try:
                domain = (d["product_tree"]["branches"][0]["branches"][0]
                           ["product"]["product_id"])
            except Exception:
                pass
            rcpts.append(make_receipt(
                token=aid,
                channel="csaf-feed",
                target_domain=domain or aid,
                artifact=blob,
                status="published",
                response_excerpt=f"feed=/.well-known/csaf/advisories/{aid}.json",
            ))
        if rcpts:
            res = bulk_write_receipts(rcpts)
            print(f"[+] receipts: {res['written']}/{res['total']} success={res['success']}")
    except Exception as e:
        sys.stderr.write(f"[receipt] csaf write failed: {e}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
