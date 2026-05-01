#!/usr/bin/env python3
"""
Single-shot snapshot of operational status: tokens, inbound triage queue,
release log. Pipes JSON to stdout. Useful for cron + alerting.
"""
import json
from pathlib import Path

ROOT = Path.home() / "disclose-mesh"

def jsonl(p):
    p = Path(p)
    if not p.exists(): return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]

tokens = jsonl(ROOT/"manifest"/"tokens.jsonl")
inbound = jsonl(ROOT/"manifest"/"inbound.jsonl")
release = (ROOT/"manifest"/"release.log").read_text().splitlines() if (ROOT/"manifest"/"release.log").exists() else []

print(json.dumps({
    "tokens_total": len(tokens),
    "inbound_total": len(inbound),
    "inbound_release_recommended": sum(1 for r in inbound if r.get("release_recommended")),
    "released_total": len(release),
    "pending_release_candidates": [
        {"token": r["token"][:12]+"…", "from": r.get("from"), "target": r.get("target_domain")}
        for r in inbound if r.get("release_recommended")
    ][:50],
}, indent=2))
