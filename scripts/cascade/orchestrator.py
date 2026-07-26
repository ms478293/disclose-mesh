#!/usr/bin/env python3
"""orchestrator.py — Layer 3/4/8 cascade orchestrator.

Reads master findings JSONL, dispatches each target to the appropriate
per-channel submitter scripts, consolidates receipts, supports resume.

Usage:
  orchestrator.py --findings findings.jsonl [--dry-run|--live]
                  [--only bitsight,coalition] [--resume]
                  [--receipts cascade-receipts/master.jsonl]
                  [--rate 1.0]

Detection logic decides which channels each target visits:
  - All targets: bitsight, securityscorecard, blackkite, vanta, drata,
                 secureframe, bgp_irr, dns_ede, icann
  - Carriers (always fan to all 4):  coalition, atbay, cowbell, resilience
  - EU TLD or eu_touching: dpa_eu
  - US TLD/us_state/us_domiciled:    state_ag_us
  - sector=financial or finance heuristic: cfpb
  - sector=banking or banking heuristic:   obb
"""
from __future__ import annotations
import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEFAULT_RECEIPTS = ROOT / "cascade-receipts" / "master.jsonl"

ALL_CHANNELS = [
    "bitsight", "securityscorecard", "blackkite",
    "coalition", "atbay", "cowbell", "resilience",
    "vanta", "drata", "secureframe",
    "bgp_irr", "dns_ede",
    "dpa_eu", "state_ag_us", "cfpb", "icann", "obb",
]

EU_TLDS = {"eu", "de", "fr", "nl", "es", "it", "pl", "be", "ie", "at",
           "se", "dk", "fi", "pt", "gr", "cz", "hu", "ro", "uk"}
FINANCE_HINTS = ("bank", "credit", "loan", "financial", "capital",
                 "mortgage", "lend", "pay", "wallet")
BANK_HINTS = ("bank", "banking", "openbanking", "psd2", "fintech")


def channels_for(rec: dict) -> list[str]:
    chans = ["bitsight", "securityscorecard", "blackkite",
             "vanta", "drata", "secureframe",
             "bgp_irr", "dns_ede", "icann",
             "coalition", "atbay", "cowbell", "resilience"]
    domain = rec["domain"].lower()
    tld = domain.rsplit(".", 1)[-1]
    if tld in EU_TLDS or rec.get("eu_touching"):
        chans.append("dpa_eu")
    if tld == "us" or rec.get("us_state") or rec.get("us_domiciled"):
        chans.append("state_ag_us")
    if rec.get("sector") == "financial" or any(h in domain for h in FINANCE_HINTS):
        chans.append("cfpb")
    if rec.get("sector") in ("banking", "open_banking") or any(h in domain for h in BANK_HINTS):
        chans.append("obb")
    return chans


def target_key(rec: dict) -> str:
    return hashlib.sha256(
        f"{rec.get('token','')}::{rec.get('domain','')}".encode()
    ).hexdigest()[:16]


def load_resume(receipts_path: Path) -> set[tuple[str, str]]:
    """Return set of (target_key, channel) already processed."""
    done = set()
    if not receipts_path.exists():
        return done
    for line in receipts_path.read_text().splitlines():
        try:
            r = json.loads(line)
            done.add((r.get("_target_key", ""), r.get("channel", "")))
        except Exception:
            continue
    return done


def run_channel(channel: str, recs: list[dict], live: bool, rate: float) -> list[dict]:
    """Pipe recs as JSONL into the channel script; collect its stdout JSONL."""
    script = HERE / f"{channel}.py"
    if not script.exists():
        return [{"channel": channel, "status": "missing_script"}]
    cmd = [sys.executable, str(script), "--rate", str(rate)]
    if live:
        cmd.append("--live")
    inp = "\n".join(json.dumps(r) for r in recs).encode()
    try:
        proc = subprocess.run(cmd, input=inp, capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        return [{"channel": channel, "status": "timeout"}]
    out = []
    for line in proc.stdout.decode("utf-8", "ignore").splitlines():
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    if proc.returncode != 0:
        out.append({"channel": channel, "status": f"exit_{proc.returncode}",
                    "stderr": proc.stderr.decode("utf-8", "ignore")[:300]})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--only", default="", help="Comma-separated channel names")
    ap.add_argument("--receipts", default=str(DEFAULT_RECEIPTS))
    ap.add_argument("--rate", type=float, default=1.0)
    args = ap.parse_args()

    if args.live and args.dry_run:
        sys.exit("--live and --dry-run are mutually exclusive")
    live = bool(args.live)

    only = set(c.strip() for c in args.only.split(",") if c.strip())
    if only:
        bad = only - set(ALL_CHANNELS)
        if bad:
            sys.exit(f"unknown channels: {bad}")

    receipts_path = Path(args.receipts)
    receipts_path.parent.mkdir(parents=True, exist_ok=True)
    done = load_resume(receipts_path) if args.resume else set()

    findings = []
    with open(args.findings) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    # Group findings by channel
    per_channel: dict[str, list[dict]] = {}
    for rec in findings:
        tk = target_key(rec)
        rec["_target_key"] = tk
        for ch in channels_for(rec):
            if only and ch not in only:
                continue
            if (tk, ch) in done:
                continue
            per_channel.setdefault(ch, []).append(rec)

    summary = {"started": datetime.now(timezone.utc).isoformat(),
               "mode": "live" if live else "dry_run",
               "channels": {}}
    with receipts_path.open("a") as logf:
        for ch, recs in per_channel.items():
            results = run_channel(ch, recs, live, args.rate)
            ok = sum(1 for r in results if "status" in r and "ready" in r["status"]
                     or "queued" in r.get("status", ""))
            summary["channels"][ch] = {"targets": len(recs), "results": len(results),
                                        "ok": ok}
            for r in results:
                # tag with target_key for resume
                if "target" in r:
                    for rec in recs:
                        if rec["domain"] == r["target"]:
                            r["_target_key"] = rec["_target_key"]
                            break
                logf.write(json.dumps(r) + "\n")
    summary["ended"] = datetime.now(timezone.utc).isoformat()
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
