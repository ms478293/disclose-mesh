#!/usr/bin/env python3
"""
DISCLOSE-MESH daily witness aggregator.

1. Pull every receipt:* from KV INBOUND (paginated).
2. Build Merkle tree of receipt_id hashes (sha256, lexicographic by id).
3. Compute witness_root = sha256 of root.
4. Sign witness root with PGP.
5. Push witness JSON to R2 (disclose-mesh-reports/witness/<date>.json).
6. Anchor with `ots stamp` (best-effort).
7. Emit Merkle inclusion proofs map (receipt_id -> proof path) so any single
   receipt can be proven against the published root.

Operator can present {receipt + signature + merkle_proof + witness_root} to
prove any specific touch was logged at a specific date.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "cascade"))

from receipt import (  # noqa: E402
    GPG_KEY_DEFAULT,
    _kv_get,
    _kv_list_keys,
    load_env,
)

R2_BUCKET = "disclose-mesh-reports"
WITNESS_PREFIX = "witness"


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def merkle(leaves: List[bytes]) -> Tuple[bytes, Dict[str, List[Tuple[str, str]]]]:
    """Build a Merkle tree.

    Returns (root_bytes, proofs) where proofs maps leaf-hex -> ordered list of
    (sibling_hex, side) tuples (side ∈ {"L","R"}).
    Duplication of last node when odd count (Bitcoin-style).
    """
    if not leaves:
        return b"\x00" * 32, {}

    # leaf-hex -> path of (sibling_hex, side)
    proofs: Dict[str, List[Tuple[str, str]]] = {l.hex(): [] for l in leaves}
    # tracker: position-of-each-leaf-at-current-level keyed by leaf-hex
    positions: Dict[str, int] = {l.hex(): i for i, l in enumerate(leaves)}

    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: List[bytes] = []
        for i in range(0, len(level), 2):
            left, right = level[i], level[i + 1]
            next_level.append(_h(left + right))
        # update proofs: for each tracked leaf, find its current position,
        # record sibling
        for leaf_hex, pos in list(positions.items()):
            sibling_idx = pos ^ 1
            sibling = level[sibling_idx]
            side = "R" if sibling_idx > pos else "L"
            proofs[leaf_hex].append((sibling.hex(), side))
            positions[leaf_hex] = pos // 2
        level = next_level
    return level[0], proofs


def verify_proof(leaf_hex: str, proof: List[Tuple[str, str]], root_hex: str) -> bool:
    cur = bytes.fromhex(leaf_hex)
    for sib_hex, side in proof:
        sib = bytes.fromhex(sib_hex)
        cur = _h(sib + cur) if side == "L" else _h(cur + sib)
    return cur.hex() == root_hex


def collect_receipt_ids(env_path: str = ".env") -> List[Tuple[str, str, dict]]:
    """Return [(key, receipt_id, full_value_json), ...] sorted by receipt_id."""
    keys = _kv_list_keys("receipt:", env_path)
    out = []
    for k in keys:
        raw = _kv_get(k, env_path)
        if not raw:
            continue
        try:
            j = json.loads(raw)
        except json.JSONDecodeError:
            continue
        rid = (j.get("receipt") or {}).get("receipt_id") or j.get("receipt_id")
        if not rid:
            continue
        out.append((k, rid, j))
    out.sort(key=lambda x: x[1])
    return out


def pgp_sign(data: bytes, key_id: str = GPG_KEY_DEFAULT) -> str:
    proc = subprocess.run(
        ["gpg", "--batch", "--yes", "--armor", "--detach-sign",
         "--local-user", key_id, "--output", "-"],
        input=data, capture_output=True, check=True,
    )
    return proc.stdout.decode()


def push_r2(local_path: Path, remote_key: str, env: dict) -> bool:
    """Best-effort R2 push via wrangler."""
    try:
        cmd = ["npx", "wrangler", "r2", "object", "put",
               f"{R2_BUCKET}/{remote_key}", "--file", str(local_path)]
        e = {**os.environ, **env}
        r = subprocess.run(cmd, capture_output=True, env=e,
                           cwd=str(ROOT / "worker"), timeout=120)
        if r.returncode == 0:
            return True
        sys.stderr.write(f"[witness] r2 push stderr: {r.stderr.decode()[:300]}\n")
        return False
    except Exception as e:
        sys.stderr.write(f"[witness] r2 push exception: {e}\n")
        return False


def ots_stamp(path: Path) -> bool:
    try:
        r = subprocess.run(["ots", "stamp", str(path)],
                           capture_output=True, timeout=120)
        if r.returncode == 0:
            return True
        sys.stderr.write(f"[witness] ots stderr: {r.stderr.decode()[:300]}\n")
        return False
    except FileNotFoundError:
        sys.stderr.write("[witness] ots not installed\n")
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description="DISCLOSE-MESH daily witness")
    ap.add_argument("--env", default=".env")
    ap.add_argument("--out-dir", default="reports/witness")
    ap.add_argument("--date", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    ap.add_argument("--no-push", action="store_true")
    ap.add_argument("--no-ots", action="store_true")
    ap.add_argument("--no-sign", action="store_true")
    ap.add_argument("--key", default=GPG_KEY_DEFAULT)
    args = ap.parse_args()

    env_loaded = load_env(args.env)
    print(f"[witness] collecting receipts from KV INBOUND...", flush=True)
    items = collect_receipt_ids(args.env)
    print(f"[witness] {len(items)} receipts found", flush=True)

    if not items:
        print("[witness] no receipts; nothing to anchor")
        return 0

    leaves = [bytes.fromhex(rid) for (_, rid, _) in items]
    root, proofs = merkle(leaves)
    witness_root = hashlib.sha256(root).hexdigest()
    merkle_root = root.hex()

    witness = {
        "version": 1,
        "date": args.date,
        "ts_unix": int(datetime.now(timezone.utc).timestamp()),
        "receipt_count": len(items),
        "merkle_root": merkle_root,
        "witness_root": witness_root,
        "signer": args.key,
        "scheme": "sha256-merkle-bitcoin-style",
        "leaves": [
            {"key": k, "receipt_id": rid} for (k, rid, _) in items
        ],
        "proofs": {
            rid: [{"sibling": s, "side": side} for (s, side) in proofs[rid]]
            for (_, rid, _) in items
        },
    }

    out_dir = ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    wpath = out_dir / f"{args.date}.json"
    wpath.write_text(json.dumps(witness, sort_keys=True, indent=2))
    print(f"[witness] wrote {wpath}", flush=True)
    print(f"[witness] merkle_root  = {merkle_root}")
    print(f"[witness] witness_root = {witness_root}")

    if not args.no_sign:
        try:
            sig = pgp_sign(wpath.read_bytes(), key_id=args.key)
            (out_dir / f"{args.date}.json.asc").write_text(sig)
            print(f"[witness] signed -> {wpath.name}.asc")
        except subprocess.CalledProcessError as e:
            sys.stderr.write(f"[witness] sign failed: {e.stderr.decode()[:300]}\n")

    if not args.no_push:
        ok = push_r2(wpath, f"{WITNESS_PREFIX}/{args.date}.json", env_loaded)
        print(f"[witness] r2 push: {'ok' if ok else 'FAILED'}")
        sigp = out_dir / f"{args.date}.json.asc"
        if sigp.exists():
            push_r2(sigp, f"{WITNESS_PREFIX}/{args.date}.json.asc", env_loaded)

    if not args.no_ots:
        ok = ots_stamp(wpath)
        print(f"[witness] ots stamp: {'ok' if ok else 'FAILED'}")

    # Print witness root last for easy capture in scripts.
    print(f"WITNESS_ROOT={witness_root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
