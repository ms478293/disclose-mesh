#!/usr/bin/env python3
"""
DISCLOSE-MESH receipt module.

Per (target, channel) tuple, write a witnessable record to KV INBOUND under
key  receipt:<token>:<channel>:<ts>.  Single-party signed by operator
(security@saviourr.org) — foundation for future PRP tri-sig.

Stdlib + subprocess(gpg) only; no external Python deps.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TTL = 365 * 24 * 3600  # 365 days
GPG_KEY_DEFAULT = "security@saviourr.org"
RESPONSE_EXCERPT_MAX = 1024  # 1 KB


# --------------------------------------------------------------------------- env

def load_env(env_path: str = ".env") -> dict:
    p = Path(env_path)
    if not p.is_absolute():
        p = ROOT / env_path
    out = {}
    if not p.exists():
        return out
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def _cf_creds(env_path: str = ".env") -> tuple[str, str, str]:
    e = {**load_env(env_path), **os.environ}
    tok = e.get("CLOUDFLARE_API_TOKEN") or ""
    acct = e.get("CLOUDFLARE_ACCOUNT_ID") or ""
    kv = e.get("KV_INBOUND") or ""
    if not (tok and acct and kv):
        raise RuntimeError("missing CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID / KV_INBOUND")
    return tok, acct, kv


# --------------------------------------------------------------------------- model

@dataclass
class Receipt:
    token: str
    channel: str
    target_domain: str
    artifact_hash: str
    status: str
    response_excerpt: str = ""
    ts_unix: int = field(default_factory=lambda: int(time.time()))
    receipt_id: str = ""

    def __post_init__(self):
        if self.response_excerpt and len(self.response_excerpt.encode("utf-8")) > RESPONSE_EXCERPT_MAX:
            b = self.response_excerpt.encode("utf-8")[:RESPONSE_EXCERPT_MAX]
            # avoid splitting a multi-byte char
            self.response_excerpt = b.decode("utf-8", errors="ignore")
        if not self.receipt_id:
            self.receipt_id = self._compute_id()

    def _compute_id(self) -> str:
        body = {
            "token": self.token,
            "channel": self.channel,
            "target_domain": self.target_domain,
            "artifact_hash": self.artifact_hash,
            "status": self.status,
            "response_excerpt": self.response_excerpt,
            "ts_unix": self.ts_unix,
        }
        return hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    def kv_key(self) -> str:
        return f"receipt:{self.token}:{self.channel}:{self.ts_unix}"

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, d: dict) -> "Receipt":
        return cls(
            token=d["token"],
            channel=d["channel"],
            target_domain=d["target_domain"],
            artifact_hash=d["artifact_hash"],
            status=d["status"],
            response_excerpt=d.get("response_excerpt", ""),
            ts_unix=int(d["ts_unix"]),
            receipt_id=d.get("receipt_id", ""),
        )


# --------------------------------------------------------------------------- PGP

def sign_receipt(receipt: Receipt, gpg_key_id: str = GPG_KEY_DEFAULT) -> str:
    """Return ASCII-armored detached PGP signature of canonical receipt JSON."""
    data = receipt.to_json().encode()
    proc = subprocess.run(
        ["gpg", "--batch", "--yes", "--armor", "--detach-sign",
         "--local-user", gpg_key_id, "--output", "-"],
        input=data,
        check=True,
        capture_output=True,
    )
    return proc.stdout.decode()


def verify_signature(receipt_json: str, signature: str) -> bool:
    """Verify a detached PGP signature against the receipt JSON."""
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".sig", delete=False) as sf:
        sf.write(signature)
        sig_path = sf.name
    try:
        proc = subprocess.run(
            ["gpg", "--batch", "--verify", sig_path, "-"],
            input=receipt_json.encode(),
            capture_output=True,
        )
        return proc.returncode == 0
    finally:
        try: os.unlink(sig_path)
        except OSError: pass


# --------------------------------------------------------------------------- KV I/O

def _cf_api(method: str, path: str, body: Optional[bytes] = None,
            content_type: str = "application/json",
            env_path: str = ".env") -> dict:
    tok, acct, _ = _cf_creds(env_path)
    url = f"https://api.cloudflare.com/client/v4/accounts/{acct}{path}"
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Authorization", f"Bearer {tok}")
    req.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return {"success": False, "errors": [{"message": e.read().decode()[:400]}]}


def write_receipt(receipt: Receipt, env_path: str = ".env",
                  ttl: int = DEFAULT_TTL,
                  sign: bool = True,
                  gpg_key_id: str = GPG_KEY_DEFAULT) -> dict:
    """POST a single receipt to KV INBOUND under receipt:<token>:<channel>:<ts>."""
    tok, acct, kv = _cf_creds(env_path)
    body = {"receipt": receipt.to_dict()}
    if sign:
        try:
            body["signature"] = sign_receipt(receipt, gpg_key_id)
            body["signer"] = gpg_key_id
        except Exception as e:
            body["signature_error"] = str(e)
    value = json.dumps(body, sort_keys=True, separators=(",", ":"))
    url = (f"https://api.cloudflare.com/client/v4/accounts/{acct}"
           f"/storage/kv/namespaces/{kv}/values/{receipt.kv_key()}"
           f"?expiration_ttl={ttl}")
    req = urllib.request.Request(url, data=value.encode(), method="PUT")
    req.add_header("Authorization", f"Bearer {tok}")
    req.add_header("Content-Type", "text/plain")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            j = json.loads(r.read().decode())
            j["key"] = receipt.kv_key()
            return j
    except urllib.error.HTTPError as e:
        return {"success": False, "errors": [{"message": e.read().decode()[:400]}],
                "key": receipt.kv_key()}


def bulk_write_receipts(receipts: List[Receipt], env_path: str = ".env",
                        ttl: int = DEFAULT_TTL,
                        sign: bool = True,
                        gpg_key_id: str = GPG_KEY_DEFAULT,
                        chunk: int = 1000) -> dict:
    """Use Cloudflare KV bulk PUT (max 10000 keys per request, we cap at 1000)."""
    tok, acct, kv = _cf_creds(env_path)
    items = []
    for r in receipts:
        body = {"receipt": r.to_dict()}
        if sign:
            try:
                body["signature"] = sign_receipt(r, gpg_key_id)
                body["signer"] = gpg_key_id
            except Exception as e:
                body["signature_error"] = str(e)
        items.append({
            "key": r.kv_key(),
            "value": json.dumps(body, sort_keys=True, separators=(",", ":")),
            "expiration_ttl": ttl,
        })
    successes = 0
    last = {}
    for i in range(0, len(items), chunk):
        batch = items[i:i + chunk]
        url = (f"https://api.cloudflare.com/client/v4/accounts/{acct}"
               f"/storage/kv/namespaces/{kv}/bulk")
        req = urllib.request.Request(url, data=json.dumps(batch).encode(),
                                     method="PUT")
        req.add_header("Authorization", f"Bearer {tok}")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                last = json.loads(r.read().decode())
                if last.get("success"):
                    successes += len(batch)
        except urllib.error.HTTPError as e:
            last = {"success": False, "errors": [{"message": e.read().decode()[:400]}]}
    return {"success": successes == len(items), "written": successes,
            "total": len(items), "last": last}


def _kv_list_keys(prefix: str, env_path: str = ".env") -> List[str]:
    tok, acct, kv = _cf_creds(env_path)
    keys: List[str] = []
    cursor = ""
    while True:
        q = f"?prefix={urllib.parse.quote(prefix)}&limit=1000"
        if cursor:
            q += f"&cursor={urllib.parse.quote(cursor)}"
        url = (f"https://api.cloudflare.com/client/v4/accounts/{acct}"
               f"/storage/kv/namespaces/{kv}/keys{q}")
        req = urllib.request.Request(url, method="GET")
        req.add_header("Authorization", f"Bearer {tok}")
        with urllib.request.urlopen(req, timeout=30) as r:
            j = json.loads(r.read().decode())
        for k in j.get("result", []):
            keys.append(k["name"])
        info = j.get("result_info") or {}
        cursor = info.get("cursor") or ""
        if not cursor:
            break
    return keys


def _kv_get(key: str, env_path: str = ".env") -> Optional[str]:
    tok, acct, kv = _cf_creds(env_path)
    url = (f"https://api.cloudflare.com/client/v4/accounts/{acct}"
           f"/storage/kv/namespaces/{kv}/values/{urllib.parse.quote(key)}")
    req = urllib.request.Request(url, method="GET")
    req.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def _kv_delete_bulk(keys: Iterable[str], env_path: str = ".env") -> dict:
    tok, acct, kv = _cf_creds(env_path)
    url = (f"https://api.cloudflare.com/client/v4/accounts/{acct}"
           f"/storage/kv/namespaces/{kv}/bulk/delete")
    req = urllib.request.Request(url, data=json.dumps(list(keys)).encode(),
                                 method="POST")
    req.add_header("Authorization", f"Bearer {tok}")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def read_receipts(token: str, env_path: str = ".env") -> List[Receipt]:
    """Read all receipt:<token>:* records and return Receipt objects sorted by ts."""
    keys = _kv_list_keys(f"receipt:{token}:", env_path)
    out: List[Receipt] = []
    for k in keys:
        raw = _kv_get(k, env_path)
        if not raw:
            continue
        try:
            j = json.loads(raw)
        except json.JSONDecodeError:
            continue
        body = j.get("receipt") or j
        try:
            out.append(Receipt.from_dict(body))
        except (KeyError, TypeError):
            continue
    out.sort(key=lambda r: r.ts_unix)
    return out


def read_signature(token: str, channel: str, ts: int,
                   env_path: str = ".env") -> Optional[str]:
    raw = _kv_get(f"receipt:{token}:{channel}:{ts}", env_path)
    if not raw:
        return None
    try:
        return (json.loads(raw)).get("signature")
    except json.JSONDecodeError:
        return None


# --------------------------------------------------------------------------- helpers

def artifact_sha256(payload) -> str:
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if isinstance(payload, str):
        payload = payload.encode()
    return hashlib.sha256(payload).hexdigest()


def make_receipt(token: str, channel: str, target_domain: str,
                 artifact, status: str, response_excerpt: str = "") -> Receipt:
    """Convenience constructor: hashes artifact, truncates excerpt."""
    if isinstance(artifact, str) and len(artifact) == 64 and all(c in "0123456789abcdef" for c in artifact):
        h = artifact
    else:
        h = artifact_sha256(artifact)
    return Receipt(token=token, channel=channel, target_domain=target_domain,
                   artifact_hash=h, status=status, response_excerpt=response_excerpt)


if __name__ == "__main__":
    # smoke
    r = Receipt(token="t", channel="c", target_domain="d",
                artifact_hash="0"*64, status="ok")
    print(r.to_json())
    print("id:", r.receipt_id)
