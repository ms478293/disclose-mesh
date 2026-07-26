#!/usr/bin/env python3
"""
DISCLOSE-MESH AWS SES sender with BYO DKIM (selector dm-mta).

Bring-your-own-credentials: reads AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY /
AWS_REGION / SES_FROM_DOMAIN / SES_CONFIGURATION_SET from /Users/mkt/disclose-mesh/.env.
The moment those are populated, this script activates.

Pre-DKIM-signs the message with keys/dkim.key (PKCS#8) using selector dm-mta,
then submits via SES SendRawEmail (which preserves our DKIM-Signature header
verbatim — no SES managed DKIM CNAMEs needed).

Usage:
  ses_send.py --to addr --subject S --body-file F           # one-shot
  ses_send.py --batch emails.txt --subject S --body-file F  # bulk, --rate N
  ses_send.py --dry-run ...                                 # no network

stdlib + cryptography (already pulled in by other repo scripts). No boto3
required: SES SendRawEmail is called via raw HTTPS with SigV4 so the script
runs anywhere Python runs.

On bounce/reject the result line is:
   {"to": ..., "messageId": null, "status": "bounce", "error": "..."}
Caller (mass_mail_blast.py) is responsible for KV write of bounce records.
"""
from __future__ import annotations
import argparse
import base64
import datetime as _dt
import email.utils
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
ENV_PATH = ROOT / ".env"
DKIM_KEY = ROOT / "keys" / "dkim.key"
DKIM_SELECTOR = "dm-mta"


# ---------------- env --------------------------------------------------------

def load_env(path: Path = ENV_PATH) -> dict:
    env = {}
    if not path.exists():
        return env
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
    return env


# ---------------- DKIM signing ----------------------------------------------

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _canonicalize_headers_relaxed(headers: list[tuple[str, str]]) -> str:
    """Relaxed header canonicalization per RFC 6376 §3.4.2."""
    out = []
    for name, value in headers:
        n = name.lower().strip()
        v = re.sub(r"\s+", " ", value).strip()
        out.append(f"{n}:{v}\r\n")
    return "".join(out)


def _canonicalize_body_relaxed(body: bytes) -> bytes:
    """Relaxed body canonicalization per RFC 6376 §3.4.4."""
    body = body.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    # collapse internal WSP runs to single space, strip trailing WSP per line
    lines = body.split(b"\r\n")
    lines = [re.sub(rb"[ \t]+", b" ", ln).rstrip(b" \t") for ln in lines]
    out = b"\r\n".join(lines)
    # strip trailing empty lines, then add single CRLF
    out = out.rstrip(b"\r\n")
    if out:
        out += b"\r\n"
    return out


def dkim_sign(message: bytes, domain: str,
              selector: str = DKIM_SELECTOR,
              key_path: Path = DKIM_KEY) -> bytes:
    """Return the message with a DKIM-Signature header prepended."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        sys.stderr.write("[ses_send] cryptography not installed; "
                         "DKIM signing skipped (dry-run only)\n")
        return message

    if not key_path.exists():
        sys.stderr.write(f"[ses_send] DKIM key {key_path} missing; skipping sign\n")
        return message

    raw = key_path.read_bytes()
    priv = serialization.load_pem_private_key(raw, password=None)

    # split headers/body
    if b"\r\n\r\n" in message:
        head_blob, body = message.split(b"\r\n\r\n", 1)
    elif b"\n\n" in message:
        h, b = message.split(b"\n\n", 1)
        head_blob = h.replace(b"\n", b"\r\n")
        body = b.replace(b"\n", b"\r\n")
    else:
        head_blob, body = message, b""

    # parse headers
    headers: list[tuple[str, str]] = []
    cur_name = None
    cur_val: list[str] = []
    for line in head_blob.decode("utf-8", errors="replace").splitlines():
        if line[:1] in (" ", "\t") and cur_name is not None:
            cur_val.append(line)
        else:
            if cur_name is not None:
                headers.append((cur_name, "\n".join(cur_val)))
            if ":" in line:
                cn, cv = line.split(":", 1)
                cur_name, cur_val = cn, [cv.lstrip()]
    if cur_name is not None:
        headers.append((cur_name, "\n".join(cur_val)))

    signed_headers = ["From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type"]
    use: list[tuple[str, str]] = []
    h_field = []
    for want in signed_headers:
        for n, v in headers:
            if n.lower() == want.lower():
                use.append((n, v))
                h_field.append(n)
                break

    body_canon = _canonicalize_body_relaxed(body)
    bh = _b64(hashlib.sha256(body_canon).digest())

    dkim_hdr_value = (
        f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; "
        f"t={int(time.time())}; "
        f"h={':'.join(h_field)}; "
        f"bh={bh}; b="
    )
    canon = _canonicalize_headers_relaxed(use)
    canon += f"dkim-signature:{dkim_hdr_value}"
    sig = priv.sign(canon.encode(), padding.PKCS1v15(), hashes.SHA256())
    full_dkim = f"DKIM-Signature: {dkim_hdr_value}{_b64(sig)}\r\n"

    # normalize message line endings to CRLF
    norm = message.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return full_dkim.encode() + norm


# ---------------- RFC 5322 builder ------------------------------------------

def build_message(*, from_addr: str, to_addr: str, subject: str, body: str,
                  msg_id: Optional[str] = None) -> bytes:
    domain = from_addr.split("@", 1)[1]
    msg_id = msg_id or f"<{uuid.uuid4()}@{domain}>"
    date = email.utils.formatdate(localtime=False, usegmt=True)
    headers = [
        f"From: {from_addr}",
        f"To: {to_addr}",
        f"Subject: {subject}",
        f"Date: {date}",
        f"Message-ID: {msg_id}",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: 8bit",
        "X-DISCLOSE-MESH: v1",
    ]
    return ("\r\n".join(headers) + "\r\n\r\n" + body).encode("utf-8")


# ---------------- SES SigV4 SendRawEmail ------------------------------------

def _sigv4_sign(method: str, host: str, region: str, service: str,
                payload: bytes, access_key: str, secret_key: str,
                content_type: str = "application/x-www-form-urlencoded") -> dict:
    t = _dt.datetime.utcnow()
    amz_date = t.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = t.strftime("%Y%m%d")

    canonical_uri = "/"
    canonical_querystring = ""
    payload_hash = hashlib.sha256(payload).hexdigest()
    canonical_headers = (
        f"content-type:{content_type}\n"
        f"host:{host}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "content-type;host;x-amz-date"
    canonical_request = (
        f"{method}\n{canonical_uri}\n{canonical_querystring}\n"
        f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = (
        f"{algorithm}\n{amz_date}\n{credential_scope}\n"
        f"{hashlib.sha256(canonical_request.encode()).hexdigest()}"
    )

    def _hmac(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
    k_date = _hmac(("AWS4" + secret_key).encode(), date_stamp)
    k_region = hmac.new(k_date, region.encode(), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode(), hashlib.sha256).digest()
    k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
    signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()

    auth = (
        f"{algorithm} Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "Content-Type": content_type,
        "Host": host,
        "X-Amz-Date": amz_date,
        "Authorization": auth,
    }


def ses_send_raw(raw_message: bytes, source: str, destination: str,
                 region: str, access_key: str, secret_key: str,
                 configuration_set: str = "") -> Tuple[bool, str, Optional[str]]:
    host = f"email.{region}.amazonaws.com"
    params = {
        "Action": "SendRawEmail",
        "Version": "2010-12-01",
        "Source": source,
        "Destinations.member.1": destination,
        "RawMessage.Data": base64.b64encode(raw_message).decode(),
    }
    if configuration_set:
        params["ConfigurationSetName"] = configuration_set
    payload = urllib.parse.urlencode(params).encode()

    headers = _sigv4_sign("POST", host, region, "ses", payload, access_key, secret_key)
    req = urllib.request.Request(f"https://{host}/", data=payload, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode()
            m = re.search(r"<MessageId>([^<]+)</MessageId>", body)
            return True, "sent", (m.group(1) if m else None)
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        return False, body[:500], None
    except Exception as e:
        return False, str(e)[:500], None


# ---------------- CLI -------------------------------------------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--to")
    ap.add_argument("--batch", help="file of newline-separated recipient emails")
    ap.add_argument("--subject", required=True)
    ap.add_argument("--body")
    ap.add_argument("--body-file")
    ap.add_argument("--from-addr")
    ap.add_argument("--rate", type=float, default=14.0, help="messages per second")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    env = load_env()
    region = env.get("AWS_REGION", "us-east-1")
    access_key = env.get("AWS_ACCESS_KEY_ID", "")
    secret_key = env.get("AWS_SECRET_ACCESS_KEY", "")
    from_domain = env.get("SES_FROM_DOMAIN", env.get("RESEARCHER_DOMAIN", "saviourr.org"))
    config_set = env.get("SES_CONFIGURATION_SET", "")
    from_addr = args.from_addr or env.get("FROM_ADDR", f"security@{from_domain}")

    if args.body_file:
        body = Path(args.body_file).read_text()
    elif args.body:
        body = args.body
    else:
        body = sys.stdin.read()

    recipients: list[str] = []
    if args.to:
        recipients.append(args.to)
    if args.batch:
        for ln in Path(args.batch).read_text().splitlines():
            ln = ln.strip()
            if ln and "@" in ln:
                recipients.append(ln)
    if not recipients:
        sys.stderr.write("no recipients\n")
        sys.exit(2)

    have_creds = bool(access_key and secret_key)
    if not have_creds and not args.dry_run:
        sys.stderr.write("AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY not set in .env — "
                         "use --dry-run or paste creds first.\n")
        sys.exit(3)

    interval = 1.0 / max(args.rate, 0.01)
    for rcpt in recipients:
        msg = build_message(from_addr=from_addr, to_addr=rcpt,
                            subject=args.subject, body=body)
        signed = dkim_sign(msg, domain=from_domain)
        if args.dry_run:
            preview = signed.decode("utf-8", errors="replace")
            print(json.dumps({
                "to": rcpt,
                "messageId": None,
                "status": "dry-run",
                "wire_size": len(signed),
                "dkim_present": signed.startswith(b"DKIM-Signature:"),
                "preview_head": preview.split("\r\n\r\n", 1)[0][:600],
            }))
        else:
            ok, info, mid = ses_send_raw(signed, from_addr, rcpt, region,
                                         access_key, secret_key, config_set)
            print(json.dumps({
                "to": rcpt,
                "messageId": mid,
                "status": "sent" if ok else "error",
                "error": None if ok else info,
            }))
        time.sleep(interval)


if __name__ == "__main__":
    main()
