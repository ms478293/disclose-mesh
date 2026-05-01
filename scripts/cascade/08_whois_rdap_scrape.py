#!/usr/bin/env python3
"""
WHOIS / RDAP enrichment per target. Pulls registrant / abuse / admin / tech contacts
where post-GDPR exposure permits; writes JSON dossier the mailer consumes.

Uses RDAP first (free, public), falls back to WHOIS (port 43). Optional
SecurityTrails day-pass via SECURITYTRAILS_API_KEY for hidden-historical contacts.
"""
import argparse
import json
import os
import re
import socket
import time
from pathlib import Path
import urllib.request

ST_KEY = os.environ.get("SECURITYTRAILS_API_KEY")

def rdap(domain):
    try:
        with urllib.request.urlopen(f"https://rdap.org/domain/{domain}", timeout=15) as r:
            return json.loads(r.read())
    except Exception:
        return None

def emails_from_rdap(j):
    out = {"abuse": [], "admin": [], "tech": [], "registrant": []}
    if not j: return out
    for ent in j.get("entities", []):
        roles = [r.lower() for r in ent.get("roles", [])]
        v = ent.get("vcardArray") or []
        if len(v) > 1:
            for f in v[1]:
                if isinstance(f, list) and len(f) > 3 and f[0] == "email":
                    e = f[3]
                    for role in roles:
                        if role in out: out[role].append(e)
    return out

def whois_port43(domain):
    tld = domain.rsplit(".", 1)[-1]
    server = {"com":"whois.verisign-grs.com", "net":"whois.verisign-grs.com",
              "org":"whois.publicinterestregistry.org",
              "io":"whois.nic.io", "co":"whois.nic.co"}.get(tld, "whois.iana.org")
    try:
        s = socket.create_connection((server, 43), timeout=10)
        s.sendall((domain+"\r\n").encode()); buf = b""
        while True:
            d = s.recv(4096)
            if not d: break
            buf += d
        s.close()
        return buf.decode("utf-8", "ignore")
    except Exception:
        return ""

def emails_from_whois(text):
    return list(set(re.findall(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", text or "", re.I)))

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--targets-jsonl", required=True)
    a.add_argument("--out-dir", default=str(Path.home()/"disclose-mesh/manifest/whois"))
    a.add_argument("--rate-per-min", type=int, default=30)
    a.add_argument("--limit", type=int, default=0)
    args = a.parse_args()
    out = Path(args.out_dir); out.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(args.targets_jsonl) as f:
        for line in f:
            r = json.loads(line)
            d = r["domain"]
            target = out / f"{d}.whois.json"
            if target.exists():
                n += 1; continue
            j = rdap(d)
            data = emails_from_rdap(j)
            if not any(data.values()):
                t = whois_port43(d)
                em = emails_from_whois(t)
                if em: data["registrant"] = em
            target.write_text(json.dumps(data, indent=2))
            n += 1
            if args.limit and n >= args.limit: break
            time.sleep(60.0 / max(1, args.rate_per_min))
    print(f"[+] WHOIS/RDAP enriched {n} -> {out}")

if __name__ == "__main__":
    main()
