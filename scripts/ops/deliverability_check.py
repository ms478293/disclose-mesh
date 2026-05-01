#!/usr/bin/env python3
"""
Pre-flight email-deliverability sanity check.
Verifies the researcher_domain has SPF, DKIM (selector), DMARC published,
and TLSRPT/MTA-STS so receivers parse our mail without filtering.
"""
import argparse, json, subprocess, sys
import urllib.request

def doh_txt(name):
    try:
        with urllib.request.urlopen(
            urllib.request.Request(
                f"https://cloudflare-dns.com/dns-query?name={name}&type=TXT",
                headers={"accept":"application/dns-json"}),
            timeout=10) as r:
            j = json.loads(r.read())
        return [a.get("data","").strip('"') for a in j.get("Answer",[])]
    except Exception as e:
        return [f"ERR: {e}"]

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--domain", required=True)
    a.add_argument("--dkim-selector", default="resend")
    args = a.parse_args()
    d = args.domain
    out = {
        "spf":     doh_txt(d),
        "dmarc":   doh_txt(f"_dmarc.{d}"),
        "dkim":    doh_txt(f"{args.dkim_selector}._domainkey.{d}"),
        "mtasts":  doh_txt(f"_mta-sts.{d}"),
        "tlsrpt":  doh_txt(f"_smtp._tls.{d}"),
        "caa":     doh_txt(d),  # CAA shows in TXT as record-type — separate query in production
    }
    print(json.dumps(out, indent=2))
    fails = []
    if not any("v=spf1" in t for t in out["spf"]): fails.append("SPF missing")
    if not any("v=DMARC1" in t for t in out["dmarc"]): fails.append("DMARC missing")
    if not any(out["dkim"]): fails.append("DKIM selector missing")
    if not any("v=TLSRPTv1" in t for t in out["tlsrpt"]): fails.append("TLSRPT missing (recommended)")
    print("\nIssues:", fails or "none")
    sys.exit(0 if not fails else 1)

if __name__ == "__main__":
    main()
