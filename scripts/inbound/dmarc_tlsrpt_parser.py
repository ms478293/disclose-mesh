#!/usr/bin/env python3
"""
Parses inbound DMARC aggregate (RFC 7489) and TLSRPT (RFC 8460) reports
delivered to the researcher's rua mailbox by target domains' MTAs.

Confirms passive-channel delivery: a target-domain MTA emitting a report
about mail from the researcher's domain proves the target's monitoring
infrastructure observed our advisory mailflow. Useful for verification
that a target was reached even if no human reply came back.
"""
import argparse
import email
import gzip
import io
import json
import sys
import zipfile
from email import policy
from pathlib import Path
import xml.etree.ElementTree as ET

def extract_attachments(raw):
    msg = email.message_from_bytes(raw, policy=policy.default)
    attachments = []
    if msg.is_multipart():
        for p in msg.walk():
            fn = (p.get_filename() or "").lower()
            ct = p.get_content_type()
            data = p.get_payload(decode=True) if p.get_payload(decode=True) else b""
            if not data: continue
            if fn.endswith(".gz") or ct == "application/gzip":
                try: attachments.append(("dmarc-or-tlsrpt", gzip.decompress(data)))
                except Exception: pass
            elif fn.endswith(".zip") or ct in ("application/zip","application/x-zip"):
                try:
                    z = zipfile.ZipFile(io.BytesIO(data))
                    for name in z.namelist():
                        attachments.append((name, z.read(name)))
                except Exception: pass
            elif fn.endswith(".xml") or ct == "application/xml":
                attachments.append((fn or "report.xml", data))
            elif fn.endswith(".json"):
                attachments.append((fn or "report.json", data))
    return attachments

def parse_dmarc_xml(blob):
    try:
        root = ET.fromstring(blob)
    except ET.ParseError:
        return None
    out = {"type":"dmarc-aggregate"}
    md = root.find("report_metadata")
    if md is not None:
        out["org"] = (md.findtext("org_name") or "").strip()
        out["report_id"] = (md.findtext("report_id") or "").strip()
        rng = md.find("date_range")
        if rng is not None:
            out["begin"] = rng.findtext("begin"); out["end"] = rng.findtext("end")
    pol = root.find("policy_published")
    if pol is not None:
        out["policy_domain"] = (pol.findtext("domain") or "").strip()
    rows = []
    for rec in root.findall("record"):
        r = rec.find("row")
        if r is None: continue
        rows.append({
            "source_ip": r.findtext("source_ip"),
            "count": int(r.findtext("count") or "0"),
            "disposition": (r.find("policy_evaluated") or ET.Element("x")).findtext("disposition"),
        })
    out["rows"] = rows
    return out

def parse_tlsrpt_json(blob):
    try:
        j = json.loads(blob)
    except Exception:
        return None
    j["type"] = "tlsrpt"
    return j

def main():
    a = argparse.ArgumentParser()
    a.add_argument("--mbox", help="mbox of inbound rua reports")
    a.add_argument("--stdin", action="store_true")
    a.add_argument("--out", default=str(Path.home()/"disclose-mesh/manifest/rua-reports.jsonl"))
    args = a.parse_args()
    out = Path(args.out); out.parent.mkdir(parents=True, exist_ok=True)
    msgs = []
    if args.stdin: msgs = [sys.stdin.buffer.read()]
    elif args.mbox:
        import mailbox
        for m in mailbox.mbox(args.mbox): msgs.append(m.as_bytes())
    else: sys.exit("provide --mbox or --stdin")

    n = 0
    with out.open("a") as f:
        for raw in msgs:
            for fn, blob in extract_attachments(raw):
                rec = parse_tlsrpt_json(blob) if fn.endswith(".json") else parse_dmarc_xml(blob)
                if rec:
                    f.write(json.dumps(rec) + "\n"); n += 1
    print(f"[+] parsed {n} report records -> {out}")

if __name__ == "__main__":
    main()
