#!/usr/bin/env python3
"""
build_advisory.py — Given a finding record (JSON file or stdin), emit
OSV / GHSA / CSAF 2.1 advisory artifacts under advisories/<msk-id>/.

Identity:  MSK Security Research  (saviourr.org)
PGP fpr:   E99E899CCBE3B8EE37631D3354DE70513B5ADA07

Finding record schema (input):
{
  "msk_id": "MSK-2026-0001",          # optional; auto-numbered if absent
  "domain": "example.com",
  "package": "example.com",            # ecosystem-specific; for web targets we use generic
  "ecosystem": "Web",                  # OSV ecosystem; "Web" is non-standard but accepted in database_specific
  "summary": "Short title",
  "details": "Long-form description",
  "cvss_v31_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "cvss_score": 7.5,
  "cwe": "CWE-79",
  "discovered": "2026-04-15",
  "published":  "2026-05-01",
  "token_url":  "https://saviourr.org/r/<token>",   # disclosure verification url
  "references": ["https://saviourr.org/uam-1.json"]
}
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    import yaml  # PyYAML
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
ADV_DIR = ROOT / "advisories"

PUBLISHER_NAME = "MSK Security Research"
PUBLISHER_NS = "https://saviourr.org"
SECURITY_TXT = "https://saviourr.org/.well-known/security.txt"
PGP_FPR = "E99E899CCBE3B8EE37631D3354DE70513B5ADA07"


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def next_msk_id() -> str:
    ADV_DIR.mkdir(parents=True, exist_ok=True)
    year = datetime.now(timezone.utc).year
    pat = re.compile(rf"MSK-{year}-(\d{{4}})")
    n = 0
    for p in ADV_DIR.iterdir():
        if not p.is_dir():
            continue
        m = pat.fullmatch(p.name)
        if m:
            n = max(n, int(m.group(1)))
    return f"MSK-{year}-{n + 1:04d}"


def severity_label(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MODERATE"
    if score > 0.0:
        return "LOW"
    return "NONE"


def build_osv(f: dict) -> dict:
    pub = f.get("published") or now_iso()
    return {
        "schema_version": "1.6.0",
        "id": f["msk_id"],
        "modified": now_iso(),
        "published": pub if "T" in pub else pub + "T00:00:00Z",
        "summary": f["summary"],
        "details": f["details"],
        "aliases": [],
        "affected": [
            {
                "package": {
                    "ecosystem": f.get("ecosystem", "Web"),
                    "name": f["package"],
                },
                "ranges": [
                    {
                        "type": "GIT",
                        "events": [{"introduced": "0"}],
                    }
                ],
                "database_specific": {
                    "domain": f["domain"],
                    "advisory_url": f"{PUBLISHER_NS}/advisories/{f['msk_id']}",
                },
            }
        ],
        "severity": [
            {
                "type": "CVSS_V3",
                "score": f["cvss_v31_vector"],
            }
        ],
        "references": [
            {"type": "ADVISORY", "url": f"{PUBLISHER_NS}/advisories/{f['msk_id']}"},
            {"type": "REPORT", "url": f.get("token_url", PUBLISHER_NS)},
            *[{"type": "WEB", "url": u} for u in f.get("references", [])],
        ],
        "credits": [
            {
                "name": PUBLISHER_NAME,
                "type": "FINDER",
                "contact": [SECURITY_TXT],
            }
        ],
        "database_specific": {
            "advisory_url": f"{PUBLISHER_NS}/advisories/{f['msk_id']}",
            "cwe_ids": [f["cwe"]] if f.get("cwe") else [],
            "severity": severity_label(float(f.get("cvss_score", 0))),
            "publisher_pgp_fpr": PGP_FPR,
        },
    }


def build_ghsa(f: dict) -> dict:
    """github/advisory-database advisory template (YAML-friendly dict)."""
    return {
        "schema_version": "1.4.0",
        "id": f["msk_id"],  # placeholder; GitHub assigns GHSA-xxxx
        "modified": now_iso(),
        "published": (f.get("published") or now_iso()).split("T")[0] + "T00:00:00Z",
        "withdrawn": None,
        "aliases": [],
        "summary": f["summary"],
        "details": f["details"],
        "severity": [{"type": "CVSS_V3", "score": f["cvss_v31_vector"]}],
        "affected": [
            {
                "package": {
                    "ecosystem": f.get("ecosystem", "Web"),
                    "name": f["package"],
                },
                "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}],
                "database_specific": {
                    "source": f"{PUBLISHER_NS}/advisories/{f['msk_id']}",
                },
            }
        ],
        "references": [
            {"type": "ADVISORY", "url": f"{PUBLISHER_NS}/advisories/{f['msk_id']}"},
            {"type": "REPORT", "url": f.get("token_url", PUBLISHER_NS)},
        ],
        "database_specific": {
            "cwe_ids": [f["cwe"]] if f.get("cwe") else [],
            "severity": severity_label(float(f.get("cvss_score", 0))),
            "github_reviewed": False,
            "nvd_published_at": None,
            "publisher": PUBLISHER_NAME,
            "publisher_url": PUBLISHER_NS,
        },
    }


def build_csaf(f: dict) -> dict:
    pub = f.get("published") or now_iso()
    if "T" not in pub:
        pub = pub + "T00:00:00Z"
    return {
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.1",
            "title": f["summary"],
            "lang": "en",
            "publisher": {
                "category": "user",
                "name": PUBLISHER_NAME,
                "namespace": PUBLISHER_NS,
                "contact_details": SECURITY_TXT,
            },
            "tracking": {
                "id": f["msk_id"],
                "version": "1",
                "status": "final",
                "initial_release_date": pub,
                "current_release_date": now_iso(),
                "generator": {
                    "engine": {"name": "DISCLOSE-MESH build_advisory.py", "version": "1.0"},
                    "date": now_iso(),
                },
                "revision_history": [
                    {"number": "1", "date": pub, "summary": "Initial release."}
                ],
            },
            "distribution": {
                "tlp": {"label": "WHITE"},
                "text": "Public coordinated disclosure under DISCLOSE-MESH UAM-1.",
            },
            "references": [
                {
                    "category": "self",
                    "summary": "Canonical advisory URL",
                    "url": f"{PUBLISHER_NS}/.well-known/csaf/advisories/{f['msk_id']}.json",
                },
                {
                    "category": "external",
                    "summary": "UAM-1 manifest",
                    "url": f"{PUBLISHER_NS}/uam-1.json",
                },
            ],
        },
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": f["domain"],
                    "branches": [
                        {
                            "category": "product_name",
                            "name": f["package"],
                            "product": {
                                "name": f["package"],
                                "product_id": f"PROD-{f['msk_id']}",
                            },
                        }
                    ],
                }
            ]
        },
        "vulnerabilities": [
            {
                "title": f["summary"],
                "cve": f.get("cve", ""),
                "ids": [{"system_name": "DISCLOSE-MESH", "text": f["msk_id"]}],
                "notes": [
                    {"category": "summary", "title": "Summary", "text": f["summary"]},
                    {"category": "description", "title": "Details", "text": f["details"]},
                ],
                "cwe": (
                    {"id": f["cwe"], "name": f["cwe"]} if f.get("cwe") else None
                ),
                "scores": [
                    {
                        "products": [f"PROD-{f['msk_id']}"],
                        "cvss_v3": {
                            "version": "3.1",
                            "vectorString": f["cvss_v31_vector"],
                            "baseScore": float(f.get("cvss_score", 0)),
                            "baseSeverity": severity_label(float(f.get("cvss_score", 0))),
                        },
                    }
                ],
                "product_status": {
                    "known_affected": [f"PROD-{f['msk_id']}"],
                },
                "references": [
                    {
                        "category": "self",
                        "summary": "Advisory",
                        "url": f"{PUBLISHER_NS}/advisories/{f['msk_id']}",
                    },
                    {
                        "category": "external",
                        "summary": "Coordinated disclosure token",
                        "url": f.get("token_url", PUBLISHER_NS),
                    },
                ],
            }
        ],
    }


def write_yaml(path: Path, obj: dict) -> None:
    if yaml is not None:
        path.write_text(yaml.safe_dump(obj, sort_keys=False, default_flow_style=False))
    else:
        # Fallback: write JSON-as-YAML (still valid YAML).
        path.write_text(json.dumps(obj, indent=2))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--finding", help="Path to finding JSON. '-' for stdin.")
    ap.add_argument("--out-dir", default=str(ADV_DIR))
    args = ap.parse_args()

    if not args.finding:
        ap.error("--finding is required")

    raw = sys.stdin.read() if args.finding == "-" else Path(args.finding).read_text()
    f = json.loads(raw)

    for k in ("domain", "summary", "details", "cvss_v31_vector", "cvss_score"):
        if k not in f:
            raise SystemExit(f"finding missing required field: {k}")
    f.setdefault("package", f["domain"])
    if not f.get("msk_id"):
        f["msk_id"] = next_msk_id()

    out_root = Path(args.out_dir) / f["msk_id"]
    out_root.mkdir(parents=True, exist_ok=True)

    osv = build_osv(f)
    ghsa = build_ghsa(f)
    csaf = build_csaf(f)

    (out_root / "osv.json").write_text(json.dumps(osv, indent=2))
    write_yaml(out_root / "ghsa.yaml", ghsa)
    (out_root / "csaf.json").write_text(json.dumps(csaf, indent=2))
    (out_root / "finding.json").write_text(json.dumps(f, indent=2))

    # Write a receipt for the MSK-* allocation (single-party signed).
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from receipt import make_receipt, write_receipt  # type: ignore
        token = f.get("token") or f["msk_id"]
        rcpt = make_receipt(
            token=token,
            channel="advisory-allocate",
            target_domain=f["domain"],
            artifact=osv,
            status="allocated",
            response_excerpt=f"msk_id={f['msk_id']} cvss={f.get('cvss_score')}",
        )
        res = write_receipt(rcpt)
        sys.stderr.write(f"[receipt] {rcpt.kv_key()} success={res.get('success')}\n")
    except Exception as e:
        sys.stderr.write(f"[receipt] write failed: {e}\n")

    print(json.dumps({
        "msk_id": f["msk_id"],
        "out_dir": str(out_root),
        "files": ["osv.json", "ghsa.yaml", "csaf.json", "finding.json"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
