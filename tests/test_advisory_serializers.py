import json
import subprocess
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

META = {
    "advisory_id": "DM-2026-9999",
    "published": "2026-05-01T00:00:00Z",
    "summary": "test",
    "details": "test details",
    "cvss_v4": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
    "cvss_score": 9.3,
    "researcher_name": "T",
    "orcid": "0000-0000-0000-0001",
    "researcher_domain": "test.example",
    "site": "https://test.example",
    "affected_purls": ["pkg:npm/foo@1.0.0"],
}

def test_osv_csaf_vex(tmp_path):
    meta = tmp_path / "m.json"; meta.write_text(json.dumps(META))
    out = tmp_path / "out"
    subprocess.run(["python3", str(ROOT / "scripts/cascade/07_osv_csaf_vex.py"),
                    "--meta-json", str(meta), "--out-dir", str(out)], check=True)
    osv = json.loads((out / "DM-2026-9999.osv.json").read_text())
    csaf = json.loads((out / "DM-2026-9999.csaf.json").read_text())
    vex = json.loads((out / "DM-2026-9999.vex.json").read_text())
    assert osv["id"] == "DM-2026-9999"
    assert osv["schema_version"].startswith("1.")
    assert csaf["document"]["csaf_version"] == "2.1"
    assert csaf["document"]["category"] == "csaf_security_advisory"
    assert vex["@context"].startswith("https://openvex.dev/ns/")
    assert vex["statements"][0]["status"] == "affected"
