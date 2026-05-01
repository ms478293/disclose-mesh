"""
End-to-end smoke test on dummy data — exercises the full pipeline without
network or real keys: tokens → manifest → feed → advisory → inbound parse.
"""
import json
import subprocess
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)

def test_full_pipeline(tmp_path):
    secret = tmp_path / "s"; secret.write_bytes(b"x" * 40)
    targets = tmp_path / "t.txt"; targets.write_text("acme.example\nbeta.example\ngamma.example\n")
    fpr = tmp_path / "fpr"; fpr.write_text("DEAD" * 10)
    tj = tmp_path / "tokens.jsonl"
    feed = tmp_path / "feed.json"
    manifest = tmp_path / "manifest.json"
    advdir = tmp_path / "adv"

    # 1) tokens
    run([sys.executable, str(ROOT/"scripts/token_gen.py"),
         "--secret-file", str(secret), "--targets", str(targets), "--out", str(tj)])
    rows = [json.loads(l) for l in tj.read_text().splitlines()]
    assert len(rows) == 3
    assert all(len(r["token"]) == 32 for r in rows)

    # 2) manifest
    run([sys.executable, str(ROOT/"scripts/build_manifest.py"),
         "--researcher-name", "Test", "--orcid", "0000-0000-0000-0001",
         "--pgp-fpr-file", str(fpr),
         "--researcher-domain", "x.example",
         "--site-base", "https://x.example",
         "--finding-class", "site-config", "--severity", "high",
         "--out", str(manifest)])
    m = json.loads(manifest.read_text())

    # 3) feed
    run([sys.executable, str(ROOT/"scripts/build_index_feed.py"),
         "--targets-jsonl", str(tj),
         "--site-base", "https://x.example",
         "--manifest-id", m["manifest_id"],
         "--out", str(feed)])
    f = json.loads(feed.read_text())
    assert f["count"] == 3
    # Privacy invariant
    assert "acme.example" not in feed.read_text()

    # 4) advisory triple
    meta = tmp_path / "adv-meta.json"
    meta.write_text(json.dumps({
        "advisory_id": "DM-2026-TEST",
        "published": "2026-05-01T00:00:00Z",
        "summary": "test", "details": "test",
        "cvss_v4": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "cvss_score": 9.0, "researcher_name": "T",
        "orcid": "0000-0000-0000-0001",
        "researcher_domain": "x.example",
        "site": "https://x.example",
        "affected_purls": [],
    }))
    run([sys.executable, str(ROOT/"scripts/cascade/07_osv_csaf_vex.py"),
         "--meta-json", str(meta), "--out-dir", str(advdir)])
    assert (advdir / "DM-2026-TEST.osv.json").exists()
    assert (advdir / "DM-2026-TEST.csaf.json").exists()
    assert (advdir / "DM-2026-TEST.vex.json").exists()

    # 5) compelled-notice draft
    out_compelled = tmp_path / "compelled"
    run([sys.executable, str(ROOT/"scripts/cascade/06_compelled_notice.py"),
         "--targets-jsonl", str(tj), "--site-base", "https://x.example",
         "--manifest-id", m["manifest_id"], "--orcid", "0000-0000-0000-0001",
         "--top-n", "3", "--out-dir", str(out_compelled)])
    assert (out_compelled / "acme.example.json").exists()
    dossier = json.loads((out_compelled / "acme.example.json").read_text())
    assert "ICANN_WDPRS" in dossier["drafts"]
    assert dossier["filing_status"].startswith("DRAFT")

    # 6) release log produces verification challenge round-trip
    chal = rows[0]["challenge"]
    assert chal.startswith("disclose-mesh-verify=")
    # token-derived: chal must match sha256(token)[:24] format
    import hashlib
    expected_chal = "disclose-mesh-verify=" + hashlib.sha256(rows[0]["token"].encode()).hexdigest()[:24]
    assert chal == expected_chal
