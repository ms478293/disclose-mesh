import hashlib
import json
import subprocess
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def test_feed_hashes_domains_only(tmp_path):
    tj = tmp_path / "t.jsonl"
    tj.write_text(json.dumps({"domain":"example.com","token":"deadbeef"*4}) + "\n")
    out = tmp_path / "feed.json"
    subprocess.run(["python3", str(ROOT / "scripts/build_index_feed.py"),
                    "--targets-jsonl", str(tj),
                    "--site-base", "https://t.example",
                    "--manifest-id", "sha256:zzz",
                    "--out", str(out)], check=True)
    f = json.loads(out.read_text())
    assert f["count"] == 1
    e = f["index"][0]
    assert e["domain_hash"] == hashlib.sha256(b"example.com").hexdigest()
    # Critical privacy invariant: feed must NOT contain plaintext domain
    assert "example.com" not in out.read_text()
