import hashlib
import hmac
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def test_token_determinism(tmp_path):
    secret = tmp_path / "secret"
    secret.write_bytes(b"x" * 32)
    targets = tmp_path / "t.txt"
    targets.write_text("example.com\nfoo.example\n")
    out = tmp_path / "tokens.jsonl"
    subprocess.run(["python3", str(ROOT / "scripts/token_gen.py"),
                    "--secret-file", str(secret),
                    "--targets", str(targets),
                    "--out", str(out)], check=True)
    rows = [json.loads(l) for l in out.read_text().splitlines()]
    assert len(rows) == 2
    expected = hmac.new(b"x"*32, b"example.com", hashlib.sha256).hexdigest()[:32]
    assert rows[0]["token"] == expected
    assert rows[0]["challenge"].startswith("disclose-mesh-verify=")
    # Determinism: re-run yields the same tokens
    out2 = tmp_path / "tokens2.jsonl"
    subprocess.run(["python3", str(ROOT / "scripts/token_gen.py"),
                    "--secret-file", str(secret),
                    "--targets", str(targets),
                    "--out", str(out2)], check=True)
    assert out.read_text() == out2.read_text()

def test_token_secret_isolation(tmp_path):
    """Different secrets → different tokens for same domain."""
    s1 = tmp_path / "s1"; s1.write_bytes(b"a" * 32)
    s2 = tmp_path / "s2"; s2.write_bytes(b"b" * 32)
    targets = tmp_path / "t.txt"; targets.write_text("example.com\n")
    o1 = tmp_path / "o1.jsonl"; o2 = tmp_path / "o2.jsonl"
    for sec, out in [(s1, o1), (s2, o2)]:
        subprocess.run(["python3", str(ROOT / "scripts/token_gen.py"),
                        "--secret-file", str(sec), "--targets", str(targets),
                        "--out", str(out)], check=True)
    t1 = json.loads(o1.read_text())["token"]
    t2 = json.loads(o2.read_text())["token"]
    assert t1 != t2

def test_secret_too_short(tmp_path):
    secret = tmp_path / "s"; secret.write_bytes(b"short")
    targets = tmp_path / "t.txt"; targets.write_text("a.example\n")
    out = tmp_path / "o.jsonl"
    p = subprocess.run(["python3", str(ROOT / "scripts/token_gen.py"),
                        "--secret-file", str(secret),
                        "--targets", str(targets),
                        "--out", str(out)], capture_output=True)
    assert p.returncode != 0
    assert b"32 bytes" in p.stderr or b"32 bytes" in p.stdout
