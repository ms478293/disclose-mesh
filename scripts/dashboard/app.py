"""
Local operator dashboard — FastAPI single-file app showing token states,
inbound triage queue, and one-click release after senior-reply review.
Runs on 127.0.0.1 only; never exposed publicly.

Start: uvicorn app:app --host 127.0.0.1 --port 7787
"""
import json
import subprocess
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse

ROOT = Path.home() / "disclose-mesh"
TOKENS = ROOT / "manifest" / "tokens.jsonl"
INBOUND = ROOT / "manifest" / "inbound.jsonl"
RELEASE_LOG = ROOT / "manifest" / "release.log"

app = FastAPI(title="DISCLOSE-MESH operator dashboard", docs_url=None, redoc_url=None)

def load_tokens():
    if not TOKENS.exists(): return []
    return [json.loads(l) for l in TOKENS.read_text().splitlines() if l.strip()]

def load_inbound():
    if not INBOUND.exists(): return []
    return [json.loads(l) for l in INBOUND.read_text().splitlines() if l.strip()]

def released_set():
    s = set()
    if RELEASE_LOG.exists():
        for l in RELEASE_LOG.read_text().splitlines():
            parts = l.split()
            if len(parts) >= 2: s.add(parts[1])
    return s

@app.get("/", response_class=HTMLResponse)
def index():
    toks = load_tokens()
    inb = load_inbound()
    rel = released_set()
    rows = []
    for t in toks[:500]:
        status = "released" if t["token"] in rel else ("pending" if any(i.get("token") == t["token"] for i in inb) else "open")
        rows.append(f"<tr><td>{t['domain']}</td><td><code>{t['token'][:8]}…</code></td><td>{status}</td></tr>")
    candidates = [i for i in inb if i.get("release_recommended") and i.get("token") not in rel]
    cand_rows = "".join(
        f"<tr><td>{c.get('target_domain')}</td><td>{c.get('from')}</td>"
        f"<td>{'PGP' if c.get('pgp_signed') else 'unsigned'}</td>"
        f"<td><code>{c['token'][:8]}…</code></td>"
        f"<td><form method=POST action='/release'><input type=hidden name=token value='{c['token']}'>"
        f"<input type=hidden name=email value='{c['from']}'><button>Release</button></form></td></tr>"
        for c in candidates[:200]
    )
    return f"""<!doctype html><meta charset=utf-8><title>DISCLOSE-MESH ops</title>
<style>body{{font:14px system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}td,th{{border:1px solid #ddd;padding:6px 10px}}
button{{padding:4px 10px}}</style>
<h1>DISCLOSE-MESH operator dashboard</h1>
<p>Tokens: {len(toks)} · Inbound: {len(inb)} · Released: {len(rel)}</p>

<h2>Release candidates ({len(candidates)})</h2>
<table><tr><th>Target</th><th>Sender</th><th>Sig</th><th>Token</th><th>Action</th></tr>
{cand_rows or '<tr><td colspan=5>None.</td></tr>'}
</table>

<h2>All tokens (first 500)</h2>
<table><tr><th>Domain</th><th>Token</th><th>Status</th></tr>
{''.join(rows)}
</table>"""

@app.post("/release")
async def release(request: Request):
    form = await request.form()
    token = form.get("token", "").strip()
    email = form.get("email", "").strip()
    if not token or not email: raise HTTPException(400, "missing token/email")
    subprocess.run([str(ROOT / "scripts/release_token.sh"), token, email], check=True)
    return HTMLResponse(f'<meta http-equiv=refresh content="1;url=/"><p>Released {token[:8]}… to {email}.</p>')
