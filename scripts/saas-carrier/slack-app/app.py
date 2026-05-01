"""
DISCLOSE-MESH Slack app — Bolt-Python.
Run with SLACK_BOT_TOKEN + SLACK_APP_TOKEN.
"""
import hashlib
import json
import os
import urllib.request
from pathlib import Path
from slack_bolt import App
from slack_bolt.adapter.socket_mode import SocketModeHandler

FEED_URL = os.environ.get("DM_FEED_URL", "https://disclose-mesh.example/feed.v1.json")
DOMAINS_FILE = os.environ.get("DM_DOMAINS_FILE", "domains.txt")  # workspace-admin-configured

app = App(token=os.environ["SLACK_BOT_TOKEN"])

def load_domains():
    if Path(DOMAINS_FILE).exists():
        return [l.strip().lower() for l in Path(DOMAINS_FILE).read_text().splitlines() if l.strip()]
    return []

def check_feed():
    with urllib.request.urlopen(FEED_URL, timeout=15) as r:
        return json.loads(r.read())

def hashes_of(domains):
    return {hashlib.sha256(d.encode()).hexdigest(): d for d in domains}

@app.command("/disclose-mesh")
def cmd(ack, command, respond):
    ack()
    domains = load_domains()
    if not domains:
        respond("No domains configured. Set DM_DOMAINS_FILE on the host (one apex per line).")
        return
    feed = check_feed()
    h = hashes_of(domains)
    hits = [(h[e["domain_hash"]], e) for e in feed["index"] if e["domain_hash"] in h]
    if not hits:
        respond(f"No advisories for {len(domains)} configured domain(s).")
        return
    text = "*DISCLOSE-MESH advisories pending:*\n"
    for d, e in hits:
        text += f"• {d} → <{e['token_url']}|token URL>  ({e['manifest']})\n"
    respond(text)

if __name__ == "__main__":
    SocketModeHandler(app, os.environ["SLACK_APP_TOKEN"]).start()
