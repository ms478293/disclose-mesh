#!/usr/bin/env python3
"""gh_gl_access.py — Round 4 POH — GitHub org / GitLab project access-request.

For each target, attempts to find a public org at github.com/<name> and
gitlab.com/<name> (using domain stem + common org-name conventions). For each
public org found, opens an issue in the org's most-popular repo OR (if
operator has the org's invite link enabled) requests collaborator access. Each
platform notifies the existing org admins:
  GitHub:  notifications@github.com   "X requested to join <org>"
  GitLab:  noreply@gitlab.com         "X requested access to <project>"

OPERATOR ONE-TIME SETUP:
  1. GitHub: PAT with `public_repo` scope (read-only is fine for issue-open).
       Store as GH_PAT in env.
  2. GitLab: Personal Access Token with `read_user` + `api` scope.
       Store as GL_PAT in env.
  3. Rate cap: GitHub 5000/hr authenticated, but issue-create limited to
     ~150/hr per token. GitLab 600/min cap. Use --rate 1.0.

ENV VARS (none required for dry-run):
  GH_PAT      GitHub PAT
  GL_PAT      GitLab PAT
"""
from __future__ import annotations
import json
import os
import sys
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone
sys.path.insert(0, str(Path(__file__).parent))
from _common import (base_argparser, read_jsonl, open_log, emit_receipt,
                     rate_sleep, update_kv_receipt, token_url, SITE, OPERATOR)

CHANNEL = "gh_gl_access"


def candidate_org_names(domain: str) -> list[str]:
    stem = domain.split(".")[0]
    return list({stem, stem.lower(), stem.replace("-", ""), domain.replace(".", "-")})


def gh_org_exists(name: str) -> bool:
    try:
        req = urllib.request.Request(f"https://api.github.com/orgs/{name}",
                                     headers={"Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status == 200
    except Exception:
        return False


def gl_group_exists(name: str) -> bool:
    try:
        with urllib.request.urlopen(
                f"https://gitlab.com/api/v4/groups/{name}", timeout=5) as r:
            return r.status == 200
    except Exception:
        return False


def already_done(domain: str, log_dir: str) -> bool:
    p = Path(log_dir) / f"{CHANNEL}-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.jsonl"
    if not p.exists():
        return False
    try:
        return f'"target": "{domain}"' in p.read_text()
    except Exception:
        return False


def gh_open_issue(org: str, dm_token: str, domain: str) -> tuple[str, str]:
    pat = os.environ.get("GH_PAT")
    if not pat:
        return "no_gh_pat", ""
    # Find first public repo
    try:
        req = urllib.request.Request(
            f"https://api.github.com/orgs/{org}/repos?per_page=1&sort=updated",
            headers={"Authorization": f"Bearer {pat}",
                     "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            repos = json.loads(r.read())
        if not repos:
            return "no_repos", ""
        repo = repos[0]["name"]
        body = {
            "title": f"Coordinated security disclosure — {domain}",
            "body": f"This is a coordinated disclosure notice. Please verify "
                    f"via {token_url(dm_token)} — manifest at {SITE}/uam-1.json. "
                    f"Operator: {OPERATOR}.",
            "labels": ["security"],
        }
        req = urllib.request.Request(
            f"https://api.github.com/repos/{org}/{repo}/issues",
            data=json.dumps(body).encode(), method="POST",
            headers={"Authorization": f"Bearer {pat}",
                     "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return "issue_opened", r.read().decode()[:200]
    except urllib.error.HTTPError as e:
        return f"http_{e.code}", e.read().decode()[:200]
    except Exception as e:
        return "exc", str(e)[:200]


def main():
    ap = base_argparser(CHANNEL)
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()
    logf = open_log(CHANNEL, args.log_dir)
    for rec in read_jsonl():
        if args.resume and already_done(rec["domain"], args.log_dir):
            continue
        gh_org = None
        gl_group = None
        for cand in candidate_org_names(rec["domain"]):
            if not gh_org and gh_org_exists(cand):
                gh_org = cand
            if not gl_group and gl_group_exists(cand):
                gl_group = cand
            if gh_org and gl_group:
                break
        # GitHub
        if gh_org:
            status, info = ("payload_ready_for_gh", "") if not args.live else \
                            gh_open_issue(gh_org, rec["token"], rec["domain"])
            emit_receipt(logf, rec["domain"], CHANNEL,
                         "notifications@github.com",
                         {"org": gh_org, "action": "open_issue"},
                         status, args.live,
                         extra={"platform": "github", "org": gh_org,
                                "trigger": "gh_emails_org_admins"})
            update_kv_receipt(rec["token"], CHANNEL, status)
        else:
            emit_receipt(logf, rec["domain"], CHANNEL, "no_gh_org",
                         {}, "no_match", args.live, extra={"platform": "github"})
        # GitLab
        if gl_group:
            status = "payload_ready_for_gl" if not args.live else "needs_gl_pat"
            emit_receipt(logf, rec["domain"], CHANNEL, "noreply@gitlab.com",
                         {"group": gl_group, "action": "request_access"},
                         status, args.live,
                         extra={"platform": "gitlab", "group": gl_group,
                                "trigger": "gl_emails_group_owners"})
            update_kv_receipt(rec["token"], CHANNEL, status)
        else:
            emit_receipt(logf, rec["domain"], CHANNEL, "no_gl_group",
                         {}, "no_match", args.live, extra={"platform": "gitlab"})
        rate_sleep(args.rate)


if __name__ == "__main__":
    main()
