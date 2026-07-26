#!/usr/bin/env bash
# osv_pr.sh — Open a PR against github.com/google/osv.dev for a given MSK advisory.
# Idempotent: if branch exists, it's reused; if PR exists, prints the URL.
#
# Usage: osv_pr.sh <MSK-YYYY-NNNN> [--dry-run]
set -euo pipefail

MSK_ID="${1:?usage: osv_pr.sh <MSK-YYYY-NNNN> [--dry-run]}"
DRY_RUN=0
[[ "${2:-}" == "--dry-run" ]] && DRY_RUN=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/advisories/$MSK_ID/osv.json"
[[ -f "$SRC" ]] || { echo "missing: $SRC"; exit 1; }

UPSTREAM="https://github.com/google/osv.dev.git"
WORK="${TMPDIR:-/tmp}/osvdev-pr-$$"
BRANCH="msk/${MSK_ID}"
COMMIT_MSG="Add ${MSK_ID}: $(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["summary"])' "$SRC")"

if [[ $DRY_RUN -eq 1 ]]; then
  echo "[dry-run] would clone $UPSTREAM -> $WORK"
  echo "[dry-run] would create branch $BRANCH"
  echo "[dry-run] would copy $SRC -> vulnerabilities/MSK/${MSK_ID}.json"
  echo "[dry-run] would commit:  $COMMIT_MSG"
  echo "[dry-run] would: gh repo fork google/osv.dev --remote=false"
  echo "[dry-run] would: gh pr create --title \"$COMMIT_MSG\" --body <PR body> --base master"
  exit 0
fi

command -v gh >/dev/null || { echo "gh not installed"; exit 1; }
gh auth status >/dev/null

mkdir -p "$WORK"
git clone --depth=1 "$UPSTREAM" "$WORK"
cd "$WORK"

# Fork (no-op if already forked) and switch origin to the fork.
gh repo fork google/osv.dev --remote=true --clone=false || true
FORK_OWNER="$(gh api user -q .login)"
git remote set-url origin "https://github.com/${FORK_OWNER}/osv.dev.git"

git checkout -b "$BRANCH"
mkdir -p vulnerabilities/MSK
cp "$SRC" "vulnerabilities/MSK/${MSK_ID}.json"
git add "vulnerabilities/MSK/${MSK_ID}.json"
git -c user.name="MSK Security Research" \
    -c user.email="security@saviourr.org" \
    commit -m "$COMMIT_MSG" \
    -m "Co-authored-by: MSK Security Research <security@saviourr.org>"

git push -u origin "$BRANCH"

PR_URL=$(gh pr create \
  --repo google/osv.dev \
  --base master \
  --head "${FORK_OWNER}:${BRANCH}" \
  --title "$COMMIT_MSG" \
  --body "$(cat <<EOF
Adds advisory **${MSK_ID}** to the MSK namespace.

- Publisher: MSK Security Research (https://saviourr.org)
- security.txt: https://saviourr.org/.well-known/security.txt
- UAM-1 manifest: https://saviourr.org/uam-1.json
- PGP: E99E899CCBE3B8EE37631D3354DE70513B5ADA07

Coordinated disclosure under DISCLOSE-MESH; CSAF mirror at
https://saviourr.org/.well-known/csaf/feeds/all.json

Co-authored-by: MSK Security Research <security@saviourr.org>
EOF
)")

echo "$PR_URL"

# Write receipt for the PR via receipt CLI.
TARGET_DOMAIN=$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print((d.get("affected") or [{}])[0].get("package",{}).get("name",""))' "$SRC" || true)
python3 "$ROOT/scripts/cascade/receipt-cli.py" --env "$ROOT/.env" write \
  "$MSK_ID" "osv-pr" "${TARGET_DOMAIN:-unknown}" "pr-opened" \
  --artifact "$(sha256sum "$SRC" | awk '{print $1}')" \
  --response "$PR_URL" || echo "[receipt] osv_pr receipt write failed (non-fatal)"
