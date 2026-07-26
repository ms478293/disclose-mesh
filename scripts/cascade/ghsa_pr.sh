#!/usr/bin/env bash
# ghsa_pr.sh — Open a PR against github.com/github/advisory-database
# adding advisories/<msk-id>/ghsa.yaml under advisories/.
#
# Usage: ghsa_pr.sh <MSK-YYYY-NNNN> [--dry-run]
set -euo pipefail

MSK_ID="${1:?usage: ghsa_pr.sh <MSK-YYYY-NNNN> [--dry-run]}"
DRY_RUN=0
[[ "${2:-}" == "--dry-run" ]] && DRY_RUN=1

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/advisories/$MSK_ID/ghsa.yaml"
[[ -f "$SRC" ]] || { echo "missing: $SRC"; exit 1; }

UPSTREAM="https://github.com/github/advisory-database.git"
WORK="${TMPDIR:-/tmp}/ghsa-pr-$$"
BRANCH="msk/${MSK_ID}"

# Title from YAML "summary:" line (no PyYAML dep required for the shell)
TITLE_BODY="$(python3 -c "
import json, sys, re
t = open(sys.argv[1]).read()
try:
    d = json.loads(t)
    print(d.get('summary',''))
except Exception:
    m = re.search(r'^summary:\s*\"?([^\"\n]+)\"?', t, re.M)
    print(m.group(1) if m else '')
" "$SRC")"
COMMIT_MSG="Add ${MSK_ID}: ${TITLE_BODY}"

if [[ $DRY_RUN -eq 1 ]]; then
  echo "[dry-run] would clone $UPSTREAM -> $WORK"
  echo "[dry-run] would create branch $BRANCH"
  echo "[dry-run] would copy $SRC -> advisories/${MSK_ID}/${MSK_ID}.yaml"
  echo "[dry-run] would commit:  $COMMIT_MSG"
  echo "[dry-run] would: gh repo fork github/advisory-database"
  echo "[dry-run] would: gh pr create --base main --title \"$COMMIT_MSG\""
  exit 0
fi

command -v gh >/dev/null || { echo "gh not installed"; exit 1; }
gh auth status >/dev/null

mkdir -p "$WORK"
git clone --depth=1 "$UPSTREAM" "$WORK"
cd "$WORK"

gh repo fork github/advisory-database --remote=true --clone=false || true
FORK_OWNER="$(gh api user -q .login)"
git remote set-url origin "https://github.com/${FORK_OWNER}/advisory-database.git"

git checkout -b "$BRANCH"
mkdir -p "advisories/${MSK_ID}"
cp "$SRC" "advisories/${MSK_ID}/${MSK_ID}.yaml"
git add "advisories/${MSK_ID}/${MSK_ID}.yaml"
git -c user.name="MSK Security Research" \
    -c user.email="security@saviourr.org" \
    commit -m "$COMMIT_MSG" \
    -m "Co-authored-by: MSK Security Research <security@saviourr.org>"

git push -u origin "$BRANCH"

PR_URL=$(gh pr create \
  --repo github/advisory-database \
  --base main \
  --head "${FORK_OWNER}:${BRANCH}" \
  --title "$COMMIT_MSG" \
  --body "$(cat <<EOF
Adds advisory **${MSK_ID}** under \`advisories/${MSK_ID}/\`.

- Publisher: MSK Security Research (https://saviourr.org)
- security.txt: https://saviourr.org/.well-known/security.txt
- CSAF mirror: https://saviourr.org/.well-known/csaf/feeds/all.json
- PGP: E99E899CCBE3B8EE37631D3354DE70513B5ADA07

Coordinated disclosure under DISCLOSE-MESH UAM-1.

Co-authored-by: MSK Security Research <security@saviourr.org>
EOF
)")

echo "$PR_URL"

python3 "$ROOT/scripts/cascade/receipt-cli.py" --env "$ROOT/.env" write \
  "$MSK_ID" "ghsa-pr" "github" "pr-opened" \
  --artifact "$(sha256sum "$SRC" | awk '{print $1}')" \
  --response "$PR_URL" || echo "[receipt] ghsa_pr receipt write failed (non-fatal)"
