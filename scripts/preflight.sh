#!/usr/bin/env bash
# Check the operator environment for missing prerequisites.
set -u
ok(){ printf "  \033[32m✓\033[0m %s\n" "$1"; }
miss(){ printf "  \033[31m✗\033[0m %s — %s\n" "$1" "$2"; M=1; }
M=0
echo "Pre-flight check"
for c in gpg cosign wrangler npm jq python3; do
  command -v $c >/dev/null && ok "$c" || miss "$c" "install required"
done
[ -f ~/disclose-mesh/keys/researcher.fpr ] && ok "PGP key present" || miss "PGP key" "run scripts/setup_pgp.sh"
[ -f ~/disclose-mesh/keys/researcher.secret ] && ok "HMAC secret present" || miss "HMAC secret" "run scripts/setup_pgp.sh"
[ -f ~/disclose-mesh/manifest/uam-1.json ] && ok "manifest built" || miss "manifest" "run scripts/build_manifest.py"
[ -f ~/disclose-mesh/manifest/uam-1.bundle ] && ok "manifest signed" || miss "signed bundle" "run scripts/sign_manifest.sh"
[ -d ~/disclose-mesh/worker ] && ok "worker dir" || miss "worker" "create"
exit $M
