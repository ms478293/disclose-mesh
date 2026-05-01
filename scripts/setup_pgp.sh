#!/usr/bin/env bash
# Generate the researcher PGP keypair for per-target encrypted finding blobs.
# Key is bound to researcher identity and published as PGP_FINGERPRINT in UAM-1.
set -euo pipefail

KEYS=~/disclose-mesh/keys
mkdir -p "$KEYS"
chmod 700 "$KEYS"

if [ -f "$KEYS/researcher_pubkey.asc" ]; then
  echo "[skip] researcher pubkey already exists at $KEYS/researcher_pubkey.asc"
  exit 0
fi

read -p "Researcher real name: " RNAME
read -p "Researcher email: " REMAIL

# 32-byte secret for token HMAC (separate from PGP key)
if [ ! -f "$KEYS/researcher.secret" ]; then
  head -c 32 /dev/urandom > "$KEYS/researcher.secret"
  chmod 400 "$KEYS/researcher.secret"
  echo "[+] generated $KEYS/researcher.secret (32 bytes)"
fi

cat > "$KEYS/.gpg-batch" <<EOF
%no-protection
Key-Type: EDDSA
Key-Curve: ed25519
Key-Usage: sign
Subkey-Type: ECDH
Subkey-Curve: cv25519
Subkey-Usage: encrypt
Name-Real: ${RNAME}
Name-Email: ${REMAIL}
Name-Comment: DISCLOSE-MESH researcher key
Expire-Date: 2y
%commit
EOF

gpg --batch --gen-key "$KEYS/.gpg-batch"
shred -u "$KEYS/.gpg-batch" 2>/dev/null || rm -f "$KEYS/.gpg-batch"

FPR=$(gpg --list-keys --with-colons "$REMAIL" | awk -F: '/^fpr:/{print $10; exit}')
gpg --armor --export "$FPR" > "$KEYS/researcher_pubkey.asc"

echo "[+] PGP fingerprint: $FPR"
echo "$FPR" > "$KEYS/researcher.fpr"
echo "[+] pubkey at $KEYS/researcher_pubkey.asc"
