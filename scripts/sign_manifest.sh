#!/usr/bin/env bash
# Sign UAM-1 with sigstore (Fulcio OIDC) and append Rekor inclusion proof.
# Outputs: manifest/uam-1.signed.json + manifest/uam-1.bundle
set -euo pipefail
DIR=~/disclose-mesh/manifest
cd "$DIR"

if ! command -v cosign >/dev/null; then
  echo "install cosign: brew install cosign" ; exit 1
fi

if [ ! -f uam-1.json ]; then
  echo "build uam-1.json first (scripts/build_manifest.py)"; exit 1
fi

cosign sign-blob --yes --bundle uam-1.bundle uam-1.json
echo "[+] signed: $DIR/uam-1.bundle"
echo "[+] verify with: cosign verify-blob --bundle uam-1.bundle uam-1.json --certificate-identity <oidc-email> --certificate-oidc-issuer <issuer>"
