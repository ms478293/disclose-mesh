# Security policy

If you believe you've found a security issue in DISCLOSE-MESH itself:

1. Email **security@disclose-mesh.example** (PGP key fingerprint published
   in `/uam-1.json` once the operator deploys their own instance).
2. Include a reproducible proof-of-concept.
3. Allow 90 days for coordinated disclosure.

For findings about DOWNSTREAM organizations, this is the wrong project —
this is the framework for distributing those, not a target inbox.

## Researcher PGP fingerprint
Published in `/uam-1.json` `researcher.pgp_fingerprint` once you've run
`scripts/setup_pgp.sh`.

## Sigstore identity
The manifest is signed via Sigstore Fulcio OIDC (gmail or GitHub). Verify
with:

```sh
cosign verify-blob \
  --bundle manifest/uam-1.bundle \
  --certificate-identity <your-oidc-email> \
  --certificate-oidc-issuer <issuer-url> \
  manifest/uam-1.json
```
