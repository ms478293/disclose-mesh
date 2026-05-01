# DISCLOSE-MESH — Threat model

## Assets to protect
1. Per-target findings (35M data points, never auto-released).
2. Researcher identity / private keys.
3. Token ↔ domain mapping (privacy of which orgs are affected).
4. Receipt log integrity.

## Adversaries
- **Hostile actor reading the public spine** — gains nothing because
  the spine names no targets and contains no findings.
- **Mass-defamation attempt by impostor** — defeated by Sigstore Fulcio
  OIDC binding + Rekor inclusion proof + ORCID author + PGP fingerprint.
  The manifest is the only authoritative artifact.
- **Spam/abuse classifiers on submission platforms** — defeated by
  per-target evidence gating; no submission fires without reproducible
  evidence on disk.
- **Target denying receipt** — defeated by PRP tri-signed receipt on the
  public Rekor log, indistinguishable from forging Rekor itself.
- **Operator key compromise** — mitigated by 2-year key expiry, sigstore's
  short-lived certs, and out-of-band revocation through ORCID + GitHub.
- **R2 bucket exfiltration** — blobs are PGP-encrypted at rest; only the
  researcher's PGP key can decrypt; Worker enforces the manual release gate.
- **Worker compromise** — Worker holds no plaintext findings; can only
  serve already-encrypted blobs and only when KV release flag is set.
- **Phishing impersonation** — defenders verify researcher identity via
  any of: ORCID profile, PGP fingerprint, Sigstore Fulcio cert, Zenodo
  DOI page, GitHub repo, Mastodon profile, manifest hash on Rekor.

## Privacy invariants
- Public feed contains ONLY hashed domain identifiers (sha256 of lowercase
  apex). Plaintext target list never appears in any public artifact.
- Per-target token is HMAC-SHA256(researcher_secret, domain). Without the
  secret, tokens cannot be enumerated from domain lists.
- Token URL is revealed only via the per-channel probe to that specific
  target. A domain owner cannot probe other tokens.
- DNS-TXT challenge value is sha256(token), so adversaries who learn a
  token cannot reverse-engineer other tokens.

## Misuse resistance
- Cascade scripts run DRY by default; live mode requires explicit `--confirm`.
- Cascade scripts skip any target without local evidence file. Mass-spam
  not possible without first generating evidence per target.
- Compelled-notice script generates DRAFT dossiers only; operator must
  review jurisdictional fit and authentic facts before filing.
- Token release requires a post-verification, post-reply, manual operator
  command. The Worker has no auto-release path.

## Recovery
- Lost PGP key: rotate, re-issue manifest with new fingerprint, append
  revocation cert to the previous one in Rekor.
- Lost HMAC secret: tokens are no longer reproducible; outstanding tokens
  remain valid until expiry; re-issue a new manifest with fresh tokens.
- R2 corruption: re-encrypt from local findings (which never left the
  researcher's machine) and re-upload.
