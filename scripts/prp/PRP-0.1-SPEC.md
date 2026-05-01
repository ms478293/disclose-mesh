# PRP-0.1 — Public Receipt Protocol for Coordinated Security Disclosure (Draft)

## Status
Draft. Solicits review.

## Problem
Coordinated-disclosure recipients can plausibly claim "we never received it."
Asymmetric information; defenders win by silence. PRP makes non-receipt falsifiable.

## Mechanism
On release of a per-target advisory, a tri-signed JSON receipt is published
on a witnessed append-only log (sigstore Rekor v2):

```
{
  "schema": "prp-0.1",
  "manifest_sha256": "sha256:<UAM-1 hash>",
  "token": "<HMAC-SHA256(secret, domain)[:32]>",
  "domain": "<verified domain>",
  "released_at": "<RFC 3339>",
  "researcher_sig": "<sigstore Fulcio OIDC blob signature>",
  "target_sig":     "<DNS-TXT-bound key OR PGP-signed reply body>",
  "witness_sig":    "<Rekor v2 inclusion proof>"
}
```

## Properties
1. **Cryptographic identity binding** — researcher via Fulcio OIDC; target via
   PGP from a domain-bound mailbox or DNS-TXT-bound key; witness via Rekor v2.
2. **Append-only public log** — receipt is a permanent public record; all
   parties may verify.
3. **Falsifiability** — any party claiming non-receipt can be falsified by
   pointing to the Rekor inclusion proof.
4. **Defensive utility for the receiver** — receipt is also evidence of
   cooperative behavior usable against shareholder / regulator / insurer
   inaction-liability.
5. **Privacy** — receipt body contains the domain and timestamp only; the
   advisory content stays out-of-band, encrypted to the receiver.

## Interaction with constructive notice
Combined with CNPSD (Constructive-Notice Protocol for Security Disclosure):
- Publication of UAM-1 = constructive notice (legal predicate).
- PRP receipt = consummated notice (verified two-way).
- The pair closes the loop.

## Implementation
Reference implementation at `scripts/prp/receipt.py`.

## Threat model
- A malicious researcher could publish receipts referencing domains that
  did not in fact reply. Mitigation: the `target_sig` field is mandatory
  before the witness signs — Rekor inclusion is conditioned on a verifiable
  target signature (DNS-TXT-bound key or PGP-signed mail).
- A malicious target could repudiate by claiming key compromise.
  Mitigation: the receipt timestamp + Rekor inclusion proof predates any
  later revocation; the witness is a third party.

## Open issues
- Standardize the DNS-TXT-bound key format (preferred over PGP, lower friction).
- Define receipt-revocation semantics for legitimate retractions.
- Witness diversity: support multiple witness logs (Rekor + private TUF).
