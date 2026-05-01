# CNPSD-0.1 — Constructive-Notice Protocol for Security Disclosure (Draft)

## Status
Working draft. Solicits regulator and insurer review.

## Problem
Coordinated disclosure framed as a delivery problem fails at scale: solo
researchers cannot deliver to N targets within constraint envelopes.

But in law, parallel problems were solved with **constructive notice**:
publication in a designated public register *is* notice, regardless of
whether the recipient reads it. UCC filings, SEC EDGAR, land-records
gazettes, court-clerk publication — all work this way.

CT logs already work this way for cert issuance. Publication = notice.

## Proposal
A WORM public register specifically for cryptographically-signed vulnerability
disclosures (UAM-1 entries, witness-signed, append-only, queryable) whose
defining property is:

> Publication of a properly-signed disclosure entry tagged to a target
> identifier constitutes **constructive notice** to that target under
> participating regulatory and insurance regimes.

## Bootstrap path
Acceptance by two regulators / insurers cascades:

- **EU DPA** — Information Commissioner's Office (UK), CNIL (FR),
  one of: Garante (IT), AEPD (ES), DPC (IE), BfDI (DE).
- **US** — CISA, FTC Bureau of Consumer Protection, or one US state AG.
- **Cyber-insurance MGA** — Coalition, At-Bay, Cowbell, or Resilience —
  publicly stating "publication in CNPSD is treated as receipt of credible
  third-party notice for the purpose of the active-monitoring clause."

Once two adopters accept, the duty-to-monitor flips the polarity. Owners
must monitor or accept liability for inaction.

## Technical substrate
- UAM-1 multi-schema cryptographic manifest (already specified).
- Sigstore Rekor v2 transparency log (witnessed, append-only) as the register.
- Optional: dedicated CNPSD log shard maintained by a 501(c)(3) operator.

## Privacy
The register never publishes the affected-target list nor finding content.
Only a token-keyed entry per advisory: domain hash, manifest hash, time.
A target seeking confirmation queries the register privately by hashing
their own domain.

## Comparison with constructive-notice precedents
| Domain | Register | Notice property |
|---|---|---|
| Securities | SEC EDGAR | Filings are public notice to investors |
| Real property | County recorder | Recordation is constructive notice to all |
| Commercial finance | UCC-1 | Filing is notice to subsequent creditors |
| Cert issuance | CT logs (RFC 6962) | Inclusion is notice to relying parties |
| Vuln disclosure | **CNPSD** | Inclusion is notice to affected target |

## Open issues
- Adoption timeline: 6–18 months realistic.
- Jurisdictional variation: multiple regulators may need parallel acceptance.
- Bad-faith filings: CNPSD must define abuse, slashable-bond economics,
  challenge mechanism (analogous to UCC-3 amendments / corrections).
