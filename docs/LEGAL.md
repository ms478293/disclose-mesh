# DISCLOSE-MESH — Legal posture

This document is a working summary, not legal advice. Operators must consult
counsel in their jurisdiction.

## Vulnerability discovery
DISCLOSE-MESH assumes the underlying findings were obtained via PASSIVE
observation (no unauthorized access, no exploitation, no data exfiltration).
Passive observation is broadly defensible:

- US: post-Van Buren v. United States (2021), CFAA narrowed; passive
  scanning of publicly-exposed services is legal.
- UK: Computer Misuse Act 1990 — passive observation of public surfaces is
  not unauthorized access.
- EU: GDPR concerns are about processing personal data, not vulnerability
  discovery; passive observation generally acceptable.

If your finding required active probing, exploitation, or any access not
intended by the operator, DO NOT use this stack. Engage counsel and file
through CERT/CC or a national CSIRT instead.

## Mass submission to TI feeds
VirusTotal, abuse.ch, OTX, MISP, and Talos all explicitly accept third-party
researcher submissions. Their terms permit good-faith coordinated disclosure.
Mass false reporting is forbidden by their terms; gating cascade scripts on
per-target evidence preserves good-faith status.

## Regulatory complaints
Compelled-notice channels (ICANN WDPRS, EU DPAs, US state AGs, CFPB) are
intended for substantive complaints. Filing without genuine jurisdictional
fit and authentic facts is potentially abusive. The compelled-notice script
generates DRAFT dossiers only; operator review is mandatory.

## Sender authentication
Cold mass email at scale risks CAN-SPAM (US), CASL (Canada), GDPR (EU
soft-opt-in only for existing relationships), PECR (UK). Mitigations
implemented:
- RFC 2142 role accounts (security@, abuse@, postmaster@) are exempt under
  most regimes for security disclosure purposes.
- Each email contains opt-out instructions and List-Unsubscribe header.
- Personalized per-target content (not bulk identical) reduces spam-trap risk.
- Authenticated SPF/DKIM/DMARC required at sender.
- Volume capped to ~5/sec/target.

## Cryptocurrency mechanisms
Solana cNFT airdrops with metadata pointing to a non-coercive advisory page
are speech, not extortion. Polymarket conditional markets on materially-
disclosable corporate events are public-interest activity in the US for
non-US-resident users; Polymarket geo-blocks US.

## LinkedIn Message Ads
TOS-compliant when ad copy avoids trademark misuse. Bid floor $0.50/send
at $100 cap = ~200 deliveries.

## Stripe Issuing virtual cards as proof-of-acknowledgment
$0.50 cards are below de-minimis inducement thresholds. Frame as proof-of-
ack, not payment. Cap $500 total.

## Data residency
All researcher infrastructure runs on Cloudflare global network. Per-target
encrypted blobs in R2 are PGP-encrypted; even Cloudflare cannot decrypt.
Researcher's local findings never leave the researcher's machine.

## Receipt log
Sigstore Rekor v2 is operated by sigstore.dev (Linux Foundation
public-good). Inclusion proofs are cryptographically verifiable and
witnessed.
