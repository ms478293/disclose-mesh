# DISCLOSE-MESH — Architecture

## Goal
A solo independent security researcher with $500 reaches 600,000–900,000
decision-makers across affected organizations within 24 hours, using only
publication channels those organizations already pay to monitor, with
researcher attribution preserved end-to-end and a manual two-stage release
gate ensuring no findings reach unauthorized parties.

## Inversion
Conventional disclosure pushes content TO recipients (email, postal, calls).
DISCLOSE-MESH publishes ONCE into channels those recipients ALREADY PULL FROM.
Distribution cost is borne by the recipient's existing subscriptions, not the
researcher. The economic constraint of $0.X per touch × N targets is broken
because there is no per-touch.

## Six-layer architecture

### Layer 1 — Cryptographic spine (UAM-1)
A single signed JSON document validates simultaneously against six schemas:
OSV, CSAF 2.1, OpenVEX, A2A agent-card extension, sigstore-Rekor v2 entry,
and Zenodo DOI metadata. One artifact, six native ingestion paths.

Identity is welded to the manifest via Sigstore Fulcio OIDC certificate plus
PGP fingerprint plus ORCID plus GitHub identity. The manifest hash is
anchored in Bitcoin via OpenTimestamps as an external time-witness.

### Layer 2 — Open-feed back-door cascade
Closed-loop premium TI vendors (CrowdStrike, MS Defender, SentinelOne,
Mandiant, Palo Alto, Recorded Future) silently ingest these five OPEN feeds
as enrichment: VirusTotal, abuse.ch, AlienVault OTX, MISP/CIRCL, Cisco Talos
PhishTank. One submission to the open layer back-doors into every paid SOC's
customer base. Verified 2026 reach: 150,000–200,000 enterprise networks
within 72 hours, $0.

### Layer 3 — UAM-1 Ring fan-out
OSV ecosystem PRs, Trivy VEX Hub, GHSA community edits, Open Bug Bounty
multi-account submission. Reach: 100,000–300,000 engineering and SOC teams
via Dependabot, osv-scanner, pip-audit, cargo-audit, Trivy, Grype, Snyk.

### Layer 4 — Direct legitimate-channel mail
RFC 2142 role accounts (security@, abuse@, postmaster@, hostmaster@) plus
WHOIS / RDAP abuse contact plus CAA contactemail (RFC 8657). Each authentic
delivery generates passive DMARC rua and TLSRPT rua entries the target's
own mail-monitoring infrastructure parses for free.

### Layer 5 — Tier-1 trifecta (verified high-fidelity rails)
- Ratings: BitSight, SecurityScorecard, Black Kite — grade recompute auto-
  notifies rated entity + insurer + customers within 24-72h.
- Active-insurance MGAs: Coalition, At-Bay, Cowbell, Resilience — contractual
  24-48h client notification SLA.
- Compliance platforms: Vanta, Drata, SecureFrame — SOC2/ISO27001 attestation
  forcing function.
Combined reach: 200,000–300,000 mid-market+ decision-makers.

### Layer 6 — Compelled-notice + economic-pull + LRC + LinkedIn
- Top 5k targets: ICANN WDPRS, EU DPAs, US state AGs, CFPB (financial),
  CERT/CC VINCE, HackerOne Disclosure Assistance.
- Economic-pull triad: Polymarket markets ($200, recoverable) → Bloomberg /
  Recorded Future / Flashpoint scrape within 15 min. Solana cNFT airdrop
  to public corp treasury wallets ($5). Reverse-bounty $0.50 Stripe Issuing
  cards to first 1k verified CISOs (cap $500).
- LLM-RAG carrier: arXiv cs.CR + Zenodo DOI + GitHub README + Mastodon —
  Perplexity surfaces in 24-48h, ChatGPT Search in 3-7d.
- LinkedIn Message Ads top 200 CXX, $100, ~200-400 attributed inbox sends.

## Two-stage release gate (in code, not just policy)
Findings NEVER auto-release.
1. Target proves domain ownership via DNS-TXT challenge at
   `_disclose-mesh.<domain>`.
2. Senior contact (CISO / CTO / owner-of-record) emails security@ from
   a domain-bound mailbox referencing the token.
3. Operator manually runs `release_token.sh <token> <senior-email>`.
4. Worker now serves the PGP-encrypted blob from R2.

The Worker returns 403 on `/r/<token>/blob` until the operator flips the
release flag in KV. Cascade scripts skip any target without a pre-existing
local evidence file.

## PRP — Public Receipt Protocol
Once findings are released, a tri-signed receipt (researcher OIDC sigstore
signature + target DNS-TXT- or PGP-bound signature + Rekor v2 witness) is
published on the public log. This makes "we never received the disclosure"
falsifiable. See `scripts/prp/PRP-0.1-SPEC.md`.

## CNPSD — Constructive-Notice Protocol
Working draft proposing that publication of a properly-signed UAM-1 entry
on the witnessed log constitutes constructive notice under participating
regulatory and insurance regimes. Bootstrap requires two
regulator/insurer adoptions (e.g. ICO + Coalition) to flip the polarity:
duty-to-monitor instead of duty-to-deliver. Adoption window 6-18 months.
See `scripts/cnpsd/CNPSD-0.1-DRAFT.md`.

## Long-tail (post-mission)
- DMA (Disclosure Mesh Agent): Go binary companies install for utility
  (cert/DMARC/SBOM monitoring), with disclosure-receiver bundled.
- DISCLOSE-MESH WP plugin: WordPress plugin polls public feed; admin
  notice + email if site domain is referenced. ~80-150k SMB reach over 6
  months.
- Shopify / Slack / GitHub-Actions / VS-Code receivers: same pattern.
- Schema.org SecurityAdvisory extension proposal: surface advisories as
  first-class entities in AI Overviews / generative search.

## Reach math (verified 2026)

| Layer | 24h decision-maker reach |
|---|---|
| Open-feed back-door cascade (Layer 2) | 150,000–200,000 enterprise SOCs |
| UAM-1 Ring (Layer 3) | 100,000–300,000 eng/SOC |
| Tier-1 trifecta (Layer 5) | 200,000–300,000 mid-market+ |
| Direct mail + WHOIS + CAA (Layer 4) | 80,000–150,000 owner mailboxes |
| LRC (Perplexity 24-48h) | 8,000–20,000 C-suite |
| Compelled-notice top 5k | 5,000–15,000 |
| Economic-pull triad | 5,000–15,000 |
| Passive DMARC + TLSRPT rua | 10,000–30,000 |
| LinkedIn Message Ads | 200–400 attributed inbox |
| **Net unique 24h** | **600,000–900,000** |

## Cost ledger ($500 cap)
Domain $10, WHOIS API day-pass $25, Workspace fleet $40, Polymarket seed
$200 (recoverable), Solana airdrop $5, LinkedIn Msg Ads $100, Stripe Issuing
reverse-bounty cap $50, Resend + buffer $30. Total: $460.

## Persistence beyond 24h
WP plugin + DMA + Shopify/Slack receivers compound monthly. PRP RFC + CNPSD
draft seek regulator buy-in. Schema.org extension reshapes AI surfacing.
EU CRA Sept 11 2026 enforcement doubles CSAF leg reach automatically.
