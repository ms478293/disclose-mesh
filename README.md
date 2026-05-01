# DISCLOSE-MESH

Solo-researcher coordinated-disclosure cascade. Six layers, $500 budget,
24-hour reach 600–900k decision-makers. Two-stage manual release gate.

```
┌────────────────────────────────────────────────────────────────────┐
│  PHASE 1  Infrastructure (target-agnostic, safe)                   │
│   - UAM-1 multi-schema cryptographic manifest                      │
│   - sigstore Fulcio + cosign + Rekor v2 inclusion proof            │
│   - Cloudflare Pages + Workers + R2 site, /r/<token> route         │
│   - DNS-TXT domain-ownership challenge                             │
│   - manual release gate (release_token.sh) after senior reply      │
│   - PGP per-target encryption pipeline (findings stay local)       │
├────────────────────────────────────────────────────────────────────┤
│  PHASE 2  Public-record spine                                      │
│   - Zenodo DOI + ORCID author binding                              │
│   - arXiv cs.CR submission                                         │
│   - GitHub repo + Mastodon infosec.exchange announcement           │
│   - OpenTimestamps Bitcoin anchor                                  │
│   - schema.org SpecialAnnouncement / SecurityAdvisory JSON-LD      │
│   - A2A agent-card on /.well-known/                                │
│   - llms.txt + security.txt                                        │
├────────────────────────────────────────────────────────────────────┤
│  PHASE 3  Open-feed back-door cascade ($0, 150-200k SOCs in 72h)   │
│   - VirusTotal + abuse.ch + AlienVault OTX + MISP + Cisco Talos    │
├────────────────────────────────────────────────────────────────────┤
│  PHASE 4  UAM-1 ring fan-out                                       │
│   - OSV ecosystem PRs + Trivy VEX Hub + GHSA + Open Bug Bounty     │
├────────────────────────────────────────────────────────────────────┤
│  PHASE 5  Direct legitimate-channel mail                           │
│   - role accounts + WHOIS/RDAP + CAA contactemail                  │
│   - generates passive DMARC rua + TLSRPT rua                       │
├────────────────────────────────────────────────────────────────────┤
│  PHASE 6  Tier-1 trifecta (verified high-fidelity)                 │
│   - BitSight + SecurityScorecard + Black Kite                      │
│   - Coalition + At-Bay + Cowbell + Resilience                      │
│   - Vanta + Drata + SecureFrame                                    │
├────────────────────────────────────────────────────────────────────┤
│  PHASE 7  Compelled-notice top 5k (legal-mandated SLAs)            │
│   - ICANN WDPRS + EU DPAs + state AGs + CFPB + CERT/CC + H1 VDP    │
├────────────────────────────────────────────────────────────────────┤
│  PHASE 8  Economic-pull triad                                      │
│   - Polymarket markets ($200, recoverable)                         │
│   - Solana NFT airdrop to crypto treasuries (~$5)                  │
│   - Reverse-bounty Stripe Issuing virtual cards (cap $50–500)      │
├────────────────────────────────────────────────────────────────────┤
│  PHASE 9  Top-tier deep-touch                                      │
│   - LinkedIn Message Ads, top 200 CXX ($100)                       │
├────────────────────────────────────────────────────────────────────┤
│  POST-MISSION                                                      │
│   - DISCLOSE-MESH WP plugin (SaaS-as-Carrier, SMB residual)        │
│   - PRP-0.1 reference impl (tri-signed receipts on Rekor)          │
│   - CNPSD-0.1 draft (constructive-notice protocol)                 │
└────────────────────────────────────────────────────────────────────┘
```

## Two-stage release gate

Findings NEVER auto-release.

1. Target proves domain ownership via DNS-TXT at `_disclose-mesh.<domain>`.
2. Senior contact (CISO / CTO / owner-of-record) emails `security@` from a
   domain-bound mailbox referencing the token.
3. Operator manually runs `bash scripts/release_token.sh <token> <senior-email>`.
4. Worker now serves the PGP-encrypted blob from R2.

## Files

```
.
├── README.md                       — this file
├── RUNBOOK.md                      — operator runbook
├── RUN_ALL.sh                      — end-to-end runner (dry by default)
├── .env.example                    — operator inputs template
├── manifest/
│   └── uam-1.schema.json           — UAM-1 multi-schema spec
├── scripts/
│   ├── preflight.sh
│   ├── setup_pgp.sh
│   ├── build_manifest.py
│   ├── sign_manifest.sh
│   ├── token_gen.py
│   ├── encrypt_reports.py
│   ├── load_tokens_to_kv.sh
│   ├── release_token.sh
│   ├── build_index_feed.py
│   ├── cascade/
│   │   ├── 01_open_feed_cascade.py
│   │   ├── 02_open_bug_bounty.py
│   │   ├── 03_role_account_mailer.py
│   │   ├── 04_tier1_trifecta.py
│   │   ├── 05_economic_pull_triad.py
│   │   ├── 06_compelled_notice.py
│   │   ├── 07_osv_csaf_vex.py
│   │   ├── 08_whois_rdap_scrape.py
│   │   ├── 09_caa_contactemail_scrape.py
│   │   ├── 10_linkedin_msg_ads.py
│   │   └── 11_lrc_publish.sh
│   ├── prp/
│   │   ├── PRP-0.1-SPEC.md
│   │   └── receipt.py
│   ├── cnpsd/
│   │   └── CNPSD-0.1-DRAFT.md
│   └── saas-carrier/wp-disclose-mesh/
│       ├── disclose-mesh.php
│       └── readme.txt
├── site/
│   ├── index.html
│   ├── llms.txt
│   ├── agent-card.json
│   └── securityadvisory.jsonld
└── worker/
    ├── wrangler.toml
    └── src/index.ts
```

## Cost ledger ($500 cap)

| Item | $ |
|---|---|
| Domain | 10 |
| Cloudflare / R2 / Workers | 0 |
| WHOIS API day-pass | 25 |
| Workspace fleet | 40 |
| Polymarket seed (recoverable) | 200 |
| Solana airdrop NFTs | 5 |
| LinkedIn Msg Ads | 100 |
| Stripe Issuing reverse-bounty cap | 50 |
| Resend transactional + buffer | 30 |
| **Total** | **460** |
