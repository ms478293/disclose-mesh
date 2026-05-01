# DISCLOSE-MESH — operator runbook

Two-stage release gate, by design:
1. Target proves domain ownership via DNS-TXT challenge at `_disclose-mesh.<domain>`.
2. Senior contact (CISO/CTO/owner-of-record) emails `security@<researcher_domain>` from a domain-bound mailbox referencing the token.
3. Operator runs `release_token.sh <token> <contact-email>`. ONLY THEN does the Worker serve the encrypted blob.

No findings ever leave the researcher's machine before step 3.

## Pre-flight

- [ ] Domain registered (researcher root)
- [ ] Cloudflare account, `wrangler login`
- [ ] R2 bucket: `wrangler r2 bucket create disclose-mesh-reports`
- [ ] KV namespaces:
      `wrangler kv:namespace create VERIFIED`
      `wrangler kv:namespace create TARGETS`
      paste the IDs into `worker/wrangler.toml`
- [ ] `bash scripts/setup_pgp.sh` (creates key + 32-byte HMAC secret)
- [ ] ORCID id, Zenodo, Mastodon (infosec.exchange), GitHub, sigstore OIDC identity ready
- [ ] `brew install cosign jq gpg`, `npm i -g wrangler`

## Phase 1 — infra (target-agnostic, safe to run now)

```sh
# 1. PGP + secret
bash scripts/setup_pgp.sh

# 2. Build manifest skeleton (publish-able even before targets are loaded)
python3 scripts/build_manifest.py \
  --researcher-name "Real Name" \
  --orcid "0000-0000-0000-0000" \
  --pgp-fpr-file ~/disclose-mesh/keys/researcher.fpr \
  --researcher-domain "your-domain.example" \
  --site-base "https://your-domain.example" \
  --finding-class "site-config" \
  --severity high \
  --passive

# 3. Sign with sigstore (Fulcio OIDC, GitHub or Google identity)
bash scripts/sign_manifest.sh

# 4. Deploy worker (no targets yet — site live, /uam-1.json public)
cd worker && wrangler deploy
```

## Phase 2 — public-record spine

- Zenodo: upload `manifest/uam-1.json` + `manifest/uam-1.bundle`. Mint DOI bound to ORCID.
- arXiv cs.CR: submit short note (24h moderation typical).
- GitHub repo `disclose-mesh` with README + manifest + bundle.
- OpenTimestamps: `ots stamp manifest/uam-1.json`
- Mastodon (infosec.exchange) + LinkedIn personal post linking DOI.
- security.txt + llms.txt + agent-card.json published from Worker.

## Phase 3 — load targets (target-aware; gate-confirmed required)

```sh
# tokens.txt is your private list (one domain per line); never published.
python3 scripts/token_gen.py \
  --secret-file ~/disclose-mesh/keys/researcher.secret \
  --targets ~/private/tokens.txt \
  --out ~/disclose-mesh/manifest/tokens.jsonl

# upload tokens to KV (only domain + challenge per token; no findings)
bash scripts/load_tokens_to_kv.sh
```

## Phase 4 — encrypt finding blobs locally (NEVER auto-uploaded)

```sh
# findings/<domain>.json must already exist locally.
python3 scripts/encrypt_reports.py \
  --tokens-jsonl ~/disclose-mesh/manifest/tokens.jsonl \
  --findings-dir ~/private/findings \
  --out-dir ~/disclose-mesh/reports \
  --fpr-file ~/disclose-mesh/keys/researcher.fpr

# Push encrypted blobs to R2 (still gated by Worker; not auto-served)
cd ~/disclose-mesh
for f in reports/*.asc; do
  wrangler r2 object put "disclose-mesh-reports/$(basename $f)" --file="$f"
done
```

## Phase 5 — channel cascade (only after gate confirmed)

Run only with per-target evidence. See ARCHITECTURE.md (deferred file) for the full open-feed + tier-1-trifecta + UAM-1 ring + economic-pull triad scripts.

## Inbound flow (manual)

1. Target finds token URL via probe → visits `/r/<token>` → sees verify instructions.
2. Target publishes DNS-TXT → POST `/r/<token>/verify` flips `VERIFIED:v:<token>`.
3. Senior contact emails `security@<researcher_domain>` from domain-bound mailbox referencing token.
4. Operator confirms reply is from a senior, then runs:

```sh
bash scripts/release_token.sh <token> <senior_contact_email>
```

5. Worker now serves PGP-encrypted blob at `/r/<token>/blob`.

## Receipt (PRP draft, manual until ref impl ships)

For each release, append to a public Rekor entry:

```sh
echo "{\"manifest\":\"<id>\",\"token\":\"<tok>\",\"domain\":\"<d>\",\"contact\":\"<email>\",\"released_at\":\"<ts>\"}" \
  | cosign attest-blob --predicate - --type custom --bundle receipts/<token>.bundle <(echo dummy)
```

The Rekor inclusion proof is the public, witnessed receipt.

## Cost ledger (today)

- Domain: $10
- Cloudflare: $0
- WHOIS API day-pass (when Phase 5 fires): $25
- Workspace fleet: $40
- Polymarket seed (recoverable): $200
- Solana airdrop: $5
- LinkedIn Msg Ads: $100
- Stripe Issuing reverse-bounty cap: $50
- Resend + buffer: $30
- **Total: $460** (under $500)
