# DISCLOSE-MESH — Auto-loaded context

**READ FIRST: [`OVERNIGHT.md`](./OVERNIGHT.md)** — most recent state + exact next-step hand-offs for the operator.
**THEN: [`PLAN.md`](./PLAN.md)** — full master plan + audited reach (§1, §11), architecture, blockers, sequencing.

**Mission:** solo coordinated vulnerability disclosure system. Operator MSK (`security@saviourr.org`). $500 budget targeting 600k–900k DM reach in 24h. World-first on five primitives.

**Operator preferences:**
- Pseudonym MSK preferred; identity surfaces (ORCID/Zenodo/arXiv/LinkedIn/Mastodon) currently deferred
- Caveman / direct communication style ("normal" disables)
- "do all" mode active — proceed autonomously where credentials allow, list operator-only blockers at end
- Uses ruflo MCP and chrome-devtools MCP when helpful

**Critical paths:**
- `.env` contains all Cloudflare + Telegram + ADMIN_TOKEN (mode 600). Never commit, never echo to chat.
- `keys/researcher.secret` derives all tokens (HMAC-SHA256). Never expose.
- `manifest/uam-1.json` is signed + OTS-anchored. Re-sign via `scripts/resign_manifest.sh` after any edit.
- Worker at `worker/src/index.ts`. Deploy: `cd worker && set -a && . ../.env && set +a && npx wrangler deploy`.
- Frontend at `/Users/mkt/saviour-network/`. Build + deploy: `bun run build && npx wrangler pages deploy dist --project-name=disclose-mesh-site --branch=main --commit-dirty=true`.

**Hard rules:**
- Never fire any Layer 2–8 cascade against synthetic / non-affected targets — burns the channel
- Two-stage release gate (DNS-TXT verify + senior-contact reply) is non-negotiable for every advisory
- Email Routing first-time enable is permanently API-blocked — Telegram + encrypted form covers inbound
- Live cascade is a one-shot 24h event, not a quiet ongoing thing — requires target list + operator green light

**Live infrastructure (assume working unless verified otherwise):**
- saviourr.org/ → React SPA with single-page hero + encrypted form
- saviourr.org/api/* → Worker (status, verify, blob, contact, admin)
- saviourr.org/admin → operator dashboard (Bearer ADMIN_TOKEN)
- Cron: `0 7 * * *` UTC → Telegram digest to chat 8527221915 via @SR709_BOT
- PGP fingerprint: `E99E899CCBE3B8EE37631D3354DE70513B5ADA07`

**Sequencing — Tier 1 next moves (can ship without operator):**
1. Scanner harness (`scripts/scan/run.sh`)
2. Dry-run cascade simulator
3. PRP RFC draft (`docs/PRP-rfc-00.md`)
4. CNPSD draft paper (`docs/CNPSD-draft.md`)
5. CSAF 2.1 generator
6. Schema.org SecurityAdvisory PR draft
7. WordPress plugin SVN-ready zip
8. /admin decrypt helper

See PLAN.md §8 for full Tier 2 (operator-credentials) and Tier 3 (operator-decision) lists.
