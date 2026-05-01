#!/usr/bin/env bash
# DISCLOSE-MESH end-to-end runner. Phase 1+2 self-execute.
# Phase 3-9 stay --DRY by default; flip --confirm only when:
#   (a) per-target evidence files exist in $EVIDENCE_DIR
#   (b) operator has reviewed jurisdictional fit
#   (c) findings DB exists locally (and stays local)
#
# Usage: bash RUN_ALL.sh   # dry plan
#        bash RUN_ALL.sh confirm   # live (after gate)

set -euo pipefail
ROOT=~/disclose-mesh
cd "$ROOT"

CONFIRM=""
[ "${1:-}" = "confirm" ] && CONFIRM="--confirm"

# -------- operator inputs (filled from $ROOT/.env) --------
[ -f .env ] || { echo "Missing $ROOT/.env. Copy .env.example and fill it."; exit 1; }
set -a; . ./.env; set +a
: "${RESEARCHER_NAME:?}"
: "${RESEARCHER_DOMAIN:?}"
: "${RESEARCHER_EMAIL:?}"
: "${ORCID:?}"
: "${SITE_BASE:?}"
: "${FROM_ADDR:=security@${RESEARCHER_DOMAIN}}"
: "${TARGETS_TXT:=$HOME/private/targets.txt}"
: "${EVIDENCE_DIR:=$HOME/private/evidence}"
: "${FINDINGS_DIR:=$HOME/private/findings}"
TJSONL="$ROOT/manifest/tokens.jsonl"

echo "==[1] preflight"
bash scripts/preflight.sh || true

echo "==[2] PGP + secret"
[ -f keys/researcher.fpr ] || RNAME="$RESEARCHER_NAME" REMAIL="$RESEARCHER_EMAIL" bash scripts/setup_pgp.sh

echo "==[3] manifest"
python3 scripts/build_manifest.py \
  --researcher-name "$RESEARCHER_NAME" \
  --orcid "$ORCID" \
  --pgp-fpr-file keys/researcher.fpr \
  --researcher-domain "$RESEARCHER_DOMAIN" \
  --site-base "$SITE_BASE" \
  --finding-class "${FINDING_CLASS:-site-config}" \
  --severity "${SEVERITY:-high}" \
  ${PASSIVE:+--passive}
MANIFEST_ID=$(python3 -c 'import json,sys;print(json.load(open("manifest/uam-1.json"))["manifest_id"])')
echo "manifest_id=$MANIFEST_ID"

echo "==[4] sigstore sign + Rekor"
[ -n "${SKIP_SIGN:-}" ] || bash scripts/sign_manifest.sh
[ -n "${SKIP_SIGN:-}" ] || ots stamp manifest/uam-1.json || true

echo "==[5] tokens"
[ -f "$TARGETS_TXT" ] || { echo "missing $TARGETS_TXT — operator must provide private target list"; exit 1; }
python3 scripts/token_gen.py --secret-file keys/researcher.secret --targets "$TARGETS_TXT" --out "$TJSONL"

echo "==[6] WHOIS / RDAP / CAA enrichment (rate-limited)"
python3 scripts/cascade/08_whois_rdap_scrape.py --targets-jsonl "$TJSONL"
python3 scripts/cascade/09_caa_contactemail_scrape.py --targets-jsonl "$TJSONL"

echo "==[7] Worker site (deploy)"
[ -n "${SKIP_DEPLOY:-}" ] || (cd worker && wrangler deploy)
[ -n "${SKIP_DEPLOY:-}" ] || bash scripts/load_tokens_to_kv.sh "$TJSONL" TARGETS

echo "==[8] public feed"
python3 scripts/build_index_feed.py --targets-jsonl "$TJSONL" --site-base "$SITE_BASE" --manifest-id "$MANIFEST_ID"

echo "==[9] PHASE 3-9 cascade ($([ -z "$CONFIRM" ] && echo DRY || echo LIVE))"
python3 scripts/cascade/01_open_feed_cascade.py \
  --targets-jsonl "$TJSONL" --site-base "$SITE_BASE" \
  --manifest-id "$MANIFEST_ID" --finding-class "${FINDING_CLASS:-site-config}" \
  --evidence-dir "$EVIDENCE_DIR" $CONFIRM

python3 scripts/cascade/02_open_bug_bounty.py \
  --targets-jsonl "$TJSONL" --site-base "$SITE_BASE" \
  --evidence-dir "$EVIDENCE_DIR" $CONFIRM

python3 scripts/cascade/03_role_account_mailer.py \
  --targets-jsonl "$TJSONL" --site-base "$SITE_BASE" \
  --from-addr "$FROM_ADDR" --pgp-fpr-file keys/researcher.fpr \
  --orcid "$ORCID" --evidence-dir "$EVIDENCE_DIR" $CONFIRM

python3 scripts/cascade/04_tier1_trifecta.py \
  --site-base "$SITE_BASE" --from-addr "$FROM_ADDR" \
  --pgp-fpr-file keys/researcher.fpr --orcid "$ORCID" \
  --targets-jsonl "$TJSONL" $CONFIRM

python3 scripts/cascade/06_compelled_notice.py \
  --targets-jsonl "$TJSONL" --site-base "$SITE_BASE" \
  --manifest-id "$MANIFEST_ID" --orcid "$ORCID"

python3 scripts/cascade/05_economic_pull_triad.py \
  --top-publicco "${TOP_PUBLICCO:-$HOME/private/top-publicco.txt}" \
  --top-crypto-treasury "${TOP_CRYPTO:-$HOME/private/top-crypto.txt}" \
  --site-base "$SITE_BASE" --manifest-id "$MANIFEST_ID" --orcid "$ORCID" || true

python3 scripts/cascade/10_linkedin_msg_ads.py \
  --top-domains "${TOP_DOMAINS:-$HOME/private/top-domains.txt}" \
  --site-base "$SITE_BASE" --orcid "$ORCID" || true

bash scripts/cascade/11_lrc_publish.sh

echo "==DONE.  Inbound flow active.  Use scripts/release_token.sh after senior reply."
