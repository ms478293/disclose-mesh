.PHONY: help preflight pgp manifest sign tokens deploy feed test clean dry live receipt

ROOT := $(shell pwd)

help:
	@grep -E '^[a-zA-Z_-]+:.*?##' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?##"}{printf "  \033[36m%-12s\033[0m %s\n",$$1,$$2}'

preflight: ## Check tooling + scaffolding
	@bash scripts/preflight.sh

pgp: ## Generate researcher PGP key + HMAC secret
	@bash scripts/setup_pgp.sh

manifest: ## Build UAM-1 manifest (uses .env)
	@. ./.env; python3 scripts/build_manifest.py \
	  --researcher-name "$$RESEARCHER_NAME" \
	  --orcid "$$ORCID" \
	  --pgp-fpr-file keys/researcher.fpr \
	  --researcher-domain "$$RESEARCHER_DOMAIN" \
	  --site-base "$$SITE_BASE" \
	  --finding-class "$${FINDING_CLASS:-site-config}" \
	  --severity "$${SEVERITY:-high}" \
	  $${PASSIVE:+--passive}

sign: ## Sign manifest with sigstore + Rekor + OpenTimestamps
	@bash scripts/sign_manifest.sh
	@ots stamp manifest/uam-1.json || true

tokens: ## Generate per-target tokens from $$TARGETS_TXT
	@. ./.env; python3 scripts/token_gen.py \
	  --secret-file keys/researcher.secret \
	  --targets "$$TARGETS_TXT" \
	  --out manifest/tokens.jsonl

deploy: ## Deploy Cloudflare Worker + load tokens to KV
	@cd worker && wrangler deploy
	@bash scripts/load_tokens_to_kv.sh manifest/tokens.jsonl TARGETS

feed: ## Build public DISCLOSE-MESH feed (consumed by WP plugin / DMA)
	@. ./.env; MID=$$(python3 -c 'import json; print(json.load(open("manifest/uam-1.json"))["manifest_id"])'); \
	  python3 scripts/build_index_feed.py \
	  --targets-jsonl manifest/tokens.jsonl \
	  --site-base "$$SITE_BASE" \
	  --manifest-id "$$MID"

test: ## Run pytest unit tests
	@python3 -m pytest tests/ -v

dry: ## Full DRY end-to-end preview
	@bash RUN_ALL.sh

live: ## Full LIVE cascade — requires evidence per target
	@bash RUN_ALL.sh confirm

receipt: ## Sign a PRP receipt for a released token  (TOKEN=, DOMAIN=)
	@python3 scripts/prp/receipt.py --token "$(TOKEN)" --domain "$(DOMAIN)" --sign

clean: ## Remove generated artifacts (NOT keys, NOT private/)
	@rm -rf manifest/tokens.jsonl manifest/whois manifest/caa manifest/cascade.log \
	  manifest/obb.log manifest/mailer.log manifest/tier1.log manifest/release.log \
	  manifest/receipts manifest/economic manifest/compelled manifest/linkedin \
	  manifest/advisories site/feed.v1.json
	@echo "[+] cleaned generated state"
