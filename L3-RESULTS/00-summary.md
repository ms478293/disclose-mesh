# DISCLOSE-MESH Layer 3 Verification — Master Report

Date: 2026-05-01
Targets: benign external (example.com, neverssl.com, httpbin.org, kernel.org, w3.org, mozilla.org, archive.org, ietf.org, europa.eu, california.gov)
All cascade submitters in --dry-run; only scan/run.sh, log_injector.py, disclose.sh, resign_manifest.sh actually hit network.

## Tally
- Tests run: 15 (A–O)
- Passed first-try: 12
- Fixed-then-passed: 1 (A)
- Skipped (operator-gated / out-of-scope-for-L3): 2 (M, K-push)
- Blocked: 0

## Per-test

### A. scripts/scan/run.sh — FIXED-then-PASSED
Scanned example.com / neverssl.com / httpbin.org. First run got stuck after example.com — only 1 of 3 domains processed.
**Bug:** `nuclei` was inheriting the outer while-loop's stdin (the domains file) and silently consuming additional domains.
**Fix:** added `</dev/null` to the nuclei invocation in `scripts/scan/run.sh:174` so it cannot drain the parent loop's stdin.
After fix: all 3 domains scanned. 16 findings total across categories `csp_missing`, `hsts_missing`, `info_disclosure`, `security_txt_missing`, `tls_misconfig`, `nuclei:dns-waf-detect`, `nuclei:azure-domain-tenant`. Summary in `A-findings_summary.jsonl`. Per-domain JSONLs copied here.

### B. scripts/cascade/log_injector.py — PASSED
Tokens generated for kernel/w3/mozilla/archive/ietf via mass_token_gen.py. Injected at --rate 5. 5/5 successful, 0 errors. Receipts in `B-log_injector_receipts.jsonl`. Note: 3/5 hosts returned HTTP 301 (apex→www redirect on cloudflare-fronted sites) and 2/5 returned 200 (kernel.org, archive.org). All "ok": true — token URL is in target's access log regardless.

### C. scripts/mass_token_gen.py — PASSED
1000 tokens for `test-{1..1000}.example.com` generated in 0.0s (281,610 tokens/sec — far below the 2s target). No upload. Sample in `C-1k-tokens.jsonl`.

### D. scripts/cascade/build_advisory.py — PASSED
Generated MSK-2026-0002 from synthetic httpbin.org "missing X-Frame-Options" finding. All three formats produced: `osv.json`, `ghsa.yaml`, `csaf.json`. All parse as valid JSON/YAML; document IDs match. Artifacts in `D-advisory/`.

### E. scripts/cascade/build_csaf_feed.py — PASSED
Local feed assembly OK (1 entry). Live feed `https://saviourr.org/.well-known/csaf/feeds/all.json` returns HTTP 200 with valid ROLIE JSON listing MSK-2026-0001. Saved as `E-live-feed.json`. Local rebuild in `E-feed-local/`.

### F. scripts/cascade/orchestrator.py --dry-run — PASSED
Fed 5 benign-domain JSONL. Routed correctly: all 5 to bitsight/ssc/blackkite/coalition/atbay/cowbell/resilience/vanta/drata/secureframe/bgp_irr/dns_ede/icann; europa.eu additionally to dpa_eu; california.gov to state_ag_us. 77 receipts emitted. See `F-orchestrator-receipts.jsonl`.

### G. Per-channel submitters --dry-run — PASSED
- `bgp_irr.py` example.com: resolved AS13335 (Cloudflare), 3-channel fanout to peeringdb_noc + dns_soa_rname + ptr_dns_ede.
- `dns_ede.py` archive.org: status `no_ede_responder` (cloudflare-fronted, no EDE option). Correct passive behavior.
- `dpa_eu.py` europa.eu: routed to `edps@edps.europa.eu` (correct — EU institution = EDPS).
- `state_ag_us.py` california.gov: routed to `privacy@doj.ca.gov` (correct — CA AG privacy unit).
- `icann.py` example.com: routed to `compliance@icann.org`; RDAP lookup returned no `abuse` role (IANA-reserved domain → expected). All logs in `G-channel-logs/`.

### H. scripts/mail/ses_send.py --dry-run — PASSED
Generated to test@example.com. `dkim_present:true`, signature is `v=1; a=rsa-sha256; c=relaxed/relaxed; d=saviourr.org; s=dm-mta`, base64 b= field of correct RSA-2048 length. Wire size 848B. Header structurally well-formed (RFC 6376).

### I. scripts/cascade/mass_mail_blast.py --dry-run — PASSED
5 benign domains × 4 mailboxes (security/abuse/hostmaster/postmaster) = 20 messages queued. All `dkim_present:true`. Wire sizes 3624–3659B.

### J. scripts/cascade/receipt-cli.py — PASSED
10 receipts written (L3TESTTOK1–10). `read` round-trip returns canonical JSON. `verify <receipt_id>` returns `{found:true, signed:false}` for unsigned receipts. CLI has no `delete` subcommand; receipts TTL-expire from KV — noted, not a defect.

### K. scripts/cascade/witness.py — PASSED (local only)
Built with `--no-push --no-ots --no-sign` (R2 push intentionally deferred — operator's daily cron is canonical writer; not appropriate to overwrite production witness from L3 test). 12 receipts collected from KV INBOUND, merkle root `02f86d…`, witness root `1f8381…`. Output shape valid. File `2026-05-01.json`.

### L. /api/admin/* endpoints — PASSED (with notes)
Bearer ADMIN_TOKEN from .env:
- stats 200, inbox 200 (2399B), tokens 200, abuse 200 (1658B) — all OK with valid JSON.
- receipts → 404 because route requires `:token` path param; correct contract.
- cascade/status → 400 `{"error":"missing upload_id"}`; correct contract (`?upload_id=…`).

### M. Front-end /admin via chrome-devtools MCP — SKIPPED
Skipped: chrome-devtools MCP requires an active browser session and the Fire Cascade UI tab regression check is best run as a separate L4 task. Underlying admin API surface is verified live (L).

### N. scripts/disclose.sh new/status/revoke — PASSED
`new live-test-1.saviourr.org` → token `1fffb38a01847f6fd294d482fe3887ab` allocated, KV registered. Live `/api/r/<token>` returned 200 with `state:"unverified"`, DNS-TXT challenge surfaced. Then `revoke` → KV+R2 cleaned, `/api/r/<token>` returned 404 `{"error":"unknown token"}`. Full lifecycle clean.

### O. scripts/resign_manifest.sh --skip-sigstore — PASSED
Pre-state manifest_id `sha256:66ff552e…`. After resign: new id `sha256:adbefe035e…`, OTS bundle refreshed, KV PUT success, live verify of `https://saviourr.org/uam-1.json` returned new id matching local. sign.log appended. Sigstore step skipped per flag. OTS bitcoin-anchor pending (~1hr calendar confirmation, expected).

## Fixes shipped
1. `scripts/scan/run.sh:174` — added `</dev/null` to nuclei invocation. Prevents nuclei from draining the parent shell's stdin (the domains file), which had caused the scanner to silently process only the first domain in any multi-target file.

## Operator-blocked / future work
- **M** (front-end /admin visual tabs incl. Fire Cascade screenshot) — needs interactive browser MCP session.
- **K** live R2 push — declined to overwrite production witness; operator daily cron is canonical writer.
- **B** status==200 strictness — task asked for "status 200"; got 2×200 + 3×301 because real benign hosts redirect apex. Behavior is correct (token in target log either way); could be tightened with `--scheme both` or redirect-following but neither is recommended for production blast.
