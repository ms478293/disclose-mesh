# DISCLOSE-MESH disaster recovery runbook

If the operator account or any vendor account is compromised / suspended,
follow this in order. Goal: restore full operations on a clean account
within ~30 minutes.

## 1. Triage — what's down?

```
curl -sI https://saviourr.org/healthz   # if 200: Worker fine
curl -sI https://saviourr.org/          # if 200: Pages fine
dig +short saviourr.org @1.1.1.1        # confirm DNS resolves
```

Identify which provider is broken: Cloudflare (DNS/Worker/Pages), Resend
(email), Telegram (bot), AWS (SES — irrelevant for replies).

## 2. Cloudflare account suspended

**Symptom:** dashboard shows "account under review" or DNS stops resolving.

1. Open new CF account on a different email (not @saviourr.org)
2. Add saviourr.org as new zone
3. Update nameservers at registrar (saviourr.org's registrar)
4. Re-import DNS from `backup/dns-saviourr-latest.json`:
   ```bash
   cd /Users/mkt/disclose-mesh
   python3 scripts/restore/dns-import.py backup/dns-saviourr-latest.json $NEW_ZONE_ID $NEW_API_TOKEN
   ```
5. Re-deploy Worker:
   ```bash
   cd worker
   set -a && . ../.env && set +a
   # update CLOUDFLARE_ACCOUNT_ID + CLOUDFLARE_API_TOKEN in .env
   npx wrangler deploy
   ```
6. Re-deploy Pages:
   ```bash
   cd /Users/mkt/saviour-network
   bun run build
   npx wrangler pages deploy dist --project-name=disclose-mesh-site --branch=main --commit-dirty=true
   ```

## 3. Resend account banned

**Symptom:** auto-replies stop reaching recipients; 429 or 403 from Resend API.

1. Sign up at [Postmark](https://postmarkapp.com) (free 100/mo; paid $15/mo)
2. Add saviourr.org as sending domain → get DKIM CNAMEs
3. Update DNS in Cloudflare:
   - Add Postmark DKIM CNAMEs
   - Update SPF: `v=spf1 include:spf.mtasv.net include:_spf.mx.cloudflare.net ~all`
   - Keep DMARC unchanged (already strict)
4. Update `.env`:
   ```
   RESEND_API_KEY=  (clear)
   POSTMARK_TOKEN=...
   ```
5. Update `worker/src/index.ts` — replace `https://api.resend.com/emails` with
   `https://api.postmarkapp.com/email` and adjust auth header
6. Re-deploy Worker
7. (optional) Update gmail "Send mail as" → SMTP `smtp.postmarkapp.com:587`

## 4. Telegram bot banned

**Symptom:** `getMe` returns "Bot was deleted" or webhook stops firing.

1. Open Telegram → @BotFather → `/newbot` → name `saviourr_disclose_2`
2. Set token in `.env` as `TELEGRAM_BOT_TOKEN`
3. Re-run setup script:
   ```bash
   bash scripts/setup/configure_telegram_bot.sh
   ```
   (This sets description, commands, name, webhook with secret)
4. Update Pages site to point chip at `@<new_handle>`
5. Re-deploy Pages

## 5. Domain registrar lost / hijacked

**Symptom:** WHOIS shows different registrant; DNS NS changed.

1. Contact registrar abuse desk with proof of ownership (PGP key matches
   key-id in original WHOIS history; old payment method receipts; DNS-TXT
   challenge from before takeover)
2. While waiting: pivot to backup domain. Set up `saviourr.security` /
   `disclose-mesh.org` (held in reserve) with same Worker + Pages
3. Update existing form/email/Telegram links to point at backup
4. Re-issue UAM-1 manifest signed by same PGP key, update token URLs

## 6. Operator gmail compromised

**Symptom:** unusual login alert; mail forwarding rules added you didn't
create; Resend "Send as" verification email arrives unprompted.

1. Immediately revoke all sessions at https://myaccount.google.com/security
2. Change gmail password
3. Enable hardware key MFA (Yubikey)
4. Review CF Email Routing rules — confirm `security@` still forwards to gmail
5. Audit Resend / AWS / Cloudflare account — change passwords, audit access logs
6. Rotate `ADMIN_TOKEN` in `.env` + `worker/wrangler.toml`, redeploy

## 7. PGP private key leaked

**Symptom:** suspicious signed manifest published; advisory blob decrypted
by unauthorized party.

1. Generate new PGP key pair offline
2. Update `.well-known/openpgpkey/researcher.asc` to NEW public key
3. Publish revocation cert for old key on keyservers
4. Re-sign UAM-1 manifest with new key
5. Update `PGP_FPR` constant in `worker/src/index.ts` + `scripts/cascade/_common.py`
6. Re-deploy worker + frontend
7. Notify all open disclosure threads — issue new ticket

## 8. Backup files location

All backups in `/Users/mkt/disclose-mesh/backup/`:
- `dns-saviourr-latest.json` — full DNS export
- `tg-bot-info.json`, `tg-description.json`, `tg-commands.json`, `tg-name.json`, `tg-webhook.json` — Telegram bot config
- `resend-domains.json` — Resend domain list (DKIM tokens)

Re-export periodically:
```bash
bash scripts/setup/backup_all.sh
```

## 9. Critical contacts

- Cloudflare support: dashboard → Support tab
- Resend support: support@resend.com
- Telegram: @BotSupport
- Domain registrar abuse: see WHOIS contact

## 10. Pre-shutdown checklist (if you're voluntarily winding down)

- Revoke all API keys (CF, Resend, AWS, Telegram, OTX, URLscan, etc.)
- Export final UAM-1 manifest with revocation marker
- Publish final advisory feed
- Set DMARC to `p=reject` already-active; don't disable until 6 months idle
- Set 410 Gone on saviourr.org/api/* endpoints
- Keep PGP key offline; don't destroy (still needed to verify any historical advisories)
