# DISCLOSE-MESH mail channel — AWS SES (BYO DKIM)

The Cloudflare Worker MTA path is dead: Cloudflare permanently blocks egress
port 25 from Workers, so we cannot self-host the SMTP send. The replacement is
**AWS SES SendRawEmail over HTTPS**, which works from any environment and lets
us keep our existing DKIM keypair instead of rotating to SES-managed DKIM.

## Files

| Path | Purpose |
|---|---|
| `scripts/mail/ses_send.py` | low-level sender, DKIM signs + SigV4 + SES `SendRawEmail` |
| `scripts/mail/template.txt` | RFC-5322 disclosure body, format-string slots |
| `scripts/mail/cw_check.sh` | sanity check: `GetSendQuota` + sandbox detection |
| `scripts/cascade/mass_mail_blast.py` | 4M-message fan-out with retry + DLQ |
| Worker `GET /api/admin/mta-queue/status` | queue depth, DLQ count, sample retries |

## Bring-your-own-credentials

Nothing activates until the operator pastes these into
`/Users/mkt/disclose-mesh/.env` (mode 600):

```
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
AWS_REGION=us-east-1
SES_FROM_DOMAIN=saviourr.org
SES_CONFIGURATION_SET=disclose-mesh-default     # optional
```

`ses_send.py --dry-run` works without any of these — it builds + DKIM-signs
the wire bytes locally so you can eyeball the message.

## Getting SES production access (one-time AWS console request)

New AWS accounts ship in **SES sandbox**: only verified addresses receive,
hard cap 200 messages/24h, 1 msg/sec. For a 4M-message blast you need
production access.

1. Sign in at AWS console → Region us-east-1 (cheapest + highest default
   limits) → "Amazon SES" → "Account dashboard".
2. Click "Request production access". Fill the form:
   - Mail type: **Transactional**
   - Website URL: `https://saviourr.org`
   - Use-case description: paste:
     > Coordinated vulnerability disclosure notifications. We send a single
     > inbound notification per affected domain to the standard role mailboxes
     > (security@, abuse@, hostmaster@, postmaster@) per ISO/IEC 29147 / CISA
     > CVD norms. Recipient list is generated from public DNS / scan data.
     > Each message contains a token URL with a two-stage proof-of-control
     > release gate; recipients can opt out by simply not engaging — we never
     > send a follow-up unless asked. Bounce/complaint handling is wired to
     > our SES configuration set + automated suppression.
   - Bounce/complaint handling: "Yes — auto-DLQ + suppression list".
   - Compliance: "Recipients are owners/operators of affected domains; this
     is one-shot good-faith security notification, not marketing."
3. Approval typically lands in 12–24 h. After approval, ramp gradually
   (start --rate 14, watch bounces in `cw_check.sh`, ramp to 200+/sec once
   reputation is clean).

Until approved, restrict your blast to verified domains you own (saviourr.org,
plus any test domains you verify in SES → "Verified identities").

## DKIM CNAME bypass — why we use BYO DKIM

SES offers **Easy DKIM** (3 CNAME records `*.dkim.amazonses.com`) so SES signs
on send, *or* **BYO DKIM** where you sign upstream and SES preserves your
`DKIM-Signature` header verbatim through `SendRawEmail`.

We chose BYO because:

1. We already published `dm-mta._domainkey.saviourr.org` TXT (RSA-2048 pub).
   Switching to Easy DKIM would require new CNAMEs and key rotation.
2. The disclosure manifest (`uam-1.json`) and `security.txt` reference our
   DKIM selector. Stable selector → stable trust trail.
3. If we later move off SES (Postmark, Mailgun, self-hosted Postfix on a VPS),
   the same key keeps working — recipients see continuous DKIM identity.

`ses_send.py::dkim_sign` does relaxed/relaxed canonicalization with SHA-256
over `From,To,Subject,Date,Message-ID,MIME-Version,Content-Type`. SES does
not strip or modify the header on `SendRawEmail`, so the recipient sees our
signature, validated against `dm-mta._domainkey.saviourr.org`.

## Drop-in alternative if SES is denied

If AWS denies production access (rare for transactional security mail, but
possible), swap providers in one place — the DKIM signer + template +
mass_mail_blast logic are provider-agnostic.

### Postmark

```python
# replacement for ses_send.ses_send_raw
def postmark_send_raw(raw_message, source, destination, *_, token):
    req = urllib.request.Request(
        "https://api.postmarkapp.com/email",
        data=json.dumps({
            "From": source, "To": destination,
            "Subject": "(see raw)",   # ignored when RawEmail used
            "TextBody": raw_message.decode(),
        }).encode(),
        headers={"X-Postmark-Server-Token": token,
                 "Accept":"application/json", "Content-Type":"application/json"})
    ...
```

Add `POSTMARK_SERVER_TOKEN=...` to `.env` and switch the import in
`mass_mail_blast.py`.

### Mailgun

`POST https://api.mailgun.net/v3/{domain}/messages.mime` with `multipart/form-data`
field `message=<raw>`. Auth = HTTP basic `api:<MAILGUN_API_KEY>`. Mailgun
preserves DKIM-Signature on `messages.mime` exactly like SES `SendRawEmail`.

### Self-hosted Postfix on a VPS (last resort)

Spin a $5 Hetzner VPS, `apt install postfix`, point HELO to `mta.saviourr.org`,
add SPF + DMARC, send via `lmtp:[127.0.0.1]:25`. Worse deliverability than
SES/Postmark/Mailgun — only use if all hosted providers refuse.

## Operational runbook

```sh
# 1. Smoke (no creds needed)
python3 scripts/mail/ses_send.py --dry-run --to ops@example.com \
    --subject test --body 'hi' | jq .

# 2. After pasting AWS creds
bash scripts/mail/cw_check.sh

# 3. Tiny live test (verified address only while in sandbox)
python3 scripts/mail/ses_send.py --to you@yourdomain.com \
    --subject 'SES smoke' --body 'live'

# 4. Full blast (production access required)
python3 scripts/cascade/mass_mail_blast.py \
    --tokens out/tokens.jsonl --rate 14 --dedup-by-mx

# 5. Watch the queue
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
    https://saviourr.org/api/admin/mta-queue/status | jq .
```

Bounce / DLQ records live under KV `INBOUND` with prefixes:

- `receipt:<token>:mta:<box>` — successful deliveries
- `mtaq:retry:<msgId>` — pending retries (max 3, exp backoff 60s/120s/240s)
- `mtaq:dlq:<msgId>` — gave up after 3 attempts
- `bounce:<msgId>` — terminal bounce snapshot for analysis

In dry-run, those writes go to `cascade-receipts/mtaq.log` instead.
