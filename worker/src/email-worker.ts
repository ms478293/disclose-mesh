// Cloudflare Email Worker — auto-routes inbound replies to security@<researcher_domain>.
// Behaviors:
//   - parses subject + body for token reference
//   - if sender domain matches the token's target (after DNS-TXT verification),
//     and body contains a senior-role marker, writes to KV INBOUND for operator review
//   - never auto-releases; only flags candidates
//
// Configure in wrangler.toml:
//   [[email_consumer]]   = { destination_address = "security@<your-domain>" }
//   [vars] RESEARCHER_DOMAIN = "<your-domain>"
//   [[kv_namespaces]]    INBOUND, TARGETS, VERIFIED

import PostalMime from "postal-mime";

export interface Env {
  TARGETS: KVNamespace;
  INBOUND: KVNamespace;
  VERIFIED: KVNamespace;
}

const TOKEN_RE = /\b([a-f0-9]{32})\b/;
const SENIOR_RE = /(CISO|CSO|CTO|CEO|founder|owner|director\s+of\s+security|head\s+of\s+security|VP[, ]+security|chief)/i;

export default {
  async email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext) {
    const raw = await new Response(message.raw).arrayBuffer();
    const parsed = await PostalMime.parse(raw as ArrayBuffer);
    const subject = parsed.subject || "";
    const body = (parsed.text || parsed.html || "").toString();
    const fromEmail = parsed.from?.address?.toLowerCase() || "";
    const fromDomain = fromEmail.split("@").pop() || "";
    const tokenMatch = (subject + " " + body).match(TOKEN_RE);
    const seniorMatch = body.match(SENIOR_RE);
    const pgpSigned = body.includes("BEGIN PGP SIGNED MESSAGE") || body.includes("BEGIN PGP SIGNATURE");

    if (!tokenMatch) return;
    const token = tokenMatch[1];
    const targetMeta = await env.TARGETS.get(`tok:${token}`, { type: "json" }) as
      { domain: string; challenge: string } | null;
    if (!targetMeta) return;

    const senderMatchesTarget = fromDomain === targetMeta.domain || fromDomain.endsWith("." + targetMeta.domain);
    const verified = await env.VERIFIED.get(`v:${token}`);
    const candidate = {
      received_at: new Date().toISOString(),
      from: fromEmail,
      from_domain: fromDomain,
      subject, token,
      target_domain: targetMeta.domain,
      sender_matches_target: senderMatchesTarget,
      senior_marker: !!seniorMatch,
      pgp_signed: pgpSigned,
      dns_verified: !!verified,
      release_recommended: senderMatchesTarget && !!seniorMatch && !!verified,
      body_excerpt: body.substring(0, 800),
    };
    await env.INBOUND.put(`r:${token}:${Date.now()}`, JSON.stringify(candidate),
      { expirationTtl: 86400 * 30 });
    // Forward to human inbox for review (no auto-release)
    await message.forward(`reviewer@${(globalThis as any).RESEARCHER_DOMAIN}`);
  }
};
