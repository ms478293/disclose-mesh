// DISCLOSE-MESH Cloudflare Worker.
import { LANDING_HTML } from "./landing";
import { scheduled as cronScheduled } from "./cron";
// Routes:
//   GET  /                       -> public landing
//   GET  /r/:token                -> verification challenge page
//   POST /r/:token/verify         -> attempt DNS-TXT verification
//   GET  /r/:token/blob           -> 403 unless verified+approved (manual gate)
//   GET  /.well-known/security.txt
//   GET  /uam-1.json              -> public manifest

export interface Env {
  REPORTS?: R2Bucket;
  VERIFIED: KVNamespace;
  TARGETS: KVNamespace;
  INBOUND: KVNamespace;
  RESEARCHER_DOMAIN: string;
  SITE_NAME: string;
}

const SECURITY_TXT = (researcher: string) => `Contact: mailto:security@${researcher}
Encryption: https://${researcher}/.well-known/openpgpkey/researcher.asc
Acknowledgments: https://${researcher}/uam-1.json
Preferred-Languages: en
Canonical: https://${researcher}/.well-known/security.txt
Policy: https://${researcher}/policy
`;

async function dnsTxtChallengePresent(domain: string, expected: string): Promise<boolean> {
  // Use Cloudflare 1.1.1.1 DoH JSON
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=_disclose-mesh.${domain}&type=TXT`, {
    headers: { accept: "application/dns-json" }
  });
  if (!r.ok) return false;
  const j: any = await r.json();
  const answers = (j.Answer || []) as Array<{ data: string }>;
  return answers.some(a => a.data.includes(expected));
}

function html(body: string, title = "DISCLOSE-MESH") {
  return new Response(`<!doctype html><meta charset=utf-8><title>${title}</title>
<style>body{font:16px/1.5 system-ui;max-width:680px;margin:4rem auto;padding:0 1rem;color:#111}code{background:#f4f4f4;padding:2px 6px;border-radius:4px}</style>
${body}`, { headers: { "content-type": "text/html; charset=utf-8" } });
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;

    if (p === "/.well-known/security.txt") {
      return new Response(SECURITY_TXT(env.RESEARCHER_DOMAIN), {
        headers: { "content-type": "text/plain" }
      });
    }

    if (p === "/robots.txt") {
      return new Response(`User-agent: *
Allow: /
Disallow: /r/
Disallow: /api/

Sitemap: https://${env.RESEARCHER_DOMAIN}/sitemap.xml
`, { headers: { "content-type": "text/plain" } });
    }

    if (p === "/sitemap.xml") {
      const now = new Date().toISOString();
      return new Response(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://${env.RESEARCHER_DOMAIN}/</loc><lastmod>${now}</lastmod><priority>1.0</priority></url>
  <url><loc>https://${env.RESEARCHER_DOMAIN}/uam-1.json</loc><lastmod>${now}</lastmod><priority>0.9</priority></url>
  <url><loc>https://${env.RESEARCHER_DOMAIN}/.well-known/security.txt</loc><lastmod>${now}</lastmod><priority>0.8</priority></url>
  <url><loc>https://${env.RESEARCHER_DOMAIN}/.well-known/openpgpkey/researcher.asc</loc><lastmod>${now}</lastmod><priority>0.7</priority></url>
  <url><loc>https://${env.RESEARCHER_DOMAIN}/.well-known/agent-card.json</loc><lastmod>${now}</lastmod><priority>0.5</priority></url>
</urlset>`, { headers: { "content-type": "application/xml" } });
    }

    if (p === "/healthz") {
      const health = {
        ok: true,
        ts: new Date().toISOString(),
        domain: env.RESEARCHER_DOMAIN,
        kv: { targets: !!env.TARGETS, verified: !!env.VERIFIED, inbound: !!env.INBOUND },
        r2: !!env.REPORTS,
      };
      return new Response(JSON.stringify(health), {
        headers: { "content-type": "application/json", "cache-control": "no-store" }
      });
    }

    // ===== JSON API for the frontend =====
    // GET /api/r/:token  -> TokenStatus JSON
    const apiTokMatch = p.match(/^\/api\/r\/([a-f0-9]{32})$/);
    if (apiTokMatch && req.method === "GET") {
      const token = apiTokMatch[1];
      const meta = await env.TARGETS.get(`tok:${token}`, { type: "json" }) as
        { domain: string; challenge: string } | null;
      if (!meta) {
        return new Response(JSON.stringify({ error: "unknown token" }),
          { status: 404, headers: { "content-type": "application/json" } });
      }
      const verified = await env.VERIFIED.get(`v:${token}`, { type: "json" }) as
        { domain: string; verified_at: string } | null;
      const released = await env.VERIFIED.get(`released:${token}`, { type: "json" }) as
        { released_at: string; released_to: string } | null;
      const state = released ? "released" : verified ? "verified" : "unverified";
      const body = {
        token,
        domain: meta.domain,
        state,
        challenge: {
          recordName: `_disclose-mesh.${meta.domain}`,
          recordType: "TXT",
          recordValue: meta.challenge,
        },
        verifiedAt: verified?.verified_at,
        releasedAt: released?.released_at,
        mxValid: true,
        prefix: token.slice(0, 8),
      };
      return new Response(JSON.stringify(body), {
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }

    // POST /api/r/:token/verify  -> VerifyResult JSON
    const apiVerMatch = p.match(/^\/api\/r\/([a-f0-9]{32})\/verify$/);
    if (apiVerMatch && req.method === "POST") {
      const token = apiVerMatch[1];
      const meta = await env.TARGETS.get(`tok:${token}`, { type: "json" }) as
        { domain: string; challenge: string } | null;
      if (!meta) {
        return new Response(JSON.stringify({ ok: false, state: "unverified", message: "unknown token" }),
          { status: 404, headers: { "content-type": "application/json" } });
      }
      const ok = await dnsTxtChallengePresent(meta.domain, meta.challenge);
      if (ok) {
        const verifiedAt = new Date().toISOString();
        await env.VERIFIED.put(`v:${token}`,
          JSON.stringify({ domain: meta.domain, verified_at: verifiedAt }),
          { expirationTtl: 86400 * 90 });
        return new Response(JSON.stringify({
          ok: true, state: "verified",
          message: "DNS TXT record verified.",
          verifiedAt,
        }), { headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify({
        ok: false, state: "unverified",
        message: "TXT record not yet visible. DNS may still be propagating.",
      }), { headers: { "content-type": "application/json" } });
    }

    // In-page contact form (alternative to email routing).
    // POST /api/contact { name, email, domain, token?, message }  -> writes to KV INBOUND
    if (p === "/api/contact" && req.method === "POST") {
      try {
        const body: any = await req.json();
        if (!body || typeof body !== "object") return new Response("bad json", { status: 400 });
        const id = `form:${Date.now()}-${crypto.randomUUID()}`;
        const ip = req.headers.get("cf-connecting-ip") || "";
        const ua = req.headers.get("user-agent") || "";
        const country = (req as any).cf?.country || "";

        // Encrypted submission: ciphertext blob + metadata only. Server cannot read message.
        if (body.encrypted === true && typeof body.ciphertext === "string") {
          const ct: string = body.ciphertext;
          if (ct.length < 50 || ct.length > 200000) return new Response("ciphertext size", { status: 413 });
          if (!ct.includes("BEGIN PGP MESSAGE")) return new Response("not pgp", { status: 400 });

          // Allocate ticket: SVR-YYYY-NNNN
          const year = new Date().getUTCFullYear();
          const counterKey = `ticket:counter:${year}`;
          const prev = parseInt((await env.INBOUND.get(counterKey)) || "0", 10) || 0;
          const next = prev + 1;
          await env.INBOUND.put(counterKey, String(next));
          const ticket = `SVR-${year}-${String(next).padStart(4, "0")}`;

          await env.INBOUND.put(id, JSON.stringify({
            ticket,
            received_at: new Date().toISOString(),
            encrypted: true,
            recipient_fingerprint: String(body.recipient_fingerprint || "").slice(0, 64),
            domain_hint: String(body.domain_hint || "").slice(0, 253),
            ciphertext: ct,
            ip, ua, country,
          }), { expirationTtl: 86400 * 365 });
          // Secondary index: ticket → id for quick lookup
          await env.INBOUND.put(`ticket:${ticket}`, id, { expirationTtl: 86400 * 365 });

          // Telegram push notification (best-effort, non-blocking on failure)
          const env2: any = env;
          if (env2.TELEGRAM_BOT_TOKEN && env2.TELEGRAM_CHAT_ID) {
            const dom = String(body.domain_hint || "?");
            const text =
              `🔔 ${ticket}\n` +
              `Domain: ${dom}\n` +
              `Country: ${country || "?"}\n` +
              `IP: ${ip || "?"}\n\n` +
              `Decrypt: ./scripts/inbox.sh ${id}\n` +
              `Reply subject: [${ticket}] Re: your message`;
            ctx.waitUntil(
              fetch(`https://api.telegram.org/bot${env2.TELEGRAM_BOT_TOKEN}/sendMessage`, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({
                  chat_id: env2.TELEGRAM_CHAT_ID,
                  text,
                  disable_web_page_preview: true,
                }),
              }).catch(() => {})
            );
          }

          return new Response(JSON.stringify({ ok: true, id, ticket, encrypted: true }),
            { headers: { "content-type": "application/json" } });
        }

        // Legacy plaintext fallback
        const { name = "", email = "", domain = "", token = "", message = "" } = body as Record<string, string>;
        if (!email || !message) return new Response("missing fields", { status: 400 });
        if (message.length > 8000) return new Response("message too long", { status: 413 });
        await env.INBOUND.put(id, JSON.stringify({
          received_at: new Date().toISOString(),
          name: name.slice(0, 200), email: email.slice(0, 320),
          domain: domain.slice(0, 253), token: token.slice(0, 64),
          message, ip, ua, country,
        }), { expirationTtl: 86400 * 90 });
        return new Response(JSON.stringify({ ok: true, id }),
          { headers: { "content-type": "application/json" } });
      } catch (e: any) {
        return new Response("error: " + (e?.message || e), { status: 500 });
      }
    }

    if (p === "/uam-1.json") {
      const obj = await env.TARGETS.get("uam-1.json");
      return new Response(obj || "{}", { headers: { "content-type": "application/json" } });
    }

    // Static well-known assets stored in KV under their path
    const wellKnown: Record<string, string> = {
      "/.well-known/agent-card.json": "application/json",
      "/llms.txt": "text/plain; charset=utf-8",
      "/securityadvisory.jsonld": "application/ld+json",
      "/.well-known/openpgpkey/researcher.asc": "application/pgp-keys",
      "/.well-known/csaf/provider-metadata.json": "application/json",
      "/.well-known/csaf/feeds/all.json": "application/json",
      "/.well-known/mta-sts.txt": "text/plain"
    };
    if (p in wellKnown) {
      const obj = await env.TARGETS.get("asset:" + p);
      if (obj) return new Response(obj, { headers: { "content-type": wellKnown[p] } });
      return new Response("not configured", { status: 404 });
    }

    if (p === "/" || p === "/index") {
      // Pull current manifest data to render dynamically
      const manifestRaw = await env.TARGETS.get("uam-1.json");
      let manifestId = "(uninitialized)", pgpFpr = "(uninitialized)", issuedAt = "";
      try {
        const m = JSON.parse(manifestRaw || "{}");
        manifestId = m.manifest_id || manifestId;
        pgpFpr = m.researcher?.pgp_fingerprint || pgpFpr;
        issuedAt = m.issued_at || "";
      } catch {}
      return new Response(
        LANDING_HTML(env.RESEARCHER_DOMAIN, manifestId, pgpFpr, issuedAt),
        { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300" } }
      );
    }

    const m = p.match(/^\/r\/([a-f0-9]{32})(\/verify|\/blob)?$/);
    if (m) {
      const token = m[1];
      const sub = m[2];
      const targetMeta = await env.TARGETS.get(`tok:${token}`, { type: "json" }) as
        { domain: string; challenge: string } | null;
      if (!targetMeta) return new Response("unknown token", { status: 404 });

      if (!sub) {
        return html(`<h1>Advisory pending verification</h1>
<p>An advisory exists for <code>${targetMeta.domain}</code>. To proceed:</p>
<ol>
<li>Publish a DNS TXT record at <code>_disclose-mesh.${targetMeta.domain}</code> with value:
<pre><code>${targetMeta.challenge}</code></pre></li>
<li><form method=POST action="/r/${token}/verify"><button>Verify ownership</button></form></li>
<li>After successful verification, a senior contact at your organization (CISO / CTO / owner-of-record) must email <code>security@${env.RESEARCHER_DOMAIN}</code> referencing token <code>${token}</code>. Findings will be released to that contact, PGP-encrypted, only at that point.</li>
</ol>
<p>This is a manual two-step gate by design. No findings are auto-released.</p>`);
      }

      if (sub === "/verify" && req.method === "POST") {
        const ok = await dnsTxtChallengePresent(targetMeta.domain, targetMeta.challenge);
        if (ok) {
          await env.VERIFIED.put(`v:${token}`, JSON.stringify({
            domain: targetMeta.domain, verified_at: new Date().toISOString()
          }), { expirationTtl: 86400 * 90 });
          return html(`<h1>Domain ownership verified</h1>
<p><code>${targetMeta.domain}</code> verified at ${new Date().toISOString()}.</p>
<p>Next: have a senior contact (CISO/CTO/owner) email <code>security@${env.RESEARCHER_DOMAIN}</code> from a domain-bound mailbox referencing token <code>${token}</code>. Findings are released manually after that reply.</p>`);
        }
        return html(`<h1>DNS TXT not yet visible</h1><p>Try again after propagation. Expected:
<pre><code>_disclose-mesh.${targetMeta.domain}  IN  TXT  "${targetMeta.challenge}"</code></pre></p>`, "Verify");
      }

      if (sub === "/blob") {
        // Hard gate. Auto-fetch disabled by policy.
        const released = await env.VERIFIED.get(`released:${token}`);
        if (!released) {
          return new Response("Findings not yet released. Senior contact must initiate via security@.", { status: 403 });
        }
        if (!env.REPORTS) {
          return new Response("Storage backend not yet configured.", { status: 503 });
        }
        const obj = await env.REPORTS.get(`${token}.asc`);
        if (!obj) return new Response("not found", { status: 404 });
        return new Response(obj.body, {
          headers: {
            "content-type": "application/pgp-encrypted",
            "content-disposition": `attachment; filename="${token}.asc"`
          }
        });
      }
    }

    return new Response("not found", { status: 404 });
  },
  async scheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext) {
    return cronScheduled(event, env, ctx);
  }
};
