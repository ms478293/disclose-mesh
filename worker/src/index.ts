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
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;

    if (p === "/.well-known/security.txt") {
      return new Response(SECURITY_TXT(env.RESEARCHER_DOMAIN), {
        headers: { "content-type": "text/plain" }
      });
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
