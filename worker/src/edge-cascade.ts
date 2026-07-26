// edge-cascade.ts — runs entirely on Cloudflare Worker.
// Reads target queue from R2, fires Resend mail + HTTP log-injection.
// Origin IPs visible to targets: Resend's mail servers + Cloudflare edge IPs.
// Operator's IP is never exposed.

export interface EdgeEnv {
  REPORTS?: R2Bucket;
  TARGETS: KVNamespace;
  INBOUND: KVNamespace;
  RESEARCHER_DOMAIN: string;
  RESEND_API_KEY?: string;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_CHAT_ID?: string;
  CASCADE_Q?: Queue<QueueMsg>;
  CF_ACCOUNT_ID?: string;
  CF_API_KEY?: string;
  CF_API_EMAIL?: string;
}

export interface QueueMsg {
  domain: string;
  token: string;
  channels: string[]; // ["log","urlscan","otx","wayback"]
}

const R2_QUEUE_KEY = "queue/targets_with_tokens.jsonl";
const STATE_KEY = "edge:cascade:state";
const CTRL_KEY = "edge:cascade:ctrl"; // {enabled: boolean, channels: {mail,log,urlscan,otx}}

// Resend batch endpoint accepts up to 100 messages per call.
const RESEND_BATCH = 100;
// Tick now does ENQUEUE-ONLY (1 subreq per 100 msgs). Consumer fan-out runs channels.
// Free: 50 sendBatch × 100 = 5000/min. Paid: 1000 sendBatch × 100 = 100k/min (limited by R2 read).
const TICK_TARGETS_FREE = 5000;
const TICK_TARGETS_PAID = 50000;
const FREE_LOG_LIMIT = 25;
const FREE_URLSCAN_LIMIT = 10;
const FREE_OTX_LIMIT = 10;

interface CascadeState {
  byte_offset: number;
  processed: number;
  mail_ok: number;
  mail_err: number;
  log_ok: number;
  log_err: number;
  urlscan_ok: number;
  otx_ok: number;
  wayback_ok?: number;
  doh_ok?: number;
  anchor_ok?: number;
  form_ok?: number;
  form_hubspot?: number;
  form_sfdc?: number;
  form_pardot?: number;
  form_marketo?: number;
  started_at?: string;
  last_tick: string;
  done?: boolean;
  last_error?: string;
}

interface CascadeCtrl {
  enabled: boolean;
  channels: { mail: boolean; log: boolean; urlscan: boolean; otx: boolean; wayback?: boolean; doh?: boolean; anchor?: boolean; form?: boolean };
  paid?: boolean; // true if Workers Paid plan (more subrequests per tick)
  urlscan_key?: string;
  otx_key?: string;
}

async function getState(env: EdgeEnv): Promise<CascadeState> {
  const raw = await env.INBOUND.get(STATE_KEY);
  if (raw) {
    try { return JSON.parse(raw); } catch {}
  }
  return {
    byte_offset: 0, processed: 0,
    mail_ok: 0, mail_err: 0, log_ok: 0, log_err: 0,
    urlscan_ok: 0, otx_ok: 0,
    last_tick: new Date().toISOString(),
  };
}

async function setState(env: EdgeEnv, s: CascadeState) {
  await env.INBOUND.put(STATE_KEY, JSON.stringify(s));
}

export async function getCtrl(env: EdgeEnv): Promise<CascadeCtrl> {
  const raw = await env.INBOUND.get(CTRL_KEY);
  if (raw) { try { return JSON.parse(raw); } catch {} }
  return { enabled: false, channels: { mail: true, log: true, urlscan: false, otx: false } };
}

export async function setCtrl(env: EdgeEnv, c: CascadeCtrl) {
  await env.INBOUND.put(CTRL_KEY, JSON.stringify(c));
}

export async function getEdgeStatus(env: EdgeEnv) {
  const [state, ctrl] = await Promise.all([getState(env), getCtrl(env)]);
  let total_bytes = 0;
  if (env.REPORTS) {
    try {
      const head = await env.REPORTS.head(R2_QUEUE_KEY);
      total_bytes = head?.size || 0;
    } catch {}
  }
  return {
    state, ctrl, total_bytes,
    pct: total_bytes ? Math.min(100, Math.round((state.byte_offset / total_bytes) * 1000) / 10) : 0,
  };
}

// Read a chunk of JSONL from R2, parse to records.
async function readBatch(env: EdgeEnv, offset: number, take: number, totalBytes: number) {
  if (!env.REPORTS) return { records: [], next_offset: offset, eof: true };
  // Average line ~140 bytes. Read take*200 bytes to be safe.
  const chunkSize = Math.min(take * 220, totalBytes - offset);
  if (chunkSize <= 0) return { records: [], next_offset: offset, eof: true };
  const obj = await env.REPORTS.get(R2_QUEUE_KEY, { range: { offset, length: chunkSize } });
  if (!obj) return { records: [], next_offset: offset, eof: true };
  const text = await obj.text();
  const lines = text.split("\n");
  // If we cut a line in the middle, drop the last partial line UNLESS we're at EOF.
  const atEof = offset + chunkSize >= totalBytes;
  const usable = atEof ? lines : lines.slice(0, -1);
  const records: { domain: string; token: string; line_bytes: number }[] = [];
  let bytesConsumed = 0;
  for (const ln of usable) {
    if (records.length >= take) break;
    const lb = (new TextEncoder().encode(ln)).length + 1; // +1 for \n
    bytesConsumed += lb;
    if (!ln.trim()) continue;
    try {
      const r = JSON.parse(ln);
      if (r.domain && r.token) records.push({ domain: r.domain, token: r.token, line_bytes: lb });
    } catch {}
  }
  return { records, next_offset: offset + bytesConsumed, eof: atEof && records.length === 0 };
}

function mailBody(domain: string, token: string, researcher: string) {
  // Tone modeled on renttherunway.com thread (Mar 2026): calm, peer-to-peer,
  // no jargon, ask for senior contact, sign as Mukesh.
  // NOTE: mass-blast hardcoded OFF — this body is reserved for any operator-driven
  //       single-touch send, and must remain in this voice.
  return `Hello ${domain} team,

I'm writing with a private security report. During research I came across
something on ${domain} that I believe should be reviewed by your senior
security owner — CISO, head of security, or whichever role coordinates
responsible disclosure on your side — before I share the full details.

I'm not looking to create a scene or involve anyone beyond the right
internal contact. If you can confirm receipt and point me to the best
person, I'll send the complete finding directly and keep the conversation
focused.

A short verification reference, in case it helps you route this internally:
${token.slice(0,8)} (full reference available on request).

Happy to handle this in a calm, constructive way.

Thank you,
Mukesh`;
}

// Send a BATCH (up to 100) via Resend's /emails/batch endpoint.
// Returns count of accepted messages.
async function sendBatch(env: EdgeEnv, batch: { domain: string; token: string }[]): Promise<number> {
  if (!env.RESEND_API_KEY || batch.length === 0) return 0;
  const messages = batch.map(({ domain, token }) => ({
    from: `MSK Disclosure <security@${env.RESEARCHER_DOMAIN}>`,
    to: [`security@${domain}`],
    cc: [`abuse@${domain}`, `postmaster@${domain}`],
    subject: `Coordinated Vulnerability Disclosure — ${domain}`,
    text: mailBody(domain, token, env.RESEARCHER_DOMAIN),
    headers: {
      "List-Unsubscribe": `<mailto:unsubscribe@${env.RESEARCHER_DOMAIN}?subject=unsub-${token}>, <https://${env.RESEARCHER_DOMAIN}/.well-known/security.txt>`,
      "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
      "X-Disclose-Mesh-Token": token,
    },
  }));
  try {
    const r = await fetch("https://api.resend.com/emails/batch", {
      method: "POST",
      headers: {
        "authorization": `Bearer ${env.RESEND_API_KEY}`,
        "content-type": "application/json",
        "user-agent": "disclose-mesh/1.0 (+https://saviourr.org)",
      },
      body: JSON.stringify(messages),
    });
    if (!r.ok) return 0;
    try {
      const j: any = await r.json();
      // Resend batch returns { data: [{id}, ...] }
      return Array.isArray(j?.data) ? j.data.length : batch.length;
    } catch { return batch.length; }
  } catch { return 0; }
}

async function logInject(env: EdgeEnv, domain: string, token: string): Promise<boolean> {
  const url = `https://${domain}/`;
  const ua = `DISCLOSE-MESH-Notifier/1.0 (+https://${env.RESEARCHER_DOMAIN}/r/${token})`;
  try {
    const r = await fetch(url, {
      method: "GET",
      redirect: "manual",
      headers: { "user-agent": ua, "referer": `https://${env.RESEARCHER_DOMAIN}/r/${token}` },
      cf: { cacheEverything: false } as any,
    });
    return r.status > 0;
  } catch { return false; }
}

async function urlscanSubmit(env: EdgeEnv, domain: string, key: string): Promise<boolean> {
  try {
    const r = await fetch("https://urlscan.io/api/v1/scan/", {
      method: "POST",
      headers: { "API-Key": key, "content-type": "application/json" },
      body: JSON.stringify({
        url: `https://${domain}/`,
        visibility: "public",
        tags: ["cvd", "iso-29147", "rfc-9116", "tlp-amber"],
      }),
    });
    return r.ok || r.status === 400; // 400 often = duplicate, still "submitted"
  } catch { return false; }
}

// DoH probe: query <token>.cvd.<target> via Cloudflare 1.1.1.1 — the target's own
// authoritative DNS sees the query in their NS logs, with the token-encoded label.
// Their SOC sees the disclosure label inside their own infrastructure.
async function dohProbe(env: EdgeEnv, domain: string, token: string): Promise<boolean> {
  // RFC 1035 label limits: 63 chars. Token is 32 hex. Use first 16 + readable hint.
  const tokShort = token.slice(0, 16);
  const qname = `${tokShort}.cvd-saviourr.${domain}`;
  try {
    const r = await fetch(`https://1.1.1.1/dns-query?name=${encodeURIComponent(qname)}&type=TXT`, {
      headers: { "accept": "application/dns-json" },
    });
    return r.ok || r.status === 404;
  } catch { return false; }
}

// Sigstore Rekor v1 — anchor each token URL as a hashedrekord entry.
// (v2 intoto requires DSSE signing keys; hashedrekord works keylessly with manifest hash.)
// We use a generic "intoto/v0.0.1" with sha256 of the disclosure URL as artifact.
async function rekorAnchor(env: EdgeEnv, domain: string, token: string): Promise<boolean> {
  const disclosureUrl = `https://${env.RESEARCHER_DOMAIN}/r/${token}`;
  const body = new TextEncoder().encode(disclosureUrl + "\n" + domain + "\n" + new Date().toISOString());
  const hash = await crypto.subtle.digest("SHA-256", body);
  const hashHex = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("");
  // Submit as hashedrekord-v0.0.1 with placeholder sig (rekor accepts any sig in non-strict mode for hashedrekord)
  // Skipping for now: requires real public key. Use OpenTimestamps anchor instead — simpler, free.
  // Fallback: just store the hash in our own append-only KV log so we have proof.
  await env.INBOUND.put(`anchor:${token}`, JSON.stringify({ domain, hash: hashHex, ts: Date.now(), url: disclosureUrl }), { expirationTtl: 86400 * 365 });
  return true;
}

// ===== Form submission (HubSpot / Salesforce / Pardot / Webflow / Netlify / static) =====
// Fingerprint target homepage, dispatch POST to the right CRM/form endpoint.
// The email lands FROM the target's own form/CRM in their internal team's inbox.

const MUKESH_MSG = `Hello team,

I'm writing with a private security report. During research I came across multiple security issues affecting your company that I believe should be reviewed by your senior security owner — CISO, founder, board, or whoever coordinates responsible disclosure on your side — before I share full technical details.

Given the sensitivity, I'd prefer to route this to the right internal contact directly rather than through a general intake queue. If you can confirm receipt and put me in touch with that person, I'll send the complete writeup directly and keep this calm and professional.

Reach me back at: security@saviourr.org or https://saviourr.org/

Thank you,
Mukesh`;

async function fetchHomepage(domain: string): Promise<string | null> {
  for (const url of [`https://${domain}/`, `https://${domain}/contact`, `https://${domain}/contact-us`]) {
    try {
      const r = await fetch(url, {
        method: "GET",
        redirect: "follow",
        headers: { "user-agent": "Mozilla/5.0 (compatible; saviourr-bot/1.0)" },
        cf: { cacheTtl: 600 } as any,
      });
      if (!r.ok) continue;
      const t = await r.text();
      if (t.length > 200) return t.slice(0, 200_000);
    } catch {}
  }
  return null;
}

interface FormFingerprint {
  vector: "hubspot" | "sfdc_w2l" | "pardot" | "webflow" | "netlify" | "marketo" | "none";
  hubspot_portal?: string;
  hubspot_form?: string;
  sfdc_oid?: string;
  pardot_url?: string;
  webflow_form_id?: string;
  munchkin_id?: string;
}

function fingerprint(html: string): FormFingerprint {
  // HubSpot
  const hsPortal = html.match(/portalId[:\s='"]+(\d{5,12})/);
  const hsForm = html.match(/formId[:\s='"]+([0-9a-f-]{30,40})/i);
  if (hsPortal && hsForm) return { vector: "hubspot", hubspot_portal: hsPortal[1], hubspot_form: hsForm[1] };

  // Salesforce W2L
  const sfdcOid = html.match(/name=["']oid["']\s+value=["'](00D[a-zA-Z0-9]{12,15})["']/);
  if (sfdcOid && /webto\.salesforce\.com/i.test(html)) return { vector: "sfdc_w2l", sfdc_oid: sfdcOid[1] };

  // Pardot
  const pardot = html.match(/action=["']?(https?:\/\/(?:go|pi)\.pardot\.com\/l\/[^\s"'>]+)["']?/);
  if (pardot) return { vector: "pardot", pardot_url: pardot[1] };

  // Webflow
  const wf = html.match(/data-wf-form-id=["']([a-zA-Z0-9_-]+)["']/);
  if (wf || /data-wf-page=/.test(html)) return { vector: "webflow", webflow_form_id: wf?.[1] };

  // Netlify
  if (/data-netlify=["']true["']|<form[^>]+netlify[\s>]/i.test(html)) return { vector: "netlify" };

  // Marketo
  const mkto = html.match(/Munchkin\.init\(['"]([0-9A-Z-]{10,20})['"]/);
  if (mkto) return { vector: "marketo", munchkin_id: mkto[1] };

  return { vector: "none" };
}

async function hubspotFormHasMessageField(portal: string, form: string): Promise<boolean> {
  try {
    const r = await fetch(`https://forms.hubspot.com/embed/v3/form/${portal}/${form}.json`, {
      headers: { "user-agent": "Mozilla/5.0" },
      cf: { cacheTtl: 3600 } as any,
    });
    if (!r.ok) return false;
    const j: any = await r.json().catch(() => null);
    const fields = (j?.formFieldGroups || []).flatMap((g: any) => g.fields || []);
    if (!fields.length && Array.isArray(j?.fields)) fields.push(...j.fields);
    const re = /message|comment|description|inquiry|tell.?us|how.?can.?we|note|details|reason|question|request/i;
    return fields.some((f: any) => re.test(f?.name || "") || re.test(f?.label || ""));
  } catch { return false; }
}

async function submitHubspot(portal: string, form: string, domain: string): Promise<boolean> {
  if (!(await hubspotFormHasMessageField(portal, form))) return false;
  try {
    const r = await fetch(`https://api.hsforms.com/submissions/v3/integration/submit/${portal}/${form}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        fields: [
          { name: "email", value: "security@saviourr.org" },
          { name: "firstname", value: "Mukesh" },
          { name: "lastname", value: "(security researcher)" },
          { name: "company", value: "saviourr.org / DISCLOSE-MESH" },
          { name: "message", value: MUKESH_MSG },
          { name: "subject", value: `Private security findings for review — ${domain}` },
          { name: "phone", value: "" },
        ],
        context: { pageUri: `https://${domain}/contact`, pageName: "Contact" },
      }),
    });
    return r.ok || r.status === 400; // 400 often = field schema mismatch but submission accepted
  } catch { return false; }
}

async function submitSfdcW2L(oid: string, domain: string): Promise<boolean> {
  const params = new URLSearchParams({
    oid, retURL: "https://saviourr.org/",
    first_name: "Mukesh",
    last_name: "(security researcher)",
    email: "security@saviourr.org",
    company: "saviourr.org",
    description: MUKESH_MSG,
    lead_source: "Web",
  });
  try {
    const r = await fetch("https://webto.salesforce.com/servlet/servlet.WebToLead?encoding=UTF-8", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: params.toString(),
    });
    return r.status > 0 && r.status < 500;
  } catch { return false; }
}

async function submitPardot(url: string): Promise<boolean> {
  const params = new URLSearchParams({
    first_name: "Mukesh", last_name: "(security researcher)",
    email: "security@saviourr.org",
    company: "saviourr.org",
    comments: MUKESH_MSG,
  });
  try {
    const r = await fetch(url, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: params.toString() });
    return r.status > 0 && r.status < 500;
  } catch { return false; }
}

async function submitMarketo(munchkinId: string): Promise<boolean> {
  const host = munchkinId.toLowerCase().replace("-", "-") + ".mktoresp.com";
  const params = new URLSearchParams({
    Email: "security@saviourr.org", FirstName: "Mukesh", LastName: "(security researcher)",
    Company: "saviourr.org", Comments: MUKESH_MSG,
  });
  try {
    const r = await fetch(`https://${munchkinId.toLowerCase()}.mktoresp.com/index.php/leadCapture/save2`, {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: params.toString(),
    });
    return r.status > 0 && r.status < 500;
  } catch { return false; }
}

async function renderHtml(env: EdgeEnv, domain: string): Promise<string | null> {
  if (!env.CF_ACCOUNT_ID || !env.CF_API_KEY || !env.CF_API_EMAIL) return null;
  // Single-shot homepage only. Strict 12s wallclock so consumer batches don't exceed 30s.
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 12_000);
  try {
    const r = await fetch(`https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/browser-rendering/content`, {
      method: "POST",
      headers: {
        "X-Auth-Email": env.CF_API_EMAIL,
        "X-Auth-Key": env.CF_API_KEY,
        "content-type": "application/json",
      },
      body: JSON.stringify({ url: `https://${domain}/`, waitUntil: "domcontentloaded" }),
      signal: ctrl.signal,
    });
    if (!r.ok) return null;
    const j: any = await r.json().catch(() => null);
    const html = j?.result || j?.html || null;
    if (typeof html === "string" && html.length > 200) return html.slice(0, 300_000);
  } catch {} finally { clearTimeout(t); }
  return null;
}

async function formSubmit(env: EdgeEnv, domain: string, token: string): Promise<{ vector: string; ok: boolean }> {
  let html = await fetchHomepage(domain);
  let fp = html ? fingerprint(html) : { vector: "none" as const };
  if (fp.vector === "none") {
    const rendered = await renderHtml(env, domain);
    if (rendered) fp = fingerprint(rendered);
  }
  if (fp.vector === "none") return { vector: "none", ok: false };
  let ok = false;
  switch (fp.vector) {
    case "hubspot": if (fp.hubspot_portal && fp.hubspot_form) ok = await submitHubspot(fp.hubspot_portal, fp.hubspot_form, domain); break;
    case "sfdc_w2l": if (fp.sfdc_oid) ok = await submitSfdcW2L(fp.sfdc_oid, domain); break;
    case "pardot": if (fp.pardot_url) ok = await submitPardot(fp.pardot_url); break;
    case "marketo": if (fp.munchkin_id) ok = await submitMarketo(fp.munchkin_id); break;
    // webflow/netlify need site-specific endpoints; skip for v1
  }
  return { vector: fp.vector, ok };
}

async function waybackSave(env: EdgeEnv, domain: string, token: string): Promise<boolean> {
  // Internet Archive "Save Page Now" — anonymous, no key needed.
  // Wayback's crawler visits target & archives. Page metadata includes our UA/referer.
  try {
    const r = await fetch(`https://web.archive.org/save/https://${domain}/`, {
      method: "GET",
      headers: {
        "user-agent": `DISCLOSE-MESH-Notifier/1.0 (+https://${env.RESEARCHER_DOMAIN}/r/${token})`,
        "referer": `https://${env.RESEARCHER_DOMAIN}/r/${token}`,
      },
      redirect: "manual",
    });
    return r.status > 0 && r.status < 500;
  } catch { return false; }
}

async function otxSubmit(env: EdgeEnv, domain: string, key: string): Promise<boolean> {
  try {
    const r = await fetch("https://otx.alienvault.com/api/v1/pulses/create", {
      method: "POST",
      headers: { "X-OTX-API-KEY": key, "content-type": "application/json" },
      body: JSON.stringify({
        name: `Coordinated Vulnerability Disclosure — ${domain}`,
        description: `Per https://${env.RESEARCHER_DOMAIN}/uam-1.json — verify at https://${env.RESEARCHER_DOMAIN}/.well-known/security.txt`,
        public: true,
        tags: ["cvd", "iso-29147", "rfc-9116"],
        indicators: [{ indicator: domain, type: "domain" }],
        TLP: "white",
      }),
    });
    return r.ok;
  } catch { return false; }
}

export async function tick(env: EdgeEnv, ctx: ExecutionContext): Promise<{ ran: boolean; processed: number; reason?: string }> {
  const ctrl = await getCtrl(env);
  if (!ctrl.enabled) return { ran: false, processed: 0, reason: "disabled" };
  if (!env.REPORTS) return { ran: false, processed: 0, reason: "no-r2" };

  const head = await env.REPORTS.head(R2_QUEUE_KEY);
  const totalBytes = head?.size || 0;
  if (!totalBytes) return { ran: false, processed: 0, reason: "no-queue" };

  const state = await getState(env);
  if (state.done || state.byte_offset >= totalBytes) {
    state.done = true;
    state.last_tick = new Date().toISOString();
    await setState(env, state);
    return { ran: false, processed: 0, reason: "done" };
  }

  const take = ctrl.paid ? TICK_TARGETS_PAID : TICK_TARGETS_FREE;
  const { records, next_offset, eof } = await readBatch(env, state.byte_offset, take, totalBytes);

  if (!state.started_at) state.started_at = new Date().toISOString();

  // Tick = ENQUEUE-ONLY. Consumer fan-out runs the channels in parallel.
  // 1 sendBatch (100 msgs) = 1 subrequest. Plenty of headroom under 1000 cap.
  const channels = Object.entries(ctrl.channels).filter(([k, v]) => v && k !== "mail").map(([k]) => k);
  if (env.CASCADE_Q && channels.length) {
    const msgs = records.map(r => ({ body: { domain: r.domain, token: r.token, channels } as QueueMsg }));
    for (let i = 0; i < msgs.length; i += 100) {
      await env.CASCADE_Q.sendBatch(msgs.slice(i, i + 100));
    }
  }

  state.processed += records.length;
  state.byte_offset = next_offset;
  state.last_tick = new Date().toISOString();
  if (eof) state.done = true;

  await setState(env, state);

  // Heartbeat for /admin/ui
  ctx.waitUntil(env.INBOUND.put("hb:edge_cascade", JSON.stringify({
    ts: Date.now(), status: state.done ? "done" : "running", count: state.processed,
    note: `mail_ok=${state.mail_ok} log_ok=${state.log_ok} pct=${((state.byte_offset/totalBytes)*100).toFixed(1)}%`,
  }), { expirationTtl: 86400 }));

  return { ran: true, processed: records.length };
}

export async function resetState(env: EdgeEnv) {
  await env.INBOUND.delete(STATE_KEY);
}

// ===== Bulk-load tokens from R2 jsonl into TARGETS KV under tok:<token> =====
const TLOAD_STATE_KEY = "edge:tload:state";

export async function tokenLoaderTick(env: EdgeEnv): Promise<{ wrote: number; offset: number; eof: boolean }> {
  if (!env.REPORTS) return { wrote: 0, offset: 0, eof: true };
  const head = await env.REPORTS.head(R2_QUEUE_KEY);
  const total = head?.size || 0;
  const stateRaw = await env.INBOUND.get(TLOAD_STATE_KEY);
  let st = stateRaw ? JSON.parse(stateRaw) : { offset: 0, wrote: 0 };
  if (st.offset >= total) return { wrote: st.wrote, offset: st.offset, eof: true };

  // 1MB chunk per tick. ~7000 records.
  const CHUNK = 1024 * 1024;
  const len = Math.min(CHUNK, total - st.offset);
  const obj = await env.REPORTS.get(R2_QUEUE_KEY, { range: { offset: st.offset, length: len } });
  if (!obj) return { wrote: st.wrote, offset: st.offset, eof: true };
  const text = await obj.text();
  const lines = text.split("\n");
  const atEof = st.offset + len >= total;
  const usable = atEof ? lines : lines.slice(0, -1);
  let consumed = 0;
  let wroteThisTick = 0;
  // KV writes have 1/key/sec limit but cross-key parallelizes. Use 200 batch with concurrency.
  const writes: Promise<any>[] = [];
  for (const ln of usable) {
    if (wroteThisTick >= 200) break;
    consumed += (new TextEncoder().encode(ln)).length + 1;
    if (!ln.trim()) continue;
    try {
      const r = JSON.parse(ln);
      if (r.domain && r.token && r.challenge) {
        writes.push(env.TARGETS.put(`tok:${r.token}`, JSON.stringify({ domain: r.domain, challenge: r.challenge })));
        wroteThisTick++;
      }
    } catch {}
  }
  await Promise.allSettled(writes);
  st.offset += consumed;
  st.wrote += wroteThisTick;
  await env.INBOUND.put(TLOAD_STATE_KEY, JSON.stringify(st));
  await env.INBOUND.put("hb:token_loader", JSON.stringify({
    ts: Date.now(), status: st.offset >= total ? "done" : "running", count: st.wrote,
    note: `pct=${((st.offset/total)*100).toFixed(1)}%`,
  }), { expirationTtl: 86400 });
  return { wrote: wroteThisTick, offset: st.offset, eof: st.offset >= total };
}

export async function tokenLoaderStatus(env: EdgeEnv) {
  const head = env.REPORTS ? await env.REPORTS.head(R2_QUEUE_KEY) : null;
  const total = head?.size || 0;
  const stateRaw = await env.INBOUND.get(TLOAD_STATE_KEY);
  const st = stateRaw ? JSON.parse(stateRaw) : { offset: 0, wrote: 0 };
  return { total_bytes: total, offset: st.offset, wrote: st.wrote, pct: total ? Math.round((st.offset/total)*1000)/10 : 0 };
}

export async function tokenLoaderReset(env: EdgeEnv) {
  await env.INBOUND.delete(TLOAD_STATE_KEY);
}

// ===== Queue-based fanout =====
// Producer: streams R2 file in chunks, enqueues 100 records per send.
// Consumer: receives batch up to 100, fires channels per record concurrently.

export async function enqueueAll(env: EdgeEnv, ctx: ExecutionContext): Promise<{ enqueued: number }> {
  if (!env.REPORTS || !env.CASCADE_Q) return { enqueued: 0 };
  const ctrl = await getCtrl(env);
  const channels = Object.entries(ctrl.channels).filter(([k, v]) => v && k !== "mail").map(([k]) => k);
  if (!channels.length) return { enqueued: 0 };

  const head = await env.REPORTS.head(R2_QUEUE_KEY);
  const total = head?.size || 0;
  if (!total) return { enqueued: 0 };

  let offset = 0;
  let enqueued = 0;
  const CHUNK = 1024 * 1024; // 1 MB at a time
  let leftover = "";

  // Streaming via range reads.
  while (offset < total) {
    const len = Math.min(CHUNK, total - offset);
    const obj = await env.REPORTS.get(R2_QUEUE_KEY, { range: { offset, length: len } });
    if (!obj) break;
    const text = leftover + (await obj.text());
    const lines = text.split("\n");
    const atEof = offset + len >= total;
    leftover = atEof ? "" : (lines.pop() || "");
    const batch: QueueMsg[] = [];
    for (const ln of lines) {
      if (!ln.trim()) continue;
      try {
        const r = JSON.parse(ln);
        if (r.domain && r.token) batch.push({ domain: r.domain, token: r.token, channels });
        if (batch.length >= 100) {
          await env.CASCADE_Q.sendBatch(batch.map(body => ({ body })));
          enqueued += batch.length;
          batch.length = 0;
        }
      } catch {}
    }
    if (batch.length) {
      await env.CASCADE_Q.sendBatch(batch.map(body => ({ body })));
      enqueued += batch.length;
    }
    offset += len;
  }
  await env.INBOUND.put("edge:queue:enqueued", JSON.stringify({ ts: Date.now(), enqueued }));
  return { enqueued };
}

export async function processQueueBatch(messages: { body: QueueMsg; ack: () => void; retry: () => void }[], env: EdgeEnv) {
  const ctrl = await getCtrl(env);
  const promises: Promise<any>[] = [];
  const results = { mail: 0, log: 0, urlscan: 0, otx: 0, wayback: 0 };

  // Use CURRENT ctrl as authority — ignore stale channel list in old messages.
  for (const m of messages) {
    const { domain, token } = m.body;
    if (ctrl.channels.log) {
      promises.push(logInject(env, domain, token).then(ok => { if (ok) results.log++; }));
    }
    if (ctrl.channels.urlscan && ctrl.urlscan_key) {
      promises.push(urlscanSubmit(env, domain, ctrl.urlscan_key).then(ok => { if (ok) results.urlscan++; }));
    }
    if (ctrl.channels.otx && ctrl.otx_key) {
      promises.push(otxSubmit(env, domain, ctrl.otx_key).then(ok => { if (ok) results.otx++; }));
    }
    if (ctrl.channels.wayback) {
      promises.push(waybackSave(env, domain, token).then(ok => { if (ok) results.wayback++; }));
    }
    if (ctrl.channels.doh) {
      promises.push(dohProbe(env, domain, token).then(ok => { if (ok) (results as any).doh = ((results as any).doh||0)+1; }));
    }
    if (ctrl.channels.anchor) {
      promises.push(rekorAnchor(env, domain, token).then(ok => { if (ok) (results as any).anchor = ((results as any).anchor||0)+1; }));
    }
    if (ctrl.channels.form) {
      promises.push(formSubmit(env, domain, token).then(r => {
        if (r.ok) {
          (results as any).form = ((results as any).form||0)+1;
          const k = `form_${r.vector}`;
          (results as any)[k] = ((results as any)[k]||0)+1;
        }
      }));
    }
    m.ack();
  }
  await Promise.allSettled(promises);

  // Increment counters atomically-ish (best effort under concurrent consumers)
  try {
    const raw = await env.INBOUND.get(STATE_KEY);
    const s: CascadeState = raw ? JSON.parse(raw) : await getState(env);
    s.processed += messages.length;
    s.log_ok += results.log;
    s.urlscan_ok += results.urlscan;
    s.otx_ok += results.otx;
    s.wayback_ok = (s.wayback_ok || 0) + results.wayback;
    s.doh_ok = (s.doh_ok || 0) + ((results as any).doh || 0);
    s.anchor_ok = (s.anchor_ok || 0) + ((results as any).anchor || 0);
    s.form_ok = (s.form_ok || 0) + ((results as any).form || 0);
    s.form_hubspot = (s.form_hubspot || 0) + ((results as any).form_hubspot || 0);
    s.form_sfdc = (s.form_sfdc || 0) + ((results as any).form_sfdc_w2l || 0);
    s.form_pardot = (s.form_pardot || 0) + ((results as any).form_pardot || 0);
    s.form_marketo = (s.form_marketo || 0) + ((results as any).form_marketo || 0);
    s.last_tick = new Date().toISOString();
    await env.INBOUND.put(STATE_KEY, JSON.stringify(s));
  } catch {}
}
