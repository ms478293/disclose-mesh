// DISCLOSE-MESH Cloudflare Worker.
import { LANDING_HTML } from "./landing";
import { scheduled as cronScheduled } from "./cron";
import { sendMail } from "./mta";
import { tick as edgeTick, getEdgeStatus, getCtrl as getEdgeCtrl, setCtrl as setEdgeCtrl, resetState as resetEdgeState, enqueueAll as edgeEnqueueAll, processQueueBatch as edgeProcessQueue, tokenLoaderTick, tokenLoaderStatus, tokenLoaderReset } from "./edge-cascade";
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
  ADMIN_TOKEN?: string;
  DKIM_PRIVATE_KEY?: string;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_CHAT_ID?: string;
  RESEARCHER_SECRET?: string;
  INDEXNOW_KEY?: string;
  RESEND_API_KEY?: string;
}

const ADMIN_DASHBOARD_HTML = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>DISCLOSE-MESH — Status</title>
<style>
:root{--bg:#0b0d10;--panel:#14181d;--ink:#e6edf3;--mute:#8b949e;--ok:#3fb950;--warn:#d29922;--err:#f85149;--accent:#58a6ff;--border:#30363d}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
header{padding:16px 20px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h1{margin:0;font-size:15px;font-weight:600;letter-spacing:.5px}
.tag{font-size:11px;color:var(--mute)}
main{padding:20px;display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;max-width:1400px;margin:0 auto}
.card{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:14px}
.card h2{margin:0 0 10px;font-size:12px;color:var(--mute);text-transform:uppercase;letter-spacing:.8px}
.row{display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px dashed var(--border)}
.row:last-child{border:0}
.row span:last-child{color:var(--accent);font-weight:600}
.big{font-size:28px;font-weight:700;color:var(--accent);margin:6px 0}
.ok{color:var(--ok)}.warn{color:var(--warn)}.err{color:var(--err)}.mute{color:var(--mute)}
.full{grid-column:1/-1}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border)}
th{color:var(--mute);font-weight:500;font-size:11px;text-transform:uppercase}
.empty{color:var(--mute);text-align:center;padding:14px;font-style:italic}
input,button{font:inherit;background:var(--panel);color:var(--ink);border:1px solid var(--border);border-radius:4px;padding:6px 10px}
button{cursor:pointer}button:hover{border-color:var(--accent)}
#login{position:fixed;inset:0;background:var(--bg);display:flex;align-items:center;justify-content:center}
#login form{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:24px;display:flex;flex-direction:column;gap:10px;min-width:320px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:middle}
.dot.ok{background:var(--ok)}.dot.warn{background:var(--warn)}.dot.err{background:var(--err)}
</style></head><body>
<div id="login"><form onsubmit="login(event)"><h1>Admin Token</h1><input id="tok" type="password" autocomplete="off" autofocus required placeholder="ADMIN_TOKEN"><button type="submit">Enter</button><div id="loginErr" class="err"></div></form></div>
<div id="app" style="display:none">
<header>
  <h1>DISCLOSE-MESH STATUS <span class="tag" id="ts"></span></h1>
  <div><span id="status">loading…</span> <button onclick="refresh()">Refresh</button> <button onclick="logout()">Logout</button></div>
</header>
<main id="grid"></main>
</div>
<script>
let TOK=sessionStorage.getItem("admin_tok")||"";
function login(e){e.preventDefault();TOK=document.getElementById("tok").value;sessionStorage.setItem("admin_tok",TOK);show();refresh();}
function logout(){sessionStorage.removeItem("admin_tok");location.reload();}
function show(){document.getElementById("login").style.display="none";document.getElementById("app").style.display="block";}
async function refresh(){
  const st=document.getElementById("status");st.textContent="…";
  try{
    const r=await fetch("/api/admin/health",{headers:{authorization:"Bearer "+TOK}});
    if(r.status===401){document.getElementById("loginErr").textContent="bad token";document.getElementById("login").style.display="flex";document.getElementById("app").style.display="none";return;}
    if(!r.ok)throw new Error("HTTP "+r.status);
    const d=await r.json();render(d);st.innerHTML='<span class="dot ok"></span>live';
  }catch(e){st.innerHTML='<span class="dot err"></span>'+e.message;}
}
function render(d){
  document.getElementById("ts").textContent=d.ts;
  const g=document.getElementById("grid");g.innerHTML="";
  function card(t,html){g.insertAdjacentHTML("beforeend",'<div class="card"><h2>'+t+"</h2>"+html+"</div>");}
  function row(k,v,cls){return '<div class="row"><span>'+k+'</span><span class="'+(cls||"")+'">'+v+"</span></div>";}
  card("Tokens",row("issued",d.tokens.total)+row("verified",d.tokens.verified,"ok")+row("released",d.tokens.released)+row("verify rate",(d.tokens.verify_rate*100).toFixed(2)+"%"));
  card("Inbound (form/contact)","<div class=big>"+d.inbound.last_24h+"</div><div class=mute>last 24h</div>"+row("last 1h",d.inbound.last_1h)+row("total",d.inbound.total)+row("tickets "+(new Date()).getUTCFullYear(),d.inbound.tickets_year));
  card("Mail Queue",row("retry depth",d.mail.retry_queue,d.mail.retry_queue>50?"warn":"")+row("DLQ",d.mail.dlq,d.mail.dlq>0?"err":"ok")+row("bounces",d.mail.bounces,d.mail.bounces>10?"warn":"")+row("receipts",d.mail.receipts));
  card("Security",row("blocked IPs",d.security.blocked_ips)+row("abuse events",d.security.abuse_events,d.security.abuse_events>0?"warn":""));
  card("Cascade Health",row("healthy",d.cascade.healthy,"ok")+row("stale",d.cascade.stale,d.cascade.stale>0?"err":"")+row("total",d.cascade.heartbeats.length));
  let hbHtml='<table><tr><th>script</th><th>status</th><th>count</th><th>age</th><th>note</th></tr>';
  if(!d.cascade.heartbeats.length)hbHtml+='<tr><td colspan=5 class=empty>no heartbeats yet — wrap cascade scripts</td></tr>';
  for(const h of d.cascade.heartbeats){const cls=h.stale?"err":(h.status==="error"?"err":"ok");hbHtml+="<tr><td>"+h.script+'</td><td class="'+cls+'">'+h.status+"</td><td>"+(h.count??"-")+'</td><td class="'+(h.stale?"err":"mute")+'">'+(h.age_sec<60?h.age_sec+"s":Math.floor(h.age_sec/60)+"m")+"</td><td class=mute>"+(h.note||"")+"</td></tr>";}
  hbHtml+="</table>";
  g.insertAdjacentHTML("beforeend",'<div class="card full"><h2>Cascade Heartbeats</h2>'+hbHtml+"</div>");
  let eHtml='<table><tr><th>when</th><th>script</th><th>message</th></tr>';
  if(!d.errors.length)eHtml+='<tr><td colspan=3 class=empty>no errors logged</td></tr>';
  for(const e of d.errors)eHtml+="<tr><td class=mute>"+e.ts+"</td><td>"+e.script+'</td><td class=err>'+(e.message||"").replace(/[<>&]/g,c=>({"<":"&lt;",">":"&gt;","&":"&amp;"}[c]))+"</td></tr>";
  eHtml+="</table>";
  g.insertAdjacentHTML("beforeend",'<div class="card full"><h2>Recent Errors (7d)</h2>'+eHtml+"</div>");
}
async function ec(action,body){const r=await fetch("/api/admin/cascade/edge/"+action,{method:body?"POST":"GET",headers:{authorization:"Bearer "+TOK,"content-type":"application/json"},body:body?JSON.stringify(body):undefined});return r.json();}
async function refreshTg(){
  try{const r=await fetch("/api/admin/tg/messages?limit=200",{headers:{authorization:"Bearer "+TOK}});const d=await r.json();
    const x=document.getElementById("tg");if(!x)return;
    let html='<h2>Telegram inbound (' + (d.total || 0) + ')</h2>';
    if(!d.items||!d.items.length){html+='<div class=empty>no messages yet — when someone DMs @SR709_BOT, they appear here</div>';}
    else{
      html+='<table style="width:100%;font-size:12px"><tr><th>when</th><th>from</th><th>username</th><th>message</th></tr>';
      for(const m of d.items){
        const t=(m.text||"").replace(/[<>&]/g,c=>({"<":"&lt;",">":"&gt;","&":"&amp;"}[c]));
        html+='<tr><td class=mute style="white-space:nowrap">'+m.ts+'</td><td>'+m.from_name+'</td><td class=mute>'+(m.from_username?'@'+m.from_username:'-')+'</td><td>'+t+'</td></tr>';
      }
      html+='</table>';
    }
    x.innerHTML=html;
  }catch(e){}
}
function injectTgPanel(){const g=document.getElementById("grid");if(!g||document.getElementById("tg"))return;g.insertAdjacentHTML("beforeend",'<div class="card full" id="tg"></div>');refreshTg();}
async function refreshVisits(){
  try{const r=await fetch("/api/admin/visits",{headers:{authorization:"Bearer "+TOK}});const d=await r.json();
    const x=document.getElementById("visits");if(!x)return;
    let html='<h2>Website visitors (sampled, last 30d)</h2><div class=big>'+(d.total_30d||0).toLocaleString()+'</div><div class=mute>~visitors last 30 days</div>';
    if(d.days&&d.days.length){
      html+='<table style="margin-top:10px;width:100%;font-size:12px"><tr><th>day</th><th>visits</th></tr>';
      for(const day of d.days.slice(-14).reverse())html+='<tr><td>'+day.day+'</td><td>'+day.visits.toLocaleString()+'</td></tr>';
      html+='</table>';
    }
    x.innerHTML=html;
  }catch(e){}
}
function injectVisitsPanel(){const g=document.getElementById("grid");if(!g||document.getElementById("visits"))return;g.insertAdjacentHTML("beforeend",'<div class="card" id="visits"></div>');refreshVisits();}
async function refreshEdge(){
  try{const s=await ec("status");
    const x=document.getElementById("edge");if(!x)return;
    const c=s.ctrl,st=s.state;
    x.innerHTML='<h2>Edge Cascade (zero-IP)</h2>'
      +'<div class=row><span>status</span><span class="'+(c.enabled?"ok":"mute")+'">'+(c.enabled?"ARMED":"paused")+'</span></div>'
      +'<div class=row><span>progress</span><span>'+st.processed.toLocaleString()+' / '+(s.total_bytes?Math.round(s.total_bytes/220).toLocaleString():"?")+' ('+s.pct+'%)</span></div>'
      +'<div class=row><span>mail ok / err</span><span class="ok">'+st.mail_ok.toLocaleString()+'</span> / <span class="err">'+st.mail_err.toLocaleString()+'</span></div>'
      +'<div class=row><span>log inject ok / err</span><span class="ok">'+st.log_ok.toLocaleString()+'</span> / <span class="err">'+st.log_err.toLocaleString()+'</span></div>'
      +'<div class=row><span>urlscan ok</span><span>'+st.urlscan_ok.toLocaleString()+'</span></div>'
      +'<div class=row><span>otx ok</span><span>'+st.otx_ok.toLocaleString()+'</span></div>'
      +'<div class=row><span>last tick</span><span class=mute>'+(st.last_tick||"-")+'</span></div>'
      +'<div style="margin-top:12px;display:flex;gap:6px;flex-wrap:wrap">'
      +'<button onclick="armEdge(true)">ARM</button>'
      +'<button onclick="armEdge(false)">PAUSE</button>'
      +'<button onclick="toggleCh(\'mail\')">mail '+(c.channels.mail?"✓":"✗")+'</button>'
      +'<button onclick="toggleCh(\'log\')">log '+(c.channels.log?"✓":"✗")+'</button>'
      +'<button onclick="toggleCh(\'urlscan\')">urlscan '+(c.channels.urlscan?"✓":"✗")+'</button>'
      +'<button onclick="toggleCh(\'otx\')">otx '+(c.channels.otx?"✓":"✗")+'</button>'
      +'<button onclick="togglePaid()">paid-tier '+(c.paid?"✓":"✗")+'</button>'
      +'<button onclick="manualTick()">tick now</button>'
      +'<button onclick="if(confirm(\'reset cursor to 0?\'))ec(\'reset\',{}).then(refreshEdge)">reset</button>'
      +'</div>';
  }catch(e){}
}
async function armEdge(on){await ec("control",{enabled:on});refreshEdge();}
async function toggleCh(ch){const s=await ec("status");const cur=s.ctrl.channels[ch];await ec("control",{channels:{[ch]:!cur}});refreshEdge();}
async function togglePaid(){const s=await ec("status");await ec("control",{paid:!s.ctrl.paid});refreshEdge();}
async function manualTick(){await ec("tick",{});refreshEdge();}
function injectEdgePanel(){const g=document.getElementById("grid");if(!g||document.getElementById("edge"))return;g.insertAdjacentHTML("afterbegin",'<div class="card full" id="edge"></div>');refreshEdge();}
const _origRender=render;render=function(d){_origRender(d);injectEdgePanel();injectTgPanel();injectVisitsPanel();};
if(TOK){show();refresh();}
setInterval(()=>{if(TOK&&document.getElementById("app").style.display!=="none"){refresh();refreshEdge();refreshTg();refreshVisits();}},15000);
</script></body></html>`;

async function listKvAll(ns: KVNamespace, prefix: string, max = 100) {
  const keys: { name: string }[] = [];
  let cursor: string | undefined;
  do {
    const r = await ns.list({ prefix, cursor, limit: 1000 });
    for (const k of r.keys) keys.push({ name: k.name });
    cursor = r.cursor || undefined;
    if (keys.length >= max * 4) break;
  } while (cursor);
  return keys;
}

function jsonResp(obj: any, status = 200, extraHeaders: Record<string, string> = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders },
  });
}

async function rateLimited(env: Env, key: string, limit: number, windowSec: number): Promise<{ ok: boolean; retryAfter: number }> {
  const now = Math.floor(Date.now() / 1000);
  const windowStart = now - (now % windowSec);
  const elapsed = now - windowStart;
  const k = `rl:${key}:${windowStart}`;
  const cur = parseInt((await env.INBOUND.get(k)) || "0", 10) || 0;
  const next = cur + 1;
  await env.INBOUND.put(k, String(next), { expirationTtl: windowSec * 2 });
  if (next > limit) return { ok: false, retryAfter: Math.max(1, windowSec - elapsed) };
  return { ok: true, retryAfter: 0 };
}

function rateLimitResp(retryAfter: number) {
  return jsonResp({ error: "rate_limited", retry_after: retryAfter }, 429, { "retry-after": String(retryAfter) });
}

async function isBlocked(env: Env, ip: string): Promise<boolean> {
  if (!ip) return false;
  const v = await env.INBOUND.get(`block:ip:${ip}`);
  return !!v;
}

function logAbuse(env: Env, ctx: ExecutionContext, entry: Record<string, any>) {
  const key = `abuse:${new Date().toISOString()}-${crypto.randomUUID().slice(0, 8)}`;
  ctx.waitUntil(env.INBOUND.put(key, JSON.stringify(entry), { expirationTtl: 86400 * 90 }));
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

// ===== Auto-acknowledgment via Resend =====
async function sendAutoAck(env: any, to: string, name: string, ticket: string, source: "form" | "email"): Promise<void> {
  if (!env.RESEND_API_KEY) return;
  const greet = name ? `Hi ${name.split(" ")[0]},` : "Hello,";
  const text = `${greet}

Just confirming I received your ${source === "form" ? "submission" : "message"} — thank you for taking the time to reach out.

I'll review it and get back to you personally within the next day or two. If
in the meantime you'd prefer a faster channel, you can also reach me on
Telegram (https://t.me/SR709_BOT).

Internal reference: ${ticket}

Thank you,
Mukesh
`;
  const html = `<!doctype html><html><body style="font:15px/1.55 system-ui,sans-serif;color:#111;max-width:640px;margin:24px auto;padding:0 24px">
<p>${greet.replace("<","&lt;")}</p>
<p>Just confirming I received your ${source === "form" ? "submission" : "message"} — thank you for taking the time to reach out.</p>
<p>I'll review it and get back to you personally within the next day or two. If in the meantime you'd prefer a faster channel, you can reach me on <a href="https://t.me/SR709_BOT">Telegram</a>.</p>
<p style="color:#666;font-size:13px">Internal reference: ${ticket}</p>
<p>Thank you,<br>Mukesh</p>
</body></html>`;
  try {
    await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json",
        "User-Agent": "disclose-mesh/1.0 (https://saviourr.org)",
      },
      body: JSON.stringify({
        from: "MSK <security@saviourr.org>",
        to: [to],
        reply_to: "security@saviourr.org",
        subject: `[${ticket}] Coordinated Vulnerability Disclosure — receipt acknowledged`,
        text,
        html,
        headers: {
          "List-Unsubscribe": `<mailto:unsubscribe@saviourr.org?subject=unsub-${ticket}>, <https://saviourr.org/.well-known/security.txt>`,
          "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
          "Auto-Submitted": "auto-replied",
          "X-Disclose-Mesh-Ticket": ticket,
          "X-Disclose-Mesh-Source": source,
        },
      }),
    });
  } catch (_e) { /* swallow */ }
}

// ===== Telegram bot 2-way relay =====
async function tgSend(env: Env, payload: Record<string, any>): Promise<any> {
  const r = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  return r.json();
}

const TG_WELCOME = `Hi — Mukesh here.

Direct line if you'd rather talk privately than over email.

Quick line on who you are and what company you're with would help me route this fast. If it's about a disclosure I've reached out to your company about, mention the company name and I'll pick it up from there.

I monitor this chat directly — replies come back here.

Mukesh`;

const TG_PGP = `*Researcher PGP*

Fingerprint:
\`E99E899CCBE3B8EE37631D3354DE70513B5ADA07\`

Public key:
https://saviourr.org/.well-known/openpgpkey/researcher.asc

Encrypted form (browser-side, no signup):
https://saviourr.org/

Email (DKIM-aligned, replies via gmail send-as):
security@saviourr.org`;

const TG_VERIFY = `*Verify researcher identity*

1. PGP fingerprint must match: \`E99E899CCBE3B8EE37631D3354DE70513B5ADA07\`
2. Manifest UAM-1 (signed): https://saviourr.org/uam-1.json
3. CSAF Trusted Provider feed: https://saviourr.org/.well-known/csaf/feeds/all.json
4. security.txt: https://saviourr.org/.well-known/security.txt
5. PGP key: https://saviourr.org/.well-known/openpgpkey/researcher.asc

Manifest is signed + OpenTimestamps-anchored to Bitcoin block ledger.`;

async function handleTelegramUpdate(update: any, env: Env): Promise<void> {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
  const operatorChat = env.TELEGRAM_CHAT_ID;

  // 1) Operator replies in their own chat — relay back to original user
  if (update.message?.chat?.id?.toString() === operatorChat &&
      update.message?.reply_to_message?.text) {
    const replyText = update.message.text || "";
    const origText = update.message.reply_to_message.text || "";
    // Format we use when forwarding: "[uid:<chat_id>:<name>] <body>"
    const m = origText.match(/\[uid:(-?\d+):/);
    if (m && replyText) {
      await tgSend(env, {
        chat_id: m[1],
        text: replyText,
        parse_mode: "Markdown",
      });
      // ack to operator
      await tgSend(env, {
        chat_id: operatorChat,
        text: `↪ relayed to user ${m[1]}`,
        reply_to_message_id: update.message.message_id,
      });
    }
    return;
  }

  // 2) Inbound from disclosing party — handle commands or relay to operator
  const msg = update.message;
  if (!msg || !msg.chat) return;
  const fromChat = msg.chat.id;
  const fromName = [msg.from?.first_name, msg.from?.last_name, msg.from?.username && `@${msg.from.username}`].filter(Boolean).join(" ").trim() || "anonymous";
  const text = msg.text || msg.caption || "";

  // Commands
  if (text.startsWith("/start")) {
    await tgSend(env, { chat_id: fromChat, text: TG_WELCOME, parse_mode: "Markdown", disable_web_page_preview: true });
    return;
  }
  if (text.startsWith("/pgp")) {
    await tgSend(env, { chat_id: fromChat, text: TG_PGP, parse_mode: "Markdown", disable_web_page_preview: true });
    return;
  }
  if (text.startsWith("/verify")) {
    await tgSend(env, { chat_id: fromChat, text: TG_VERIFY, parse_mode: "Markdown", disable_web_page_preview: true });
    return;
  }
  if (text.startsWith("/site")) {
    await tgSend(env, { chat_id: fromChat, text: "https://saviourr.org" });
    return;
  }

  // Otherwise — relay to operator + persist + forward to gmail
  if (text) {
    const tag = `[uid:${fromChat}:${fromName.slice(0, 40)}]`;
    const tsKey = `tg:${Date.now()}-${msg.message_id}`;
    await env.INBOUND.put(tsKey, JSON.stringify({
      from_chat: fromChat,
      from_name: fromName,
      from_username: msg.from?.username || "",
      text: text.slice(0, 5000),
      ts: new Date().toISOString(),
      message_id: msg.message_id,
    }), { expirationTtl: 86400 * 365 });
    await tgSend(env, {
      chat_id: operatorChat,
      text: `🔔 *Disclosure relay*\nFrom: ${fromName}\n\n${tag}\n\n${text.slice(0, 3500)}`,
      parse_mode: "Markdown",
      disable_web_page_preview: true,
    });
    // forward to gmail via CF Email Routing send_email binding
    try {
      const TgEmail = (env as any).TG_TO_GMAIL;
      if (TgEmail) {
        const { EmailMessage } = await import("cloudflare:email");
        const subject = `[Telegram] ${fromName}${msg.from?.username ? " (@"+msg.from.username+")" : ""}`;
        const body = `From Telegram (@SR709_BOT relay)
From:     ${fromName}
Username: ${msg.from?.username ? "@"+msg.from.username : "(none)"}
Chat ID:  ${fromChat}
Time:     ${new Date().toISOString()}

To reply: open Telegram → @SR709_BOT → Reply to the relayed message.

------- Message -------
${text.slice(0, 5000)}
`;
        const mime = [
          `From: Telegram Relay <noreply@saviourr.org>`,
          `To: mst478293@gmail.com`,
          `Subject: ${subject.replace(/[\r\n]/g, " ").slice(0, 200)}`,
          `Message-ID: <tg-${Date.now()}-${msg.message_id}@saviourr.org>`,
          `MIME-Version: 1.0`,
          `Content-Type: text/plain; charset=utf-8`,
          ``,
          body,
        ].join("\r\n");
        const em = new EmailMessage("noreply@saviourr.org", "mst478293@gmail.com", mime);
        await TgEmail.send(em);
      }
    } catch (_e) { /* swallow — TG relay still works without gmail forward */ }
    // confirm to user
    await tgSend(env, {
      chat_id: fromChat,
      text: "✓ Relayed to MSK. You will receive a reply in this chat.",
    });
  }
}

function html(body: string, title = "DISCLOSE-MESH") {
  return new Response(`<!doctype html><meta charset=utf-8><title>${title}</title>
<style>body{font:16px/1.5 system-ui;max-width:680px;margin:4rem auto;padding:0 1rem;color:#111}code{background:#f4f4f4;padding:2px 6px;border-radius:4px}</style>
${body}`, { headers: { "content-type": "text/html; charset=utf-8" } });
}

// Security headers applied to every outbound response.
// Strict CSP, HSTS preload, no MIME sniffing, no framing, strict referrer.
function applySecurityHeaders(res: Response, isHtml: boolean): Response {
  const h = new Headers(res.headers);
  h.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  h.set("X-Content-Type-Options", "nosniff");
  h.set("X-Frame-Options", "DENY");
  h.set("Referrer-Policy", "strict-origin-when-cross-origin");
  h.set("Permissions-Policy",
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()");
  h.set("Cross-Origin-Opener-Policy", "same-origin");
  h.set("Cross-Origin-Resource-Policy", "same-origin");
  h.set("X-Permitted-Cross-Domain-Policies", "none");
  h.set("X-DNS-Prefetch-Control", "off");
  h.set("Origin-Agent-Cluster", "?1");
  if (isHtml) {
    // openpgp.js needs 'wasm-unsafe-eval' for its WebAssembly path
    h.set("Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; " +
      "style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; " +
      "font-src 'self' data:; connect-src 'self' https://saviourr.org; " +
      "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; " +
      "object-src 'none'; upgrade-insecure-requests");
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

const _origExport = {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname;
    const host = (req.headers.get("host") || url.hostname).toLowerCase();

    // L26 passive-relay carrier subdomains: <brand-slug>-disclose.saviourr.org
    // Each request to such a host trips R3 banner + R4 security.txt + R5/R6
    // crawl alerts on the target's existing brand-protection pipe.
    const relayMatch = host.match(/^([a-z0-9-]+)-disclose\.saviourr\.org$/i);
    if (relayMatch) {
      const brand = relayMatch[1];
      const verifyUrl = `https://saviourr.org/r/lookup?slug=${encodeURIComponent(brand)}`;
      const stxt = `Contact: mailto:security@saviourr.org
Encryption: https://saviourr.org/.well-known/openpgpkey/researcher.asc
Preferred-Languages: en
Canonical: https://${host}/.well-known/security.txt
Policy: https://saviourr.org/
Acknowledgments: https://saviourr.org/
Expires: ${new Date(Date.now() + 90 * 86400000).toISOString()}

# DISCLOSE-MESH coordinated disclosure carrier for brand "${brand}"
# Passive-relay artifact (Layer 26). See ${verifyUrl}
`;
      if (p === "/.well-known/security.txt") {
        return new Response(stxt, {
          headers: {
            "content-type": "text/plain",
            "Server": `disclosure-for-${brand}`,
            "X-Disclose-Mesh": `brand=${brand};verify=${verifyUrl}`,
            "Access-Control-Allow-Origin": "*"
          }
        });
      }
      // Default: HTML landing — title + meta = brand keyword for crawler relays
      const html = `<!doctype html><html lang="en"><head>
<meta charset="utf-8">
<title>${brand} — Coordinated Vulnerability Disclosure (ISO/IEC 29147)</title>
<meta name="description" content="Coordinated vulnerability disclosure for ${brand} under ISO/IEC 29147 and RFC 9116. TLP:AMBER. Verification: ${verifyUrl}">
<meta name="robots" content="index,follow">
<meta property="og:title" content="${brand} — Coordinated Vulnerability Disclosure">
<meta property="og:description" content="ISO/IEC 29147 / RFC 9116 / TLP:AMBER coordinated disclosure pointer.">
<meta property="og:url" content="https://${host}/">
<link rel="canonical" href="https://${host}/">
<style>body{font:16px/1.55 system-ui,sans-serif;max-width:720px;margin:48px auto;padding:0 24px;color:#111}h1{font-size:22px;margin:0 0 8px}h2{font-size:15px;margin:28px 0 6px;color:#444}.tag{display:inline-block;font:11px/1 monospace;background:#fff3cd;color:#7a5300;padding:4px 8px;border-radius:3px;margin-right:6px}.k{color:#555;font:13px/1.5 ui-monospace,monospace}a{color:#0a58ca}</style>
</head><body>
<div><span class="tag">TLP:AMBER</span><span class="tag">ISO/IEC 29147</span><span class="tag">RFC 9116</span></div>
<h1>${brand} — Coordinated Vulnerability Disclosure</h1>
<p>This message initiates coordinated vulnerability disclosure (CVD) for
<b>${brand}</b> under ISO/IEC 29147 and RFC 9116. Findings span exposure,
access-control, and data-handling conditions with potential material
impact. Technical detail is withheld until an authorized secure channel
is established, per CVD protocol.</p>

<h2>Requested actions</h2>
<ol>
<li>Acknowledge receipt at <a href="mailto:security@saviourr.org">security@saviourr.org</a>.</li>
<li>Route to your PSIRT, security incident response team, or designated disclosure contact.</li>
<li>Establish an encrypted channel — PGP preferred (Signal acceptable).</li>
</ol>

<p>Upon channel verification, validation summary follows; full advisory
under a standard 90-day disclosure timeline. CVE coordination in progress.
Acknowledgment within 72 hours appreciated. Continued silence will
follow ISO/IEC 30111 escalation procedure.</p>

<h2>Verification &amp; identity</h2>
<p class="k">
Per-target URL: <a href="${verifyUrl}">${verifyUrl}</a><br>
Master manifest (UAM-1, signed): <a href="https://saviourr.org/uam-1.json">saviourr.org/uam-1.json</a><br>
CSAF feed: <a href="https://saviourr.org/.well-known/csaf/feeds/all.json">/.well-known/csaf/feeds/all.json</a><br>
security.txt: <a href="https://${host}/.well-known/security.txt">/.well-known/security.txt</a><br>
PGP fingerprint: E99E 899C CBE3 B8EE 3763 1D33 54DE 7051 3B5A DA07<br>
PGP key: <a href="https://saviourr.org/.well-known/openpgpkey/researcher.asc">/.well-known/openpgpkey/researcher.asc</a><br>
Encrypted contact form (browser-side PGP, no signup): <a href="https://saviourr.org/">saviourr.org</a>
</p>

<p>— MSK · Independent Security Researcher · <a href="https://saviourr.org">saviourr.org</a></p>
<p class="k">Signed-By: E99E899CCBE3B8EE37631D3354DE70513B5ADA07 · Verifiable: <a href="https://saviourr.org/.well-known/openpgpkey/researcher.asc">/.well-known/openpgpkey/researcher.asc</a></p>
</body></html>`;
      return new Response(html, {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "Server": `disclosure-for-${brand}`,
          "X-Disclose-Mesh": `brand=${brand};verify=${verifyUrl}`
        }
      });
    }

    if (p === "/.well-known/security.txt") {
      return new Response(SECURITY_TXT(env.RESEARCHER_DOMAIN), {
        headers: { "content-type": "text/plain" }
      });
    }

    // IndexNow key file (Bing/Yandex push-index ownership proof)
    const inMatch = p.match(/^\/([0-9a-f]{32})\.txt$/i);
    if (inMatch && env.INDEXNOW_KEY && inMatch[1].toLowerCase() === env.INDEXNOW_KEY.toLowerCase()) {
      return new Response(env.INDEXNOW_KEY, {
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

    // ===== /api/* block list =====
    const clientIp = req.headers.get("cf-connecting-ip") || "";
    if (p.startsWith("/api/") && !p.startsWith("/api/admin/") && clientIp && await isBlocked(env, clientIp)) {
      return jsonResp({ error: "blocked" }, 403);
    }

    // ===== /api/support — donation/support form =====
    if (p === "/api/support" && req.method === "POST") {
      try {
        const body = await req.json() as Record<string, any>;
        const name = String(body?.name || "").slice(0, 200);
        const email = String(body?.email || "").slice(0, 320);
        const amount = String(body?.amount || "").slice(0, 32);
        const frequency = String(body?.frequency || "one_time").slice(0, 16);
        const method_pref = String(body?.method_pref || "card").slice(0, 16);
        const message = String(body?.message || "").slice(0, 1000);
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return jsonResp({ ok: false, error: "valid email required" }, 400);
        }
        const ip = req.headers.get("cf-connecting-ip") || "";
        const ua = req.headers.get("user-agent") || "";
        const country = (req as any).cf?.country || "";

        // Rate limit: 5/hr per IP
        const rl = await rateLimited(env, `support:${ip}`, 5, 3600);
        if (!rl.ok) return rateLimitResp(rl.retryAfter);

        // Generate ticket
        const year = new Date().getUTCFullYear();
        const counterKey = `support-counter:${year}`;
        const last = await env.INBOUND.get(counterKey);
        const next = (last ? parseInt(last) : 0) + 1;
        await env.INBOUND.put(counterKey, String(next));
        const ticket = `SVR-SUP-${year}-${String(next).padStart(4, "0")}`;
        const id = "sup-" + crypto.randomUUID();
        await env.INBOUND.put(id, JSON.stringify({
          ticket, type: "support",
          received_at: new Date().toISOString(),
          name, email, amount, frequency, method_pref, message,
          ip, ua, country,
        }), { expirationTtl: 86400 * 365 });
        await env.INBOUND.put(`ticket:${ticket}`, id, { expirationTtl: 86400 * 365 });

        // Telegram ping
        const env2: any = env;
        if (env2.TELEGRAM_BOT_TOKEN && env2.TELEGRAM_CHAT_ID) {
          ctx.waitUntil(fetch(`https://api.telegram.org/bot${env2.TELEGRAM_BOT_TOKEN}/sendMessage`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              chat_id: env2.TELEGRAM_CHAT_ID,
              text: `❤️ ${ticket}\nFrom: ${name} <${email}>\nAmount: ${amount} (${frequency})\nMethod: ${method_pref}\n${message ? "Note: " + message.slice(0,300) : ""}`,
              disable_web_page_preview: true,
            }),
          }).catch(() => {}));
        }

        // Auto-ack via Resend with method-specific instructions
        if (env2.RESEND_API_KEY) {
          const greet = name ? `Hi ${name.split(" ")[0]},` : "Hi,";
          const methodLine = method_pref === "crypto"
            ? "I'll reply within a few hours with current BTC + ETH addresses (rotated for privacy)."
            : method_pref === "bank"
            ? "I'll reply within a few hours with bank transfer details (Wise / SEPA / SWIFT depending on your region)."
            : "I'll reply within a few hours with a one-time Stripe payment link for the amount you chose.";
          const text = `${greet}

Thank you. Your support keeps this disclosure work running.

Ticket: ${ticket}
Amount: ${amount} (${frequency.replace("_", " ")})
Preferred method: ${method_pref}

${methodLine}

No payment is taken from this confirmation email — wait for my next reply with the payment link or address.

— MSK
Independent Security Researcher
https://saviourr.org

Signed-By: E99E899CCBE3B8EE37631D3354DE70513B5ADA07
Verifiable: https://saviourr.org/.well-known/openpgpkey/researcher.asc
`;
          ctx.waitUntil(fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: {
              "Authorization": `Bearer ${env2.RESEND_API_KEY}`,
              "Content-Type": "application/json",
              "User-Agent": "disclose-mesh/1.0 (https://saviourr.org)",
            },
            body: JSON.stringify({
              from: "MSK <security@saviourr.org>",
              to: [email],
              reply_to: "security@saviourr.org",
              subject: `[${ticket}] Thanks — payment instructions on the way`,
              text,
              headers: {
                "X-Disclose-Mesh-Ticket": ticket,
                "X-Disclose-Mesh-Source": "support",
                "Auto-Submitted": "auto-replied",
              },
            }),
          }).catch(() => {}));
        }

        return jsonResp({ ok: true, ticket, id });
      } catch (e: any) {
        return jsonResp({ ok: false, error: String(e?.message || e).slice(0, 200) }, 500);
      }
    }

    // ===== Honeypot routes — auto-block scanner IPs =====
    // These paths should NEVER be hit legitimately. Anyone hitting them
    // is enumerating; add to KV blocklist for 24h on first hit.
    const HONEYPOT_PATHS = [
      "/wp-login.php", "/wp-admin/", "/wp-admin/setup-config.php",
      "/administrator/", "/admin/login.php", "/admin/index.php",
      "/phpmyadmin/", "/manager/html", "/.env", "/.git/HEAD",
      "/console/", "/jmx-console/", "/jenkins/login",
      "/owa/", "/ecp/", "/aspnet_client/",
      "/_admin/", "/cpanel", "/plesk", "/vendor/phpunit",
    ];
    if (HONEYPOT_PATHS.some(hp => p === hp || p.startsWith(hp + "/"))) {
      const ip = req.headers.get("cf-connecting-ip") || "";
      if (ip) {
        ctx.waitUntil(env.TARGETS.put(`block:${ip}`, JSON.stringify({
          reason: "honeypot_hit", path: p,
          ts: new Date().toISOString(),
        }), { expirationTtl: 86400 }));
        ctx.waitUntil(logAbuse(env, ctx, {
          ip, path: p, ua: req.headers.get("user-agent") || "",
          country: (req as any).cf?.country || "",
          honeypot: true,
        }));
      }
      return new Response("not found", { status: 404 });
    }

    // ===== /security.txt convenience redirect =====
    // Some scanners look at /security.txt instead of /.well-known/security.txt
    if (p === "/security.txt") {
      return Response.redirect(`https://${host}/.well-known/security.txt`, 301);
    }

    // ===== Body size cap on all non-blob endpoints (1 MB) =====
    if (req.method === "POST" && !p.match(/^\/api\/r\/[a-f0-9]{32}\/blob$/) && !p.match(/^\/api\/admin\/cascade\/upload/)) {
      const cl = parseInt(req.headers.get("content-length") || "0");
      if (cl > 1_000_000) return jsonResp({ error: "payload too large" }, 413);
    }

    // ===== Telegram webhook — 2-way disclosure relay =====
    // Bot @SR709_BOT receives messages from companies' security teams,
    // forwards them to operator's Telegram with "Reply" button. Operator's
    // reply is routed back to the originating user.
    if (p === "/api/tg/webhook" && req.method === "POST") {
      const tgSecret = await env.TARGETS.get("tg:webhook_secret");
      const recvSecret = req.headers.get("x-telegram-bot-api-secret-token");
      if (tgSecret && recvSecret !== tgSecret) return jsonResp({ error: "unauthorized" }, 401);
      if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return jsonResp({ ok: true });
      const update = await req.json().catch(() => ({})) as any;
      ctx.waitUntil(handleTelegramUpdate(update, env));
      return jsonResp({ ok: true });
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

    // GET /api/r/:token/blob  -> encrypted findings (gated)
    const apiBlobMatch = p.match(/^\/api\/r\/([a-f0-9]{32})\/blob$/);
    if (apiBlobMatch && req.method === "GET") {
      const token = apiBlobMatch[1];
      const released = await env.VERIFIED.get(`released:${token}`);
      if (!released) return jsonResp({ error: "not released", message: "Senior contact must initiate via security@ first." }, 403);
      if (!env.REPORTS) return jsonResp({ error: "no storage" }, 503);
      const obj = await env.REPORTS.get(`${token}.asc`);
      if (!obj) return jsonResp({ error: "not found" }, 404);
      return new Response(obj.body, {
        headers: {
          "content-type": "application/pgp-encrypted",
          "content-disposition": `attachment; filename="${token}.asc"`,
        },
      });
    }

    // POST /api/r/:token/verify  -> VerifyResult JSON
    const apiVerMatch = p.match(/^\/api\/r\/([a-f0-9]{32})\/verify$/);
    if (apiVerMatch && req.method === "POST") {
      const rl = await rateLimited(env, `verify:${clientIp}`, 10, 60);
      if (!rl.ok) return rateLimitResp(rl.retryAfter);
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

    // Public admin dashboard shell (HTML, prompts for token client-side, no server auth)
    if (p === "/api/admin/ui" && req.method === "GET") {
      return new Response(ADMIN_DASHBOARD_HTML, {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
      });
    }

    // ===== Admin API (Bearer-token protected) =====
    if (p.startsWith("/api/admin/")) {
      const rlAdmin = await rateLimited(env, `admin:${clientIp}`, 60, 60);
      if (!rlAdmin.ok) return rateLimitResp(rlAdmin.retryAfter);
      const auth = req.headers.get("authorization") || "";
      if (!env.ADMIN_TOKEN || auth !== "Bearer " + env.ADMIN_TOKEN) {
        return jsonResp({ error: "unauthorized" }, 401);
      }

      // GET /api/admin/visits — daily visitor counts (sampled ×5)
      if (p === "/api/admin/visits" && req.method === "GET") {
        const keys = await listKvAll(env.INBOUND, "visits:", 90);
        keys.sort((a, b) => (a.name < b.name ? 1 : -1));
        const days: { day: string; visits: number }[] = [];
        let total = 0;
        for (const k of keys.slice(0, 30)) {
          const raw = await env.INBOUND.get(k.name);
          const n = parseInt(raw || "0", 10) || 0;
          days.push({ day: k.name.slice(7), visits: n });
          total += n;
        }
        return jsonResp({ days, total_30d: total });
      }

      // GET /api/admin/health — aggregated dashboard data
      if (p === "/api/admin/health" && req.method === "GET") {
        const now = Date.now();
        const cutoff24 = now - 86400 * 1000;
        const cutoff1h = now - 3600 * 1000;

        const [tokenKeys, verifiedKeys, releasedKeys, inboundKeys, abuseKeys, blockKeys, retryKeys, dlqKeys, bounceKeys, receiptKeys, hbKeys, errKeys] = await Promise.all([
          listKvAll(env.TARGETS, "tok:", 5000),
          listKvAll(env.VERIFIED, "v:", 5000),
          listKvAll(env.VERIFIED, "released:", 5000),
          listKvAll(env.INBOUND, "form:", 5000),
          listKvAll(env.INBOUND, "abuse:", 5000),
          listKvAll(env.INBOUND, "block:ip:", 5000),
          listKvAll(env.INBOUND, "mtaq:retry:", 5000),
          listKvAll(env.INBOUND, "mtaq:dlq:", 5000),
          listKvAll(env.INBOUND, "bounce:", 5000),
          listKvAll(env.INBOUND, "receipt:", 5000),
          listKvAll(env.INBOUND, "hb:", 200),
          listKvAll(env.INBOUND, "err:", 200),
        ]);

        let inbound24h = 0, inbound1h = 0;
        for (const k of inboundKeys) {
          const m = k.name.match(/^form:(\d+)-/);
          if (!m) continue;
          const ts = parseInt(m[1], 10);
          if (ts >= cutoff24) inbound24h++;
          if (ts >= cutoff1h) inbound1h++;
        }

        const heartbeats: any[] = [];
        for (const k of hbKeys) {
          const raw = await env.INBOUND.get(k.name);
          if (!raw) continue;
          try {
            const o = JSON.parse(raw);
            const age = now - (o.ts || 0);
            heartbeats.push({ script: k.name.slice(3), ...o, age_sec: Math.round(age / 1000), stale: age > 600_000 });
          } catch {}
        }
        heartbeats.sort((a, b) => a.script.localeCompare(b.script));

        const errors: any[] = [];
        const errSorted = errKeys.sort((a, b) => (a.name < b.name ? 1 : -1)).slice(0, 20);
        for (const k of errSorted) {
          const raw = await env.INBOUND.get(k.name);
          if (!raw) continue;
          try { errors.push({ key: k.name, ...JSON.parse(raw) }); } catch {}
        }

        const year = new Date().getUTCFullYear();
        const counter = await env.INBOUND.get(`ticket:counter:${year}`);

        return jsonResp({
          ts: new Date().toISOString(),
          tokens: {
            total: tokenKeys.length,
            verified: verifiedKeys.length,
            released: releasedKeys.length,
            verify_rate: tokenKeys.length ? (verifiedKeys.length / tokenKeys.length) : 0,
          },
          inbound: {
            total: inboundKeys.length,
            last_24h: inbound24h,
            last_1h: inbound1h,
            tickets_year: parseInt(counter || "0", 10) || 0,
          },
          mail: {
            retry_queue: retryKeys.length,
            dlq: dlqKeys.length,
            bounces: bounceKeys.length,
            receipts: receiptKeys.length,
          },
          security: {
            blocked_ips: blockKeys.length,
            abuse_events: abuseKeys.length,
          },
          cascade: {
            heartbeats,
            healthy: heartbeats.filter(h => !h.stale).length,
            stale: heartbeats.filter(h => h.stale).length,
          },
          errors,
        });
      }

      // POST /api/admin/heartbeat { script, status, count?, note? }
      if (p === "/api/admin/heartbeat" && req.method === "POST") {
        const body = await req.json().catch(() => ({})) as any;
        const script = String(body.script || "").slice(0, 64).replace(/[^a-zA-Z0-9._-]/g, "");
        if (!script) return jsonResp({ error: "script required" }, 400);
        await env.INBOUND.put(`hb:${script}`, JSON.stringify({
          ts: Date.now(),
          status: String(body.status || "running").slice(0, 32),
          count: typeof body.count === "number" ? body.count : undefined,
          note: typeof body.note === "string" ? body.note.slice(0, 200) : undefined,
        }), { expirationTtl: 86400 });
        return jsonResp({ ok: true });
      }

      // ===== Edge Cascade controls =====
      if (p === "/api/admin/cascade/edge/status" && req.method === "GET") {
        return jsonResp(await getEdgeStatus(env as any));
      }
      if (p === "/api/admin/cascade/edge/control" && req.method === "POST") {
        const body = await req.json().catch(() => ({})) as any;
        const cur = await getEdgeCtrl(env as any);
        const next = {
          enabled: typeof body.enabled === "boolean" ? body.enabled : cur.enabled,
          channels: { ...cur.channels, ...(body.channels || {}) },
          paid: typeof body.paid === "boolean" ? body.paid : cur.paid,
          urlscan_key: body.urlscan_key ?? cur.urlscan_key,
          otx_key: body.otx_key ?? cur.otx_key,
        };
        await setEdgeCtrl(env as any, next);
        return jsonResp({ ok: true, ctrl: next });
      }
      if (p === "/api/admin/cascade/edge/reset" && req.method === "POST") {
        await resetEdgeState(env as any);
        return jsonResp({ ok: true });
      }
      if (p === "/api/admin/cascade/edge/tick" && req.method === "POST") {
        // manual trigger for testing
        const result = await edgeTick(env as any, ctx);
        return jsonResp({ ok: true, ...result });
      }
      if (p === "/api/admin/tokens/load-tick" && req.method === "POST") {
        const r = await tokenLoaderTick(env as any);
        return jsonResp({ ok: true, ...r });
      }
      if (p === "/api/admin/tokens/load-status" && req.method === "GET") {
        return jsonResp(await tokenLoaderStatus(env as any));
      }
      if (p === "/api/admin/tokens/load-reset" && req.method === "POST") {
        await tokenLoaderReset(env as any);
        return jsonResp({ ok: true });
      }
      if (p === "/api/admin/cascade/edge/enqueue-all" && req.method === "POST") {
        // Fire-and-forget producer; reads R2, enqueues 507k messages.
        ctx.waitUntil(edgeEnqueueAll(env as any, ctx).then(r =>
          env.INBOUND.put("hb:enqueue", JSON.stringify({ ts: Date.now(), status: "done", count: r.enqueued }), { expirationTtl: 86400 })
        ).catch(e =>
          env.INBOUND.put(`err:${Date.now()}-enqueue`, JSON.stringify({ script: "enqueue", message: String(e), ts: new Date().toISOString() }), { expirationTtl: 86400 * 7 })
        ));
        return jsonResp({ ok: true, status: "started" }, 202);
      }

      // POST /api/admin/error { script, message }
      if (p === "/api/admin/error" && req.method === "POST") {
        const body = await req.json().catch(() => ({})) as any;
        const script = String(body.script || "unknown").slice(0, 64);
        const message = String(body.message || "").slice(0, 1000);
        const id = `err:${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        await env.INBOUND.put(id, JSON.stringify({ script, message, ts: new Date().toISOString() }), { expirationTtl: 86400 * 7 });
        return jsonResp({ ok: true, id });
      }

      // GET /api/admin/abuse?limit=200
      if (p === "/api/admin/abuse" && req.method === "GET") {
        const lim = Math.min(parseInt(url.searchParams.get("limit") || "200", 10) || 200, 1000);
        const keys = await listKvAll(env.INBOUND, "abuse:", lim);
        keys.sort((a, b) => (a.name < b.name ? 1 : -1));
        const top = keys.slice(0, lim);
        const out: any[] = [];
        for (const k of top) {
          const raw = await env.INBOUND.get(k.name);
          if (!raw) continue;
          try { out.push({ id: k.name, ...JSON.parse(raw) }); } catch {}
        }
        return jsonResp({ items: out, count: out.length });
      }

      // POST /api/admin/block { ip, reason }
      if (p === "/api/admin/block" && req.method === "POST") {
        try {
          const body: any = await req.json();
          const ip = String(body?.ip || "").slice(0, 64);
          const reason = String(body?.reason || "").slice(0, 500);
          if (!ip) return jsonResp({ error: "missing ip" }, 400);
          await env.INBOUND.put(`block:ip:${ip}`, JSON.stringify({ at: new Date().toISOString(), reason }));
          return jsonResp({ ok: true, ip, reason });
        } catch (e: any) {
          return jsonResp({ error: e?.message || String(e) }, 500);
        }
      }

      // DELETE /api/admin/block/:ip
      const adminBlockMatch = p.match(/^\/api\/admin\/block\/(.+)$/);
      if (adminBlockMatch && req.method === "DELETE") {
        const ip = decodeURIComponent(adminBlockMatch[1]);
        await env.INBOUND.delete(`block:ip:${ip}`);
        return jsonResp({ ok: true, ip, unblocked: true });
      }

      // GET /api/admin/tg/messages — telegram inbound history
      if (p === "/api/admin/tg/messages" && req.method === "GET") {
        const lim = Math.min(parseInt(url.searchParams.get("limit") || "200", 10) || 200, 1000);
        const keys = await listKvAll(env.INBOUND, "tg:", lim);
        keys.sort((a, b) => (a.name < b.name ? 1 : -1));
        const top = keys.slice(0, lim);
        const items: any[] = [];
        for (const k of top) {
          const raw = await env.INBOUND.get(k.name);
          if (!raw) continue;
          try { items.push({ id: k.name, ...JSON.parse(raw) }); } catch {}
        }
        return jsonResp({ items, total: keys.length });
      }

      // GET /api/admin/inbox
      if (p === "/api/admin/inbox" && req.method === "GET") {
        const keys = await listKvAll(env.INBOUND, "form:", 100);
        keys.sort((a, b) => (a.name < b.name ? 1 : -1));
        const top = keys.slice(0, 100);
        const out: any[] = [];
        for (const k of top) {
          const raw = await env.INBOUND.get(k.name);
          if (!raw) continue;
          try {
            const j = JSON.parse(raw);
            out.push({
              id: k.name,
              ticket: j.ticket || null,
              received_at: j.received_at || null,
              encrypted: !!j.encrypted,
              domain_hint: j.domain_hint || j.domain || null,
              country: j.country || null,
              ciphertext_size: typeof j.ciphertext === "string" ? j.ciphertext.length : 0,
            });
          } catch {}
        }
        return jsonResp({ items: out, count: out.length });
      }

      // GET/DELETE/POST /api/admin/inbox/:id  and /:id/release-ticket
      const adminInboxIdMatch = p.match(/^\/api\/admin\/inbox\/(form:[^/]+)(\/release-ticket)?$/);
      if (adminInboxIdMatch) {
        const id = adminInboxIdMatch[1];
        const sub = adminInboxIdMatch[2];

        if (sub === "/release-ticket" && req.method === "POST") {
          return jsonResp({ ok: true, id, note: "stub: confirm-receipt no-op" });
        }

        if (req.method === "GET") {
          const raw = await env.INBOUND.get(id);
          if (!raw) return jsonResp({ error: "not found" }, 404);
          try {
            return jsonResp({ id, ...JSON.parse(raw) });
          } catch {
            return jsonResp({ id, raw });
          }
        }

        if (req.method === "DELETE") {
          const raw = await env.INBOUND.get(id);
          let ticket: string | null = null;
          if (raw) {
            try { ticket = JSON.parse(raw).ticket || null; } catch {}
          }
          await env.INBOUND.delete(id);
          if (ticket) await env.INBOUND.delete(`ticket:${ticket}`);
          return jsonResp({ ok: true, id, ticket });
        }

        return jsonResp({ error: "method not allowed" }, 405);
      }

      // GET /api/admin/tokens
      if (p === "/api/admin/tokens" && req.method === "GET") {
        const keys = await listKvAll(env.TARGETS, "tok:", 100);
        keys.sort((a, b) => (a.name < b.name ? 1 : -1));
        const top = keys.slice(0, 100);
        const out: any[] = [];
        for (const k of top) {
          const token = k.name.slice(4);
          const meta = await env.TARGETS.get(k.name, { type: "json" }) as
            { domain: string; challenge: string } | null;
          if (!meta) continue;
          const verified = await env.VERIFIED.get(`v:${token}`, { type: "json" }) as
            { domain: string; verified_at: string } | null;
          const released = await env.VERIFIED.get(`released:${token}`, { type: "json" }) as
            { released_at: string; released_to?: string } | null;
          const state = released ? "released" : verified ? "verified" : "unverified";
          out.push({
            token,
            domain: meta.domain,
            state,
            verified_at: verified?.verified_at || null,
            released_at: released?.released_at || null,
            prefix: token.slice(0, 8),
          });
        }
        return jsonResp({ items: out, count: out.length });
      }

      // POST /api/admin/mta/send  { to, subject, body, msgId? }
      if (p === "/api/admin/mta/send" && req.method === "POST") {
        try {
          const body: any = await req.json();
          const to = String(body?.to || "");
          const subject = String(body?.subject || "");
          const text = String(body?.body || "");
          const msgId = body?.msgId ? String(body.msgId) : undefined;
          if (!to || !subject || !text) return jsonResp({ error: "missing to/subject/body" }, 400);
          const result = await sendMail(env, { to, subject, body: text, msgId });
          return jsonResp(result, result.ok ? 200 : 502);
        } catch (e: any) {
          return jsonResp({ error: e?.message || String(e) }, 500);
        }
      }

      // GET /api/admin/stats
      if (p === "/api/admin/stats" && req.method === "GET") {
        const tokenKeys = await listKvAll(env.TARGETS, "tok:", 5000);
        const verifiedKeys = await listKvAll(env.VERIFIED, "v:", 5000);
        const releasedKeys = await listKvAll(env.VERIFIED, "released:", 5000);
        const inboundKeys = await listKvAll(env.INBOUND, "form:", 5000);

        // 24h count: parse timestamp prefix from form:<timestamp>-<uuid>
        const cutoff = Date.now() - 86400 * 1000;
        let inbound24h = 0;
        for (const k of inboundKeys) {
          const m = k.name.match(/^form:(\d+)-/);
          if (m && parseInt(m[1], 10) >= cutoff) inbound24h++;
        }

        const year = new Date().getUTCFullYear();
        const counter = await env.INBOUND.get(`ticket:counter:${year}`);
        const currentYearTickets = parseInt(counter || "0", 10) || 0;

        return jsonResp({
          total_tokens: tokenKeys.length,
          verified: verifiedKeys.length,
          released: releasedKeys.length,
          inbound_total: inboundKeys.length,
          inbound_24h: inbound24h,
          current_year_tickets: currentYearTickets,
        });
      }

      // GET /api/admin/mta-queue/status  -> queue depth + DLQ + retries
      if (p === "/api/admin/mta-queue/status" && req.method === "GET") {
        const retryKeys = await listKvAll(env.INBOUND, "mtaq:retry:", 5000);
        const dlqKeys = await listKvAll(env.INBOUND, "mtaq:dlq:", 5000);
        const bounceKeys = await listKvAll(env.INBOUND, "bounce:", 5000);
        const receiptKeys = await listKvAll(env.INBOUND, "receipt:", 5000);

        // sample first 10 retry items for visibility
        const sample: any[] = [];
        for (const k of retryKeys.slice(0, 10)) {
          const raw = await env.INBOUND.get(k.name);
          if (!raw) continue;
          try { sample.push({ key: k.name, ...JSON.parse(raw) }); } catch {}
        }

        return jsonResp({
          retry_depth: retryKeys.length,
          dlq_count: dlqKeys.length,
          bounce_count: bounceKeys.length,
          receipts: receiptKeys.length,
          sample_retries: sample,
          ts: new Date().toISOString(),
        });
      }

      // ===== Fire Cascade (mass disclosure orchestrator) =====
      // Channels: estimated reach per-target. Order matches PLAN.md §1.
      const CASCADE_CHANNELS: Array<{ id: string; label: string; per_target: number }> = [
        { id: "mta",             label: "Mass-mailbox blast (security@/abuse@/postmaster@)", per_target: 4 },
        { id: "server_log",      label: "Server-log injection",        per_target: 1 },
        { id: "osv",             label: "OSV / GHSA mass-emit",        per_target: 1 },
        { id: "csaf",            label: "CSAF 2.1 advisory",           per_target: 1 },
        { id: "vex",             label: "VEX statement",               per_target: 1 },
        { id: "rekor",           label: "Rekor transparency log",      per_target: 1 },
        { id: "a2a",             label: "A2A / agent-card fan-out",    per_target: 1 },
        { id: "peeringdb",       label: "PeeringDB / IRR notice",      per_target: 1 },
        { id: "wp_plugin",       label: "WordPress plugin advisory",   per_target: 1 },
      ];

      async function hmacToken(secret: string, domain: string): Promise<string> {
        // If secret looks like hex (xxd -p of researcher.secret), decode to raw bytes
        // so HMAC matches scripts/token_gen.py which reads file bytes directly.
        let keyBytes: Uint8Array;
        if (/^[0-9a-fA-F]+$/.test(secret) && secret.length % 2 === 0 && secret.length >= 64) {
          keyBytes = new Uint8Array(secret.length / 2);
          for (let i = 0; i < secret.length; i += 2) keyBytes[i / 2] = parseInt(secret.slice(i, i + 2), 16);
        } else {
          keyBytes = new TextEncoder().encode(secret);
        }
        const key = await crypto.subtle.importKey(
          "raw", keyBytes,
          { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
        );
        const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(domain.toLowerCase().trim().replace(/\.$/, "")));
        const hex = Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, "0")).join("");
        return hex.slice(0, 32);
      }

      function parseTargets(text: string): Array<{ domain: string; contact_email?: string; severity?: string }> {
        const out: Array<{ domain: string; contact_email?: string; severity?: string }> = [];
        const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
        if (!lines.length) return out;
        // JSONL detection: first non-empty line starts with {
        if (lines[0].startsWith("{")) {
          for (const ln of lines) {
            try {
              const o = JSON.parse(ln);
              if (o && o.domain) out.push({ domain: String(o.domain), contact_email: o.contact_email, severity: o.severity });
            } catch {}
          }
          return out;
        }
        // CSV: detect header
        const first = lines[0].toLowerCase();
        const hasHeader = first.includes("domain");
        const start = hasHeader ? 1 : 0;
        let cols = ["domain", "contact_email", "severity"];
        if (hasHeader) cols = lines[0].split(",").map(c => c.trim().toLowerCase());
        for (let i = start; i < lines.length; i++) {
          const parts = lines[i].split(",").map(p => p.trim());
          const rec: any = {};
          parts.forEach((v, idx) => { if (cols[idx]) rec[cols[idx]] = v; });
          if (rec.domain) out.push({ domain: rec.domain, contact_email: rec.contact_email, severity: rec.severity });
        }
        return out;
      }

      function samplePayloads(domain: string, token: string, env: Env) {
        const base = `https://${env.RESEARCHER_DOMAIN}/r/${token}`;
        return {
          mta: `From: security@${env.RESEARCHER_DOMAIN}\nTo: security@${domain}\nSubject: [DISCLOSE-MESH] Coordinated disclosure for ${domain}\n\nA security advisory has been opened for ${domain}.\nVerify ownership: ${base}\nManifest: https://${env.RESEARCHER_DOMAIN}/uam-1.json\n\n— MSK / DISCLOSE-MESH`,
          server_log: `GET / HTTP/1.1\nHost: ${domain}\nUser-Agent: Mozilla/5.0 (compatible; DiscloseMeshBot/1.0; +${base})\nReferer: ${base}`,
          osv: { id: `MSK-${new Date().getUTCFullYear()}-${token.slice(0,4).toUpperCase()}`, summary: `Disclosure for ${domain}`, affected: [{ package: { name: domain, ecosystem: "Domain" } }], references: [{ type: "REPORT", url: base }] },
          csaf: { document: { category: "csaf_security_advisory", title: `Advisory ${domain}`, tracking: { id: `MSK-${token.slice(0,8)}` } }, product_tree: { branches: [{ name: domain, category: "vendor" }] } },
          a2a: { agent_card: `https://${env.RESEARCHER_DOMAIN}/.well-known/agent-card.json`, target: domain, advisory_url: base },
        } as Record<string, any>;
      }

      // POST /api/admin/cascade/upload  -> dry-run preview
      if (p === "/api/admin/cascade/upload" && req.method === "POST") {
        try {
          const ct = req.headers.get("content-type") || "";
          let text = "";
          if (ct.includes("application/json")) {
            const b: any = await req.json();
            text = String(b?.text ?? b?.csv ?? "");
          } else {
            text = await req.text();
          }
          const targets = parseTargets(text);
          if (!targets.length) return jsonResp({ error: "no targets parsed" }, 400);
          const upload_id = crypto.randomUUID();
          const secret = env.RESEARCHER_SECRET || env.ADMIN_TOKEN || "ephemeral-cascade-key";
          // Token-allocate first 5 for sample payloads
          const sampleTargets = targets.slice(0, 5);
          const sampleTokens = await Promise.all(sampleTargets.map(t => hmacToken(secret, t.domain)));
          const sample_payloads: Record<string, any> = {};
          if (sampleTargets.length) {
            const pl = samplePayloads(sampleTargets[0].domain, sampleTokens[0], env);
            for (const c of CASCADE_CHANNELS) {
              sample_payloads[c.id] = pl[c.id] ?? `(no sample for ${c.id})`;
            }
          }
          const channels_by_target_count: Record<string, number> = {};
          for (const c of CASCADE_CHANNELS) channels_by_target_count[c.id] = targets.length * c.per_target;

          const meta = {
            upload_id,
            created_at: new Date().toISOString(),
            target_count: targets.length,
            targets: targets.slice(0, 100000), // cap at 100k for KV size; real 1M flow streams from R2
            channels: CASCADE_CHANNELS.map(c => c.id),
          };
          await env.TARGETS.put(`upload:${upload_id}`, JSON.stringify(meta), { expirationTtl: 86400 });

          return jsonResp({
            upload_id,
            target_count: targets.length,
            channels: CASCADE_CHANNELS,
            channels_by_target_count,
            total_actions: Object.values(channels_by_target_count).reduce((a,b)=>a+b,0),
            sample_targets: sampleTargets.map((t,i) => ({ domain: t.domain, token: sampleTokens[i] })),
            sample_payloads,
          });
        } catch (e: any) {
          return jsonResp({ error: e?.message || String(e) }, 500);
        }
      }

      // GET /api/admin/cascade/otp  -> push 6-digit OTP via Telegram, return otp_key
      if (p === "/api/admin/cascade/otp" && req.method === "GET") {
        const otp = String(Math.floor(100000 + Math.random() * 900000));
        const otp_key = crypto.randomUUID();
        await env.INBOUND.put(`otp:${otp_key}`, otp, { expirationTtl: 60 });
        let telegram_sent = false;
        if (env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID) {
          const text = `DISCLOSE-MESH cascade OTP: ${otp}. Reply EXPECTING within 60s if YOU initiated this. Otherwise reply BLOCK.`;
          try {
            const r = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text, disable_web_page_preview: true }),
            });
            telegram_sent = r.ok;
          } catch {}
        }
        return jsonResp({ ok: true, otp_key, telegram_sent, ttl: 60 });
      }

      // POST /api/admin/cascade/fire  { upload_id, confirm:"FIRE", otp_key, telegram_otp, dry_run? }
      if (p === "/api/admin/cascade/fire" && req.method === "POST") {
        try {
          const body: any = await req.json();
          if (body?.confirm !== "FIRE") return jsonResp({ error: "must confirm FIRE" }, 400);
          const upload_id = String(body?.upload_id || "");
          if (!upload_id) return jsonResp({ error: "missing upload_id" }, 400);
          const otp_key = String(body?.otp_key || "");
          const telegram_otp = String(body?.telegram_otp || "");
          const stored = await env.INBOUND.get(`otp:${otp_key}`);
          if (!stored || stored !== telegram_otp) return jsonResp({ error: "invalid or expired OTP" }, 401);
          await env.INBOUND.delete(`otp:${otp_key}`); // consume

          const upRaw = await env.TARGETS.get(`upload:${upload_id}`);
          if (!upRaw) return jsonResp({ error: "unknown upload_id" }, 404);
          const up = JSON.parse(upRaw);

          const dry_run = body?.dry_run !== false; // default dry-run for safety
          const fire = {
            upload_id,
            started_at: new Date().toISOString(),
            dry_run,
            target_count: up.target_count,
            state: "running",
          };
          await env.INBOUND.put(`fire:${upload_id}`, JSON.stringify(fire), { expirationTtl: 86400 * 7 });

          // Walk through plan asynchronously, emit receipts
          ctx.waitUntil((async () => {
            const targets = up.targets as Array<{ domain: string }>;
            const secret = env.RESEARCHER_SECRET || env.ADMIN_TOKEN || "ephemeral-cascade-key";
            let emitted = 0;
            const perChannel: Record<string, number> = {};
            for (const c of CASCADE_CHANNELS) perChannel[c.id] = 0;
            for (let i = 0; i < targets.length; i++) {
              // Honor abort flag every 25 targets
              if (i % 25 === 0) {
                const ab = await env.INBOUND.get(`fire:${upload_id}:abort`);
                if (ab) {
                  await env.INBOUND.put(`fire:${upload_id}`, JSON.stringify({ ...fire, state: "aborted", aborted_at: new Date().toISOString(), emitted, perChannel }), { expirationTtl: 86400 * 7 });
                  return;
                }
              }
              const t = targets[i];
              const tok = await hmacToken(secret, t.domain);
              for (const c of CASCADE_CHANNELS) {
                const rk = `receipt:${upload_id}:${tok}:${c.id}`;
                const rec = {
                  upload_id, domain: t.domain, token: tok, channel: c.id,
                  ts: new Date().toISOString(), dry_run, status: dry_run ? "planned" : "sent",
                };
                await env.INBOUND.put(rk, JSON.stringify(rec), { expirationTtl: 86400 * 30 });
                emitted++;
                perChannel[c.id]++;
              }
              if (i % 50 === 0) {
                await env.INBOUND.put(`fire:${upload_id}`, JSON.stringify({ ...fire, state: "running", progress: i + 1, emitted, perChannel }), { expirationTtl: 86400 * 7 });
              }
            }
            await env.INBOUND.put(`fire:${upload_id}`, JSON.stringify({ ...fire, state: "completed", finished_at: new Date().toISOString(), emitted, perChannel }), { expirationTtl: 86400 * 7 });
          })());

          return jsonResp({ ok: true, upload_id, dry_run, accepted: true, status_url: `/api/admin/cascade/status?upload_id=${upload_id}` }, 202);
        } catch (e: any) {
          return jsonResp({ error: e?.message || String(e) }, 500);
        }
      }

      // POST /api/admin/cascade/abort?upload_id=...
      if (p === "/api/admin/cascade/abort" && req.method === "POST") {
        const upload_id = url.searchParams.get("upload_id") || "";
        if (!upload_id) return jsonResp({ error: "missing upload_id" }, 400);
        await env.INBOUND.put(`fire:${upload_id}:abort`, "1", { expirationTtl: 86400 });
        return jsonResp({ ok: true, upload_id, abort: true });
      }

      // GET /api/admin/cascade/status?upload_id=...
      if (p === "/api/admin/cascade/status" && req.method === "GET") {
        const upload_id = url.searchParams.get("upload_id") || "";
        if (!upload_id) return jsonResp({ error: "missing upload_id" }, 400);
        const fireRaw = await env.INBOUND.get(`fire:${upload_id}`);
        if (!fireRaw) return jsonResp({ error: "no fire intent for that upload_id" }, 404);
        const fire = JSON.parse(fireRaw);
        // Sample last 20 receipts for visibility
        const rkeys = await listKvAll(env.INBOUND, `receipt:${upload_id}:`, 5000);
        const sample: any[] = [];
        for (const k of rkeys.slice(0, 20)) {
          const raw = await env.INBOUND.get(k.name);
          if (!raw) continue;
          try { sample.push(JSON.parse(raw)); } catch {}
        }
        return jsonResp({ ...fire, receipts_total: rkeys.length, receipts_sample: sample });
      }

      // GET /api/admin/receipts/:token  -> all receipts for a token (sorted by ts)
      const adminReceiptsMatch = p.match(/^\/api\/admin\/receipts\/([A-Za-z0-9._-]+)$/);
      if (adminReceiptsMatch && req.method === "GET") {
        const token = adminReceiptsMatch[1];
        const keys = await listKvAll(env.INBOUND, `receipt:${token}:`, 5000);
        const out: any[] = [];
        for (const k of keys) {
          const raw = await env.INBOUND.get(k.name);
          if (!raw) continue;
          try {
            const j = JSON.parse(raw);
            out.push({ key: k.name, ...j });
          } catch {}
        }
        out.sort((a, b) => (a.receipt?.ts_unix || 0) - (b.receipt?.ts_unix || 0));
        return jsonResp({ token, count: out.length, items: out });
      }

      // GET /api/admin/witness/latest[?token=...]  -> latest witness root + proofs
      if (p === "/api/admin/witness/latest" && req.method === "GET") {
        if (!env.REPORTS) {
          return jsonResp({ error: "R2 REPORTS bucket not bound" }, 503);
        }
        const list = await env.REPORTS.list({ prefix: "witness/" });
        const objs = list.objects.filter(o => o.key.endsWith(".json"));
        if (objs.length === 0) return jsonResp({ error: "no witness yet" }, 404);
        objs.sort((a, b) => (a.key < b.key ? 1 : -1));
        const latest = objs[0];
        const obj = await env.REPORTS.get(latest.key);
        if (!obj) return jsonResp({ error: "fetch failed" }, 500);
        const witness: any = await obj.json();
        const queryToken = url.searchParams.get("token") || "";
        let proofs: any = undefined;
        if (queryToken) {
          proofs = [];
          for (const leaf of (witness.leaves || [])) {
            if (typeof leaf?.key === "string" &&
                leaf.key.startsWith(`receipt:${queryToken}:`)) {
              proofs.push({
                key: leaf.key,
                receipt_id: leaf.receipt_id,
                proof: witness.proofs?.[leaf.receipt_id] || [],
              });
            }
          }
        }
        return jsonResp({
          witness_key: latest.key,
          date: witness.date,
          merkle_root: witness.merkle_root,
          witness_root: witness.witness_root,
          receipt_count: witness.receipt_count,
          signer: witness.signer,
          query_token: queryToken || null,
          inclusion_proofs: proofs,
        });
      }

      return jsonResp({ error: "not found" }, 404);
    }

    // In-page contact form (alternative to email routing).
    // POST /api/contact { name, email, domain, token?, message }  -> writes to KV INBOUND
    if (p === "/api/contact" && req.method === "POST") {
      const ipC = clientIp;
      const uaC = req.headers.get("user-agent") || "";
      const countryC = (req as any).cf?.country || "";
      const rlC = await rateLimited(env, `contact:${ipC}`, 5, 600);
      if (!rlC.ok) {
        logAbuse(env, ctx, { at: new Date().toISOString(), ip: ipC, country: countryC, ua: uaC, path: p, status: 429 });
        return rateLimitResp(rlC.retryAfter);
      }
      try {
        const body: any = await req.json();
        const domainHint = body && typeof body === "object" ? String(body.domain_hint || body.domain || "").slice(0, 253) : "";
        logAbuse(env, ctx, { at: new Date().toISOString(), ip: ipC, country: countryC, ua: uaC, path: p, status: 200, domain_hint: domainHint });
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
            const reply = String(body.reply_to_email || "?");
            const nameH = String(body.name_hint || "?");
            const text =
              `🔔 ${ticket}\n` +
              `From: ${nameH} <${reply}>\n` +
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

          // Auto-reply via Resend if reply_to_email looks valid
          const replyTo = String(body.reply_to_email || "").trim();
          const nameHint = String(body.name_hint || "").trim();
          if (env2.RESEND_API_KEY && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(replyTo)) {
            ctx.waitUntil(sendAutoAck(env2, replyTo, nameHint, ticket, "form"));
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

    // R2-served umbrella advisory (large multi-target CSAF/OSV)
    const r2Map: Record<string, { key: string; ct: string }> = {
      "/.well-known/csaf/advisories/MSK-2026-CVD-MESH.json":
        { key: "advisories/MSK-2026-CVD-MESH/csaf.json.gz", ct: "application/json" },
      "/.well-known/osv/MSK-2026-CVD-MESH.json":
        { key: "advisories/MSK-2026-CVD-MESH/osv.json.gz", ct: "application/json" },
    };
    if (p in r2Map && env.REPORTS) {
      const { key, ct } = r2Map[p];
      const obj = await env.REPORTS.get(key);
      if (!obj) return new Response("not found", { status: 404 });
      return new Response(obj.body, {
        headers: {
          "content-type": ct,
          "content-encoding": "gzip",
          "cache-control": "public, max-age=300",
        },
      });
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

    // Track visitor (best-effort, sampled to keep KV writes cheap)
    if (req.method === "GET" && !p.startsWith("/api/") && !p.startsWith("/admin")) {
      const day = new Date().toISOString().slice(0, 10);
      const visitorKey = `visits:${day}`;
      ctx.waitUntil((async () => {
        // Sample 1 in 5 to keep KV writes under 1/sec on busy pages
        if (Math.random() < 0.2) {
          const cur = parseInt((await env.INBOUND.get(visitorKey)) || "0", 10) || 0;
          await env.INBOUND.put(visitorKey, String(cur + 5), { expirationTtl: 86400 * 90 });
        }
      })());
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

// ===== Email handler — auto-acknowledge + forward to gmail =====
async function handleInboundEmail(message: any, env: any, ctx: any): Promise<void> {
  // Forward to operator gmail (existing behavior)
  try {
    await message.forward("mst478293@gmail.com");
  } catch (_e) { /* already forwarded or rule conflict */ }

  // Skip auto-reply for noisy senders (bounces, lists, daemons)
  const from = String(message.from || "").toLowerCase();
  const subject = String(message.headers?.get?.("subject") || "");
  const autoSub = String(message.headers?.get?.("auto-submitted") || "").toLowerCase();
  const precedence = String(message.headers?.get?.("precedence") || "").toLowerCase();
  const listId = message.headers?.get?.("list-id");
  if (
    !from || !env.RESEND_API_KEY ||
    /(mailer-?daemon|postmaster|noreply|no-reply|bounces?|amazonses|notifications)@/.test(from) ||
    /@saviourr\.org$/i.test(from) ||  // never reply to own domain
    autoSub === "auto-replied" || autoSub === "auto-generated" ||
    precedence === "bulk" || precedence === "list" ||
    listId
  ) return;

  // Generate ticket
  const year = new Date().getUTCFullYear();
  const counterKey = `email-counter:${year}`;
  const last = await env.INBOUND.get(counterKey);
  const next = (last ? parseInt(last) : 0) + 1;
  await env.INBOUND.put(counterKey, String(next));
  const ticket = `SVR-${year}-${String(next).padStart(4, "0")}`;
  const id = "email-" + crypto.randomUUID();

  // Store metadata so triage can correlate
  await env.INBOUND.put(id, JSON.stringify({
    ticket,
    received_at: new Date().toISOString(),
    source: "email",
    from,
    subject: subject.slice(0, 200),
  }), { expirationTtl: 86400 * 365 });
  await env.INBOUND.put(`ticket:${ticket}`, id, { expirationTtl: 86400 * 365 });

  // Send auto-reply to the sender
  ctx.waitUntil(sendAutoAck(env, from, "", ticket, "email"));

  // Telegram-ping operator
  if (env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID) {
    ctx.waitUntil(fetch(
      `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`,
      { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({
          chat_id: env.TELEGRAM_CHAT_ID,
          text: `📧 ${ticket}\nFrom: ${from}\nSubject: ${subject.slice(0, 120)}\nAuto-ack sent. Now in your gmail thread.`,
          disable_web_page_preview: true,
        }),
      }
    ).catch(() => {}));
  }
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const res = await _origExport.fetch(req, env, ctx);
    const ct = (res.headers.get("content-type") || "").toLowerCase();
    const isHtml = ct.includes("text/html");
    const out = applySecurityHeaders(res, isHtml);
    // Tag admin + api responses noindex
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/admin") || url.pathname.startsWith("/admin")) {
      out.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet");
    }
    return out;
  },
  scheduled: _origExport.scheduled,
  async email(message: any, env: any, ctx: any) {
    return handleInboundEmail(message, env, ctx);
  },
  async queue(batch: any, env: any) {
    return edgeProcessQueue(batch.messages, env);
  },
};
