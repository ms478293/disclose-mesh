// DISCLOSE-MESH self-hosted MTA — direct-to-MX SMTP submission with DKIM signing.
// Uses Cloudflare Workers Sockets API. No ESP. Sender: security@saviourr.org.
import { connect, type Socket } from "cloudflare:sockets";

export interface MtaEnv {
  RESEARCHER_DOMAIN: string;
  DKIM_PRIVATE_KEY?: string;
}

export interface SendArgs {
  to: string;
  subject: string;
  body: string;
  msgId?: string;
}

export interface SendResult {
  ok: boolean;
  status: number;
  mxHost: string;
  smtpReply?: string;
  error?: string;
  messageId: string;
}

const CRLF = "\r\n";

// ---------- DNS / MX resolution via Cloudflare DoH ----------
async function resolveMx(domain: string): Promise<string[]> {
  const r = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=MX`,
    { headers: { accept: "application/dns-json" } }
  );
  if (!r.ok) return [];
  const j: any = await r.json();
  const ans = (j.Answer || []) as Array<{ data: string; type: number }>;
  const mxs = ans
    .filter(a => a.type === 15)
    .map(a => {
      const parts = a.data.trim().split(/\s+/);
      const pri = parseInt(parts[0], 10);
      let host = parts[1] || "";
      if (host.endsWith(".")) host = host.slice(0, -1);
      return { pri, host };
    })
    .filter(m => m.host)
    .sort((a, b) => a.pri - b.pri);
  return mxs.map(m => m.host);
}

async function resolveA(domain: string): Promise<string | null> {
  const r = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A`,
    { headers: { accept: "application/dns-json" } }
  );
  if (!r.ok) return null;
  const j: any = await r.json();
  const ans = (j.Answer || []) as Array<{ data: string; type: number }>;
  const a = ans.find(x => x.type === 1);
  return a ? domain : null;
}

// ---------- DKIM signing (RFC 6376, relaxed/relaxed, rsa-sha256) ----------
function pemToPkcs8(pem: string): ArrayBuffer {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

function b64(buf: ArrayBuffer | Uint8Array): string {
  const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s);
}

async function sha256b64(s: string): Promise<string> {
  const enc = new TextEncoder().encode(s);
  const h = await crypto.subtle.digest("SHA-256", enc);
  return b64(h);
}

// Relaxed body canonicalization: strip trailing WSP per line; collapse internal WSP runs to single SP;
// remove trailing empty lines; ensure CRLF at end if body non-empty.
function canonBodyRelaxed(body: string): string {
  // Normalize CRLF
  let b = body.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = b.split("\n").map(line =>
    line.replace(/[\t ]+/g, " ").replace(/[\t ]+$/, "")
  );
  // Remove trailing empty lines
  while (lines.length && lines[lines.length - 1] === "") lines.pop();
  if (!lines.length) return "";
  return lines.join(CRLF) + CRLF;
}

// Relaxed header canonicalization: lowercase header name, unfold (collapse CRLF WSP into SP),
// collapse WSP runs to single SP, trim WSP at start of value and trailing WSP.
function canonHeaderRelaxed(name: string, value: string): string {
  const n = name.toLowerCase().trim();
  let v = value.replace(/\r\n[ \t]+/g, " ").replace(/[ \t]+/g, " ").trim();
  return `${n}:${v}`;
}

async function dkimSign(
  headers: Array<[string, string]>,
  body: string,
  privateKeyPem: string,
  domain: string,
  selector: string
): Promise<string> {
  const headersToSign = ["From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type"];
  const bodyCanon = canonBodyRelaxed(body);
  const bh = await sha256b64(bodyCanon);

  const headerMap = new Map<string, string>();
  for (const [k, v] of headers) headerMap.set(k.toLowerCase(), v);

  const headerHashLines: string[] = [];
  const includedNames: string[] = [];
  for (const h of headersToSign) {
    const v = headerMap.get(h.toLowerCase());
    if (v == null) continue;
    headerHashLines.push(canonHeaderRelaxed(h, v));
    includedNames.push(h);
  }

  // Build DKIM-Signature header WITHOUT b= value (but with b= tag), per RFC 6376 §3.5
  const dkimTags =
    `v=1; a=rsa-sha256; c=relaxed/relaxed; d=${domain}; s=${selector}; ` +
    `t=${Math.floor(Date.now() / 1000)}; h=${includedNames.join(":")}; ` +
    `bh=${bh}; b=`;
  const dkimHeaderName = "DKIM-Signature";
  const dkimHeaderForHashing = canonHeaderRelaxed(dkimHeaderName, dkimTags);

  // Per RFC: signature input = canonicalized signed headers (each terminated by CRLF) +
  // canonicalized DKIM-Signature header (with empty b=) NOT terminated by CRLF.
  const toSign = headerHashLines.map(l => l + CRLF).join("") + dkimHeaderForHashing;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToPkcs8(privateKeyPem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(toSign)
  );
  const bVal = b64(sig);
  return `${dkimHeaderName}: ${dkimTags}${bVal}`;
}

// ---------- SMTP dialog ----------
async function readResponse(reader: ReadableStreamDefaultReader<Uint8Array>, leftover: { buf: string }): Promise<{ code: number; text: string }> {
  // SMTP multi-line: lines like "250-..." continue, "250 ..." final.
  while (true) {
    // Try to extract complete final line from buf
    const lines = leftover.buf.split(/\r?\n/);
    // Find the first "NNN " line (space, not dash)
    let finalIdx = -1;
    for (let i = 0; i < lines.length - 1; i++) { // last element is partial after last CRLF
      const l = lines[i];
      if (/^\d{3} /.test(l)) { finalIdx = i; break; }
    }
    if (finalIdx >= 0) {
      const used = lines.slice(0, finalIdx + 1);
      const text = used.join("\n");
      const code = parseInt(text.match(/^(\d{3})/)?.[1] || "0", 10);
      // remainder: lines after finalIdx, rejoined
      leftover.buf = lines.slice(finalIdx + 1).join("\n");
      return { code, text };
    }
    const { value, done } = await reader.read();
    if (done) {
      const text = leftover.buf;
      leftover.buf = "";
      const code = parseInt(text.match(/^(\d{3})/)?.[1] || "0", 10);
      return { code, text };
    }
    leftover.buf += new TextDecoder().decode(value);
  }
}

async function writeLine(writer: WritableStreamDefaultWriter<Uint8Array>, s: string) {
  await writer.write(new TextEncoder().encode(s + CRLF));
}

function rfc822Date(d = new Date()): string {
  // e.g., "Thu, 01 May 2026 03:22:00 +0000"
  const days = ["Sun","Mon","Tue","Wed","Thu","Fri","Sat"];
  const months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${days[d.getUTCDay()]}, ${pad(d.getUTCDate())} ${months[d.getUTCMonth()]} ${d.getUTCFullYear()} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +0000`;
}

function dotStuff(body: string): string {
  // Per SMTP, lines starting with "." must be doubled.
  return body.split(/\r?\n/).map(l => l.startsWith(".") ? "." + l : l).join(CRLF);
}

async function smtpSend(
  mxHost: string,
  ehloName: string,
  from: string,
  to: string,
  raw: string
): Promise<{ ok: boolean; status: number; reply: string }> {
  let socket: Socket = connect({ hostname: mxHost, port: 25 }, { secureTransport: "starttls", allowHalfOpen: false });
  let reader = socket.readable.getReader();
  let writer = socket.writable.getWriter();
  const left = { buf: "" };
  let lastReply = "";

  const send = async (cmd: string) => { await writeLine(writer, cmd); };
  const expect = async (...codes: number[]): Promise<{ code: number; text: string }> => {
    const r = await readResponse(reader, left);
    lastReply = r.text;
    if (!codes.includes(r.code)) throw new Error(`SMTP ${r.code}: ${r.text}`);
    return r;
  };

  try {
    await expect(220);
    await send(`EHLO ${ehloName}`);
    let ehlo = await expect(250);

    if (/STARTTLS/i.test(ehlo.text)) {
      await send("STARTTLS");
      await expect(220);
      // Release locks, upgrade
      try { reader.releaseLock(); } catch {}
      try { writer.releaseLock(); } catch {}
      socket = socket.startTls();
      reader = socket.readable.getReader();
      writer = socket.writable.getWriter();
      left.buf = "";
      await send(`EHLO ${ehloName}`);
      ehlo = await expect(250);
    }

    await send(`MAIL FROM:<${from}>`);
    await expect(250);
    await send(`RCPT TO:<${to}>`);
    await expect(250, 251);
    await send("DATA");
    await expect(354);
    // Send raw message + terminator
    await writer.write(new TextEncoder().encode(dotStuff(raw) + CRLF + "." + CRLF));
    const dataResp = await expect(250);
    await send("QUIT");
    try { await readResponse(reader, left); } catch {}
    try { writer.close(); } catch {}
    return { ok: true, status: dataResp.code, reply: dataResp.text };
  } catch (e: any) {
    try { writer.close(); } catch {}
    try { socket.close(); } catch {}
    return { ok: false, status: 0, reply: lastReply || (e?.message || String(e)) };
  }
}

// ---------- Public API ----------
export async function sendMail(env: MtaEnv, args: SendArgs): Promise<SendResult> {
  const { to, subject, body } = args;
  const senderDomain = "saviourr.org";
  const fromAddr = `security@${senderDomain}`;
  const fromHeader = `"MSK Security Research" <${fromAddr}>`;
  const messageId = `<${args.msgId || `${Date.now()}.${crypto.randomUUID()}`}@${senderDomain}>`;

  const recipDomain = to.split("@")[1];
  if (!recipDomain) {
    return { ok: false, status: 0, mxHost: "", error: "invalid to", messageId };
  }

  let mxHosts = await resolveMx(recipDomain);
  if (!mxHosts.length) {
    const a = await resolveA(recipDomain);
    if (a) mxHosts = [recipDomain];
  }
  if (!mxHosts.length) {
    return { ok: false, status: 0, mxHost: "", error: "no MX/A", messageId };
  }

  const date = rfc822Date();
  const headers: Array<[string, string]> = [
    ["From", fromHeader],
    ["To", `<${to}>`],
    ["Subject", subject],
    ["Date", date],
    ["Message-ID", messageId],
    ["MIME-Version", "1.0"],
    ["Content-Type", "text/plain; charset=UTF-8"],
  ];

  // Body: ensure plain LF normalized → CRLF when assembled
  const bodyNormalized = body.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const bodyCRLF = bodyNormalized.split("\n").join(CRLF);

  let dkimHeader = "";
  if (env.DKIM_PRIVATE_KEY) {
    try {
      dkimHeader = await dkimSign(headers, bodyCRLF, env.DKIM_PRIVATE_KEY, senderDomain, "dm-mta");
    } catch (e: any) {
      return { ok: false, status: 0, mxHost: "", error: "dkim sign failed: " + (e?.message || e), messageId };
    }
  }

  const headerLines = headers.map(([k, v]) => `${k}: ${v}`).join(CRLF);
  const raw = (dkimHeader ? dkimHeader + CRLF : "") + headerLines + CRLF + CRLF + bodyCRLF;

  let lastErr = "";
  let lastReply = "";
  for (const mx of mxHosts.slice(0, 3)) {
    const r = await smtpSend(mx, "mta.saviourr.org", fromAddr, to, raw);
    if (r.ok) {
      return { ok: true, status: r.status, mxHost: mx, smtpReply: r.reply, messageId };
    }
    lastErr = r.reply;
    lastReply = r.reply;
  }
  return { ok: false, status: 0, mxHost: mxHosts[0], smtpReply: lastReply, error: lastErr, messageId };
}
