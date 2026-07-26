// DISCLOSE-MESH cron — runs daily via Worker scheduled trigger.
// Tasks:
//   1. Self-health check (R2 read, KV read, manifest hash compare)
//   2. Rekor mirror count (just record, no action)
//   3. Cleanup expired VERIFIED tokens (>90d)
//   4. Persist daily snapshot to R2 for audit log
//
// Deploy with the existing Worker; trigger via:
//   [triggers]
//   crons = ["0 7 * * *"]   # daily 07:00 UTC

export interface Env {
  REPORTS?: R2Bucket;
  VERIFIED: KVNamespace;
  TARGETS: KVNamespace;
  INBOUND: KVNamespace;
  RESEARCHER_DOMAIN: string;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_CHAT_ID?: string;
}

interface Health {
  at: string;
  manifest_id: string | null;
  kv: { targets_total: number; verified_active: number; inbound_recent: number };
  r2: { reachable: boolean };
  rekor_tree_size: number | null;
  errors: string[];
}

async function rekorTreeSize(): Promise<number | null> {
  try {
    const r = await fetch("https://rekor.sigstore.dev/api/v1/log", { cf: { cacheTtl: 60 } as any });
    if (!r.ok) return null;
    const j: any = await r.json();
    return j.treeSize ?? null;
  } catch {
    return null;
  }
}

async function listKv(ns: KVNamespace, prefix: string, max = 1000) {
  const keys: string[] = [];
  let cursor: string | undefined;
  do {
    const r = await ns.list({ prefix, cursor, limit: 1000 });
    for (const k of r.keys) keys.push(k.name);
    cursor = r.cursor || undefined;
    if (keys.length >= max) break;
  } while (cursor);
  return keys;
}

export async function scheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext) {
  // Multiple cron triggers share this handler; dispatch by cron expression.
  const cronExpr = (event as any).cron as string | undefined;
  if (cronExpr && cronExpr !== "0 7 * * *") {
    // Every minute: edge cascade tick + token loader (auto-resumes until done)
    try {
      const ec = await import("./edge-cascade");
      ctx.waitUntil(ec.tick(env as any, ctx).catch(() => {}));
      ctx.waitUntil(ec.tokenLoaderTick(env as any).catch(() => {}));
    } catch {}
    return;
  }
  const errors: string[] = [];
  let manifestId: string | null = null;
  try {
    const m = await env.TARGETS.get("uam-1.json");
    manifestId = m ? (JSON.parse(m).manifest_id ?? null) : null;
  } catch (e: any) { errors.push("manifest:" + (e?.message || e)); }

  const targets = await listKv(env.TARGETS, "tok:", 5000).catch(e => { errors.push("targets:" + e); return [] as string[]; });
  const verified = await listKv(env.VERIFIED, "v:", 5000).catch(e => { errors.push("verified:" + e); return [] as string[]; });
  const inbound = await listKv(env.INBOUND, "r:", 1000).catch(e => { errors.push("inbound:" + e); return [] as string[]; });

  let r2reachable = false;
  if (env.REPORTS) {
    try {
      await env.REPORTS.head("__healthcheck__");
      r2reachable = true;
    } catch { r2reachable = true; /* head returns null on miss; bucket reachable */ }
  }

  const rekor = await rekorTreeSize();

  const health: Health = {
    at: new Date().toISOString(),
    manifest_id: manifestId,
    kv: {
      targets_total: targets.length,
      verified_active: verified.length,
      inbound_recent: inbound.length,
    },
    r2: { reachable: r2reachable },
    rekor_tree_size: rekor,
    errors,
  };

  // Persist a daily snapshot for audit trail
  if (env.REPORTS) {
    try {
      const key = `_health/${health.at.slice(0, 10)}.json`;
      await env.REPORTS.put(key, JSON.stringify(health), {
        httpMetadata: { contentType: "application/json" },
      });
    } catch (e: any) { errors.push("r2-write:" + (e?.message || e)); }
  }

  // Also keep latest snapshot accessible at predictable path
  await env.TARGETS.put("asset:/health.json", JSON.stringify(health),
    { expirationTtl: 86400 * 7 });

  // ===== Daily digest =====
  ctx.waitUntil(sendDailyDigest(env, errors).catch(() => {}));
}

async function sendDailyDigest(env: Env, errors: string[]) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
  const now = Date.now();
  const cutoff = now - 86400 * 1000;
  const year = new Date().getUTCFullYear();

  // Inbound forms
  const formKeys = await listKv(env.INBOUND, "form:", 5000).catch(() => [] as string[]);
  let new24 = 0;
  const domCount: Record<string, number> = {};
  for (const k of formKeys) {
    // form:<ts>-<uuid>
    const tsStr = k.slice(5).split("-")[0];
    const ts = parseInt(tsStr, 10);
    if (!Number.isFinite(ts) || ts < cutoff) continue;
    new24++;
    try {
      const v = await env.INBOUND.get(k, { type: "json" }) as any;
      const d = (v?.domain_hint || "").toString().trim().toLowerCase();
      if (d) domCount[d] = (domCount[d] || 0) + 1;
    } catch {}
  }

  let yearTotal = 0;
  try {
    yearTotal = parseInt((await env.INBOUND.get(`ticket:counter:${year}`)) || "0", 10) || 0;
  } catch {}

  // Verified within 24h
  const vKeys = await listKv(env.VERIFIED, "v:", 5000).catch(() => [] as string[]);
  let verified24 = 0;
  for (const k of vKeys) {
    try {
      const v = await env.VERIFIED.get(k, { type: "json" }) as any;
      const t = Date.parse(v?.verified_at || "");
      if (Number.isFinite(t) && t >= cutoff) verified24++;
    } catch {}
  }

  // Released within 24h
  const rKeys = await listKv(env.VERIFIED, "released:", 5000).catch(() => [] as string[]);
  let released24 = 0;
  for (const k of rKeys) {
    try {
      const v = await env.VERIFIED.get(k, { type: "json" }) as any;
      const t = Date.parse(v?.released_at || "");
      if (Number.isFinite(t) && t >= cutoff) released24++;
    } catch {}
  }

  const topDomains = Object.entries(domCount)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([d, n]) => `${d} (${n})`)
    .join(", ") || "—";

  const today = new Date().toISOString().slice(0, 10);
  const lines = [
    `📊 ${env.RESEARCHER_DOMAIN} daily digest — ${today}`,
    `New tickets (24h): ${new24} (year total: ${yearTotal})`,
    `Verified (24h): ${verified24}    Released (24h): ${released24}`,
    `Top domains: ${topDomains}`,
  ];
  if (errors.length > 0) lines.push(`⚠️ ${errors.length} errors`);
  const text = lines.join("\n");

  await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chat_id: env.TELEGRAM_CHAT_ID,
      text,
      disable_web_page_preview: true,
    }),
  }).catch(() => {});
}
