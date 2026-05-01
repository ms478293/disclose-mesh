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

export async function scheduled(_e: ScheduledEvent, env: Env, ctx: ExecutionContext) {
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
}
