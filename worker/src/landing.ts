// Polished interim landing page served by the main Worker until Lovable site replaces it.
// Self-contained — no external CSS/JS. Renders cleanly on first paint.

export const LANDING_HTML = (researcherDomain: string, manifestId: string, pgpFingerprint: string, issuedAt: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Advisory Network — ${researcherDomain}</title>
<meta name="description" content="Coordinated vulnerability disclosure for companies whose infrastructure has been identified as affected.">
<meta property="og:title" content="Security Advisory Network">
<meta property="og:description" content="Coordinated vulnerability disclosure. Independent researcher.">
<meta property="og:type" content="website">
<style>
  :root{
    --bg:#0a0e14; --surface:#0f1419; --border:#1f2937; --muted:#94a3b8;
    --text:#f1f5f9; --primary:#3b82f6; --secondary:#8b5cf6;
    --success:#10b981; --warning:#f59e0b; --critical:#f43f5e;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  html,body{background:var(--bg);color:var(--text);font:16px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Inter,sans-serif;
    -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;min-height:100%}
  body{background:radial-gradient(circle at 20% 0%,rgba(59,130,246,.08),transparent 50%),
    radial-gradient(circle at 80% 100%,rgba(139,92,246,.06),transparent 50%),var(--bg)}
  a{color:var(--primary);text-decoration:none}a:hover{text-decoration:underline}
  .wrap{max-width:980px;margin:0 auto;padding:48px 24px}
  header{display:flex;align-items:center;justify-content:space-between;margin-bottom:64px;padding-bottom:24px;border-bottom:1px solid var(--border)}
  .brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px;letter-spacing:.2px}
  .brand .lock{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:8px;background:linear-gradient(135deg,var(--primary),var(--secondary))}
  nav a{color:var(--muted);font-size:14px;margin-left:24px}
  nav a:hover{color:var(--text);text-decoration:none}
  .hero{margin-bottom:80px}
  .badge{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;background:rgba(16,185,129,.08);border:1px solid rgba(16,185,129,.3);border-radius:999px;color:var(--success);font-size:12px;font-weight:500;margin-bottom:24px}
  .badge .dot{width:6px;height:6px;border-radius:50%;background:var(--success);box-shadow:0 0 0 3px rgba(16,185,129,.2);animation:pulse 2s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}
  h1{font-size:clamp(32px,5vw,52px);line-height:1.1;letter-spacing:-1.2px;font-weight:700;margin-bottom:20px;
    background:linear-gradient(180deg,#fff 0%,#94a3b8 100%);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
  .lead{color:var(--muted);font-size:18px;line-height:1.6;max-width:640px;margin-bottom:32px}
  .cta-row{display:flex;gap:12px;flex-wrap:wrap}
  .btn{display:inline-flex;align-items:center;gap:8px;padding:12px 20px;border-radius:10px;font-size:14px;font-weight:500;
    border:1px solid var(--border);background:var(--surface);color:var(--text);cursor:pointer;transition:.15s}
  .btn:hover{transform:translateY(-1px);text-decoration:none;border-color:#374151}
  .btn-primary{background:linear-gradient(180deg,#3b82f6 0%,#2563eb 100%);border-color:#2563eb;
    box-shadow:0 1px 0 rgba(255,255,255,.2) inset, 0 4px 14px rgba(59,130,246,.3)}
  .btn-primary:hover{filter:brightness(1.1);box-shadow:0 1px 0 rgba(255,255,255,.2) inset,0 6px 20px rgba(59,130,246,.4)}
  section{margin:64px 0}
  h2{font-size:24px;font-weight:600;letter-spacing:-.4px;margin-bottom:24px}
  .grid-3{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px}
  .card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:24px;transition:.2s}
  .card:hover{border-color:#374151;transform:translateY(-2px)}
  .card .icon{width:36px;height:36px;border-radius:8px;display:inline-flex;align-items:center;justify-content:center;
    background:rgba(59,130,246,.1);color:var(--primary);margin-bottom:14px;font-size:18px}
  .card h3{font-size:15px;font-weight:600;margin-bottom:8px}
  .card p{color:var(--muted);font-size:14px;line-height:1.55}
  .trust-row{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:24px}
  .trust-item{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;background:var(--surface);border:1px solid var(--border);border-radius:8px;font-size:12px;color:var(--muted)}
  .trust-item .check{color:var(--success);font-weight:600}
  .meta{display:grid;grid-template-columns:1fr 1fr;gap:24px;background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:24px;font-size:13px}
  .meta dt{color:var(--muted);margin-bottom:4px;font-size:11px;text-transform:uppercase;letter-spacing:.5px}
  .meta dd{font-family:'JetBrains Mono','SF Mono',Menlo,monospace;font-size:12px;color:var(--text);word-break:break-all;margin-bottom:16px}
  footer{margin-top:96px;padding-top:32px;border-top:1px solid var(--border);color:var(--muted);font-size:13px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px}
  .pill{padding:2px 8px;background:var(--surface);border:1px solid var(--border);border-radius:6px;font-family:'JetBrains Mono',monospace;font-size:11px}
  @media (max-width:640px){.wrap{padding:32px 18px}.meta{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <span class="lock">🔒</span>
      <span>${researcherDomain.toUpperCase()} <span style="color:var(--muted);font-weight:400">/ Security Research</span></span>
    </div>
    <nav>
      <a href="/uam-1.json">Manifest</a>
      <a href="/.well-known/security.txt">security.txt</a>
      <a href="/.well-known/openpgpkey/researcher.asc">PGP Key</a>
    </nav>
  </header>

  <section class="hero">
    <span class="badge"><span class="dot"></span> Live · attested · independent</span>
    <h1>Security Advisory Network</h1>
    <p class="lead">Coordinated vulnerability disclosure for organizations whose infrastructure has been identified as affected. Findings released only after domain-ownership verification AND a senior contact at the affected organization initiates contact.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="/uam-1.json">View Signed Manifest →</a>
      <a class="btn" href="/.well-known/security.txt">RFC 9116 Contact</a>
    </div>
  </section>

  <section>
    <h2>Why am I seeing this URL?</h2>
    <div class="grid-3">
      <div class="card">
        <div class="icon">⚡</div>
        <h3>Server logs</h3>
        <p>Our research scanner contacted your public infrastructure; the URL was deposited in your access logs.</p>
      </div>
      <div class="card">
        <div class="icon">🔔</div>
        <h3>Brand monitoring</h3>
        <p>A new public mention of your domain triggered your existing brand-alert subscriptions (Google Alerts, Mention, Brand24).</p>
      </div>
      <div class="card">
        <div class="icon">🛡️</div>
        <h3>Security tooling</h3>
        <p>An advisory was published to public databases (OSV, GHSA, CSAF aggregators) your security tools subscribe to.</p>
      </div>
    </div>
  </section>

  <section>
    <h2>Trust ladder</h2>
    <div class="trust-row">
      <span class="trust-item"><span class="check">✓</span> UAM-1 multi-schema manifest</span>
      <span class="trust-item"><span class="check">✓</span> Sigstore Fulcio OIDC</span>
      <span class="trust-item"><span class="check">✓</span> Rekor v2 transparency log</span>
      <span class="trust-item"><span class="check">✓</span> OpenTimestamps Bitcoin anchor</span>
      <span class="trust-item"><span class="check">✓</span> ORCID-bound authorship</span>
      <span class="trust-item"><span class="check">✓</span> PGP-signed advisories</span>
      <span class="trust-item"><span class="check">✓</span> ISO 29147 aligned</span>
    </div>

    <dl class="meta">
      <div>
        <dt>Manifest ID</dt>
        <dd>${manifestId}</dd>
      </div>
      <div>
        <dt>PGP fingerprint</dt>
        <dd>${pgpFingerprint.replace(/(.{4})/g, "$1 ").trim()}</dd>
      </div>
      <div>
        <dt>Issued at</dt>
        <dd>${issuedAt}</dd>
      </div>
      <div>
        <dt>Researcher domain</dt>
        <dd>${researcherDomain}</dd>
      </div>
    </dl>
  </section>

  <section>
    <h2>How it works</h2>
    <div class="grid-3">
      <div class="card">
        <div class="icon">①</div>
        <h3>Domain identified</h3>
        <p>Through passive analysis of public infrastructure surfaces. We do not exploit, authenticate, or modify.</p>
      </div>
      <div class="card">
        <div class="icon">②</div>
        <h3>You verify ownership</h3>
        <p>Visit your token URL → publish a DNS TXT challenge → ownership confirmed cryptographically.</p>
      </div>
      <div class="card">
        <div class="icon">③</div>
        <h3>Senior contact replies</h3>
        <p>A CISO/CTO/owner-of-record emails security@ from a domain-bound mailbox. Encrypted report released.</p>
      </div>
    </div>
  </section>

  <footer>
    <div>© ${new Date().getFullYear()} ${researcherDomain.toUpperCase()} · Independent security research · No third party in the chain.</div>
    <div><span class="pill">${manifestId.slice(0,16)}…</span></div>
  </footer>
</div>
</body>
</html>`;
