// DISCLOSE-MESH browser extension service worker.
// User-configurable list of domains they operate; polls feed twice daily;
// notifies via Chrome notification + popup badge if a hit lands.

const FEED_URL_DEFAULT = "https://disclose-mesh.example/feed.v1.json";
const POLL_HOURS = 6;

async function sha256hex(s) {
  const enc = new TextEncoder().encode(s.toLowerCase());
  const buf = await crypto.subtle.digest("SHA-256", enc);
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function getDomains() {
  const { domains = [] } = await chrome.storage.sync.get("domains");
  return domains;
}

async function check() {
  const { feedUrl = FEED_URL_DEFAULT } = await chrome.storage.sync.get("feedUrl");
  const doms = await getDomains();
  if (!doms.length) return;
  const r = await fetch(feedUrl, { cache: "no-store" });
  if (!r.ok) return;
  const feed = await r.json();
  const want = new Map();
  for (const d of doms) want.set(await sha256hex(d), d);
  const hits = feed.index.filter(e => want.has(e.domain_hash));
  await chrome.storage.local.set({ lastCheck: Date.now(), hits });
  await chrome.action.setBadgeText({ text: hits.length ? String(hits.length) : "" });
  for (const h of hits) {
    chrome.notifications.create({
      type: "basic",
      iconUrl: "icon-128.png",
      title: `DISCLOSE-MESH advisory for ${want.get(h.domain_hash)}`,
      message: `Visit ${h.token_url} to verify ownership and receive the advisory.`
    });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("dm_poll", { periodInMinutes: POLL_HOURS * 60 });
  check();
});
chrome.alarms.onAlarm.addListener(a => { if (a.name === "dm_poll") check(); });
