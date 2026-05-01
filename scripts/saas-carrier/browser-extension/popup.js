async function load() {
  const { domains = [], feedUrl = "https://disclose-mesh.example/feed.v1.json" } =
    await chrome.storage.sync.get(["domains", "feedUrl"]);
  document.getElementById("doms").value = domains.join("\n");
  document.getElementById("feed").value = feedUrl;
  const { hits = [] } = await chrome.storage.local.get("hits");
  document.getElementById("hits").innerHTML = hits.length
    ? "<h4>Advisories pending</h4><ul>" + hits.map(h => `<li><a href="${h.token_url}" target=_blank>${h.token_url}</a></li>`).join("") + "</ul>"
    : "<p>No advisories.</p>";
}
document.getElementById("save").onclick = async () => {
  const domains = document.getElementById("doms").value.split(/\s+/).filter(Boolean);
  const feedUrl = document.getElementById("feed").value.trim();
  await chrome.storage.sync.set({ domains, feedUrl });
  alert("Saved");
};
document.getElementById("check").onclick = async () => {
  await chrome.runtime.sendMessage({ type: "check" });
  setTimeout(load, 1500);
};
load();
