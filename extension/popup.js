(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const box = document.getElementById("status");
  if (!tab || !tab.url || !tab.url.startsWith("http")) {
    box.textContent = "System / Local tab — protected.";
    return;
  }
  const host = new URL(tab.url).hostname;
  const saved = (await chrome.storage.local.get(["apiBase", `tab_${tab.id}`]));
  const base = saved.apiBase || "http://127.0.0.1:8024";
  const v = saved[`tab_${tab.id}`];
  box.innerHTML = `<strong>Host:</strong> ${host}<br/><strong>Verdict:</strong> ${v ? v.verdict : "Clean / Monitoring"}`;

  document.getElementById("blockBtn").onclick = async () => {
    await fetch(`${base}/api/aegis/block`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: host })
    });
    box.innerHTML = `<strong>Blocked:</strong> ${host} added to Aegis-NS Firewall.`;
  };
})();
