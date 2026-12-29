const PORTS = [8024, 8023, 8022, 8017, 8018, 8019, 8020, 8021];

async function findApiBase() {
  const saved = (await chrome.storage.local.get("apiBase")).apiBase;
  if (saved) {
    try {
      const r = await fetch(`${saved}/api/aegis/state`);
      if (r.ok) return saved;
    } catch (_) {}
  }
  for (const p of PORTS) {
    const base = `http://127.0.0.1:${p}`;
    try {
      const r = await fetch(`${base}/api/aegis/state`);
      if (r.ok) {
        await chrome.storage.local.set({ apiBase: base });
        return base;
      }
    } catch (_) {}
  }
  return "http://127.0.0.1:8024";
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || !details.url.startsWith("http")) return;
  try {
    const url = new URL(details.url);
    if (url.hostname === "127.0.0.1" || url.hostname === "localhost") return;
    const base = await findApiBase();
    const stateRes = await fetch(`${base}/api/aegis/state`);
    if (stateRes.ok) {
      const state = await stateRes.json();
      const blocked = (state.blocks || []).some(
        (b) => url.hostname === b || url.hostname.endsWith("." + b)
      );
      if (blocked) {
        chrome.tabs.update(details.tabId, {
          url: chrome.runtime.getURL(`blocked.html?host=${encodeURIComponent(url.hostname)}`)
        });
        return;
      }
    }
    const scanRes = await fetch(`${base}/api/soc/scan-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: details.url })
    });
    if (scanRes.ok) {
      const verdict = await scanRes.json();
      await chrome.storage.local.set({ [`tab_${details.tabId}`]: verdict });
      if (verdict.severity === "Critical") {
        chrome.tabs.update(details.tabId, {
          url: chrome.runtime.getURL(`blocked.html?host=${encodeURIComponent(url.hostname)}&reason=${encodeURIComponent(verdict.verdict)}`)
        });
      }
    }
  } catch (_) {}
});
