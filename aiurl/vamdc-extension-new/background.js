chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "vamdc-check-link",
    title: "🔍 VAMDC: Check link này",
    contexts: ["link"],
  });
  chrome.contextMenus.create({
    id: "vamdc-check-page",
    title: "🔍 VAMDC: Check trang này",
    contexts: ["page"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const url = info.linkUrl || info.pageUrl || tab.url;
  if (!url) return;
  await chrome.storage.local.set({ pendingCheck: url });
  try {
    await chrome.action.openPopup();
  } catch {
    chrome.tabs.create({
      url:
        chrome.runtime.getURL("popup.html") + "?url=" + encodeURIComponent(url),
    });
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "CHECK_URL") {
    handleCheckUrl(msg.url).then(sendResponse);
    return true; // bắt buộc để async response hoạt động
  }
  if (msg.type === "OPEN_POPUP") {
    chrome.action.openPopup().catch(() => {});
  }
});

async function handleCheckUrl(url) {
  const stored = await chrome.storage.local.get(["apiUrl"]);
  const apiBase = stored.apiUrl || "http://localhost:8000";

  try {
    try {
      const fr = await fetch(
        `${apiBase}/api/v1/filter/check?url=${encodeURIComponent(url)}`,
        { signal: AbortSignal.timeout(3000) },
      );
      if (fr.ok) {
        const fd = await fr.json();
        if (fd.result === "BLACKLIST")
          return {
            is_phishing: true,
            probability: 0.99,
            confidence: "RẤT CAO",
          };
        if (fd.result === "WHITELIST")
          return {
            is_phishing: false,
            probability: 0.01,
            confidence: "RẤT CAO",
          };
      }
    } catch (_) {}

    const res = await fetch(`${apiBase}/api/v1/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, explain: false }),
      signal: AbortSignal.timeout(20000),
    });

    if (!res.ok) return { error: "API " + res.status };
    return await res.json();
  } catch (e) {
    return { error: e.message };
  }
}
