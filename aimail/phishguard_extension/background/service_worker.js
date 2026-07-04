chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "PHISHING_DETECTED") {
    chrome.notifications.create({
      type: "basic",
      iconUrl: "../icons/icon48.png",
      title: "⛔ PhishGuard — Email nguy hiểm!",
      message: `Phishing phát hiện (${msg.confidence}%): "${msg.subject}"`,
      priority: 2,
    });
  }
});
