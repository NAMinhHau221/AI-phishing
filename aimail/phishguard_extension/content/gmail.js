const API_URL = "http://localhost:5000/predict";
const BANNER_ID = "phishguard-banner";

function getTextContent(el) {
  if (!el) return "";
  return el.innerText || el.textContent || "";
}

function extractEmailData() {
  try {
    const subjectEl = document.querySelector(
      "h2[data-legacy-thread-id], .hP, [data-thread-perm-id] h2",
    );
    const subject = subjectEl ? getTextContent(subjectEl).trim() : "";

    const bodies = document.querySelectorAll(".a3s.aiL, .ii.gt div");
    const bodyEl = bodies[bodies.length - 1];
    const body = bodyEl ? getTextContent(bodyEl).trim() : "";

    const fromEl = document.querySelector(
      ".gD[email], [data-hovercard-id], .go span[email]",
    );
    const from = fromEl
      ? fromEl.getAttribute("email") ||
        fromEl.getAttribute("data-hovercard-id") ||
        ""
      : "";

    const replyEl = document.querySelector(".ajA span[email]");
    const replyTo = replyEl ? replyEl.getAttribute("email") || "" : "";

    const toEls = document.querySelectorAll(".g2 span[email]");
    const numTo = toEls.length || 1;

    const receivedHops = 3;

    const hasHtml = bodyEl
      ? bodyEl.innerHTML.includes("<") && bodyEl.innerHTML.includes(">")
      : false;

    const isBulk = document.querySelector('[data-tooltip="Unsubscribe"]')
      ? 1
      : 0;

    return {
      subject,
      body,
      from,
      reply_to: replyTo,
      num_to_addresses: numTo,
      received_hops: receivedHops,
      has_html: hasHtml ? 1 : 0,
      has_mime: 1,
      header_date_valid: 1,
      is_bulk: isBulk,
    };
  } catch (e) {
    console.warn("[PhishGuard] extractEmailData error:", e);
    return null;
  }
}

async function analyzeEmail(emailData) {
  try {
    const res = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(emailData),
    });
    if (!res.ok) throw new Error(`API ${res.status}`);
    return await res.json();
  } catch (e) {
    return { error: e.message };
  }
}

function removeBanner() {
  const old = document.getElementById(BANNER_ID);
  if (old) old.remove();
}

function createBanner(result) {
  removeBanner();

  const { label, label_vi, confidence, proba, reasons, risk_level, color } =
    result;

  const icons = { low: "✓", medium: "⚠", high: "⛔" };
  const bgColors = { low: "#f0fdf4", medium: "#fffbeb", high: "#fef2f2" };
  const bdColors = { low: "#86efac", medium: "#fcd34d", high: "#fca5a5" };
  const txColors = { low: "#15803d", medium: "#92400e", high: "#991b1b" };

  const icon = icons[risk_level] || "?";
  const bg = bgColors[risk_level] || "#f9f9f9";
  const bd = bdColors[risk_level] || "#ccc";
  const tx = txColors[risk_level] || "#333";

  const banner = document.createElement("div");
  banner.id = BANNER_ID;
  banner.innerHTML = `
    <div style="
      display:flex; align-items:flex-start; gap:12px;
      background:${bg}; border:1.5px solid ${bd};
      border-radius:10px; padding:12px 16px; margin:8px 0 4px;
      font-family:'Google Sans',Roboto,sans-serif; font-size:13px;
      box-shadow:0 1px 4px rgba(0,0,0,.08); position:relative;
    ">
      <div style="font-size:20px;line-height:1;margin-top:1px">${icon}</div>
      <div style="flex:1">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:5px">
          <strong style="color:${tx};font-size:14px">PhishGuard: ${label_vi}</strong>
        </div>
        ${
          reasons && reasons.length
            ? `
        <div style="font-size:12px;color:${tx};opacity:0.85">
          ${reasons
            .map(
              (r) => `<span style="
            display:inline-block; background:${tx}18; border-radius:4px;
            padding:1px 7px; margin:1px 4px 1px 0
          ">${r}</span>`,
            )
            .join("")}
        </div>`
            : ""
        }
      </div>
      <button onclick="document.getElementById('${BANNER_ID}').remove()"
        style="
          position:absolute;top:8px;right:8px;
          background:none;border:none;cursor:pointer;
          color:#999;font-size:16px;line-height:1;padding:2px 5px
        ">×</button>
    </div>
  `;

  return banner;
}

function createErrorBanner(msg) {
  removeBanner();
  const banner = document.createElement("div");
  banner.id = BANNER_ID;
  banner.innerHTML = `
    <div style="
      background:#fafafa; border:1px solid #e0e0e0;
      border-radius:10px; padding:10px 14px; margin:6px 0;
      font-family:'Google Sans',Roboto,sans-serif; font-size:12px; color:#888;
      display:flex; align-items:center; gap:8px;
    ">
      <span>🔌</span>
      <span>PhishGuard: Server chưa chạy — <code>python api_server.py</code></span>
      <button onclick="document.getElementById('${BANNER_ID}').remove()"
        style="margin-left:auto;background:none;border:none;cursor:pointer;color:#bbb">×</button>
    </div>
  `;
  return banner;
}

function injectBanner(banner) {
  const targets = [".ha h2", ".hP", ".nH .no", ".g .ii"];
  for (const sel of targets) {
    const el = document.querySelector(sel);
    if (el && el.closest(".nH")) {
      el.parentNode.insertBefore(banner, el.nextSibling);
      return true;
    }
  }
  const bodyEl = document.querySelector(".a3s.aiL");
  if (bodyEl) {
    bodyEl.parentNode.insertBefore(banner, bodyEl);
    return true;
  }
  return false;
}

async function scanCurrentEmail() {
  if (document.getElementById(BANNER_ID)) return;

  const emailData = extractEmailData();
  if (!emailData || (!emailData.subject && !emailData.body)) return;

  const loading = document.createElement("div");
  loading.id = BANNER_ID;
  loading.innerHTML = `
    <div style="
      background:#f8faff; border:1px solid #dbeafe;
      border-radius:8px; padding:8px 14px; margin:4px 0;
      font-family:'Google Sans',sans-serif; font-size:12px; color:#93c5fd;
      display:flex; align-items:center; gap:8px;
    ">
      <span style="display:inline-block;width:12px;height:12px;border:2px solid #3b82f6;
        border-top-color:transparent;border-radius:50%;
        animation:pg-spin .7s linear infinite"></span>
      PhishGuard đang phân tích...
    </div>
  `;
  injectBanner(loading);

  const result = await analyzeEmail(emailData);
  removeBanner();

  let banner;
  if (result.error) {
    banner = createErrorBanner(result.error);
  } else {
    banner = createBanner(result);
    chrome.storage.local.get({ history: [] }, (data) => {
      const history = data.history;
      history.unshift({
        subject: emailData.subject.slice(0, 80),
        label_vi: result.label_vi,
        risk_level: result.risk_level,
        confidence: result.confidence,
        time: new Date().toLocaleString("vi-VN"),
      });
      chrome.storage.local.set({ history: history.slice(0, 50) });
    });

    if (result.label === 1) {
      chrome.runtime.sendMessage({
        type: "PHISHING_DETECTED",
        subject: emailData.subject.slice(0, 60),
        confidence: result.confidence,
      });
    }
  }

  injectBanner(banner);
}

let lastUrl = location.href;
let scanTimeout = null;

function scheduleScan() {
  clearTimeout(scanTimeout);
  scanTimeout = setTimeout(scanCurrentEmail, 1200);
}

const urlObserver = new MutationObserver(() => {
  if (location.href !== lastUrl) {
    lastUrl = location.href;
    removeBanner();
    if (location.href.includes("#")) scheduleScan();
  }
});
urlObserver.observe(document.body, { childList: true, subtree: true });

const contentObserver = new MutationObserver((mutations) => {
  for (const m of mutations) {
    if (m.addedNodes.length > 3) {
      const hasEmailBody = [...m.addedNodes].some(
        (n) => n.querySelector && n.querySelector(".a3s, .ii.gt"),
      );
      if (hasEmailBody) scheduleScan();
    }
  }
});
contentObserver.observe(document.body, { childList: true, subtree: true });

const style = document.createElement("style");
style.textContent = `@keyframes pg-spin { to { transform: rotate(360deg); } }`;
document.head.appendChild(style);

scheduleScan();

console.log("[PhishGuard] Gmail content script loaded");
