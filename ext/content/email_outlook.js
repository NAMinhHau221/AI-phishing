// content/email_outlook.js — Chạy trên Outlook Web

const EMAIL_API_URL = "http://localhost:8000/api/v1/analyze/email";
const BANNER_ID = "vamdc-email-banner-ol";

function getTextContent(el) {
  return el ? el.innerText || el.textContent || "" : "";
}

function extractOutlookEmail() {
  try {
    // Subject: heading đầu tiên trong reading pane
    const pane = document.querySelector(
      '[data-app-section="ConversationContainer"]',
    );
    const subjectEl = pane ? pane.querySelector('span[role="heading"]') : null;
    const subject = subjectEl ? getTextContent(subjectEl).trim() : "";

    // Body: role="document" (confirmed)
    const bodyEl = document.querySelector('[role="document"]');
    const body = bodyEl ? getTextContent(bodyEl).trim() : "";

    // Sender: aria-label bắt đầu bằng "Từ:" (stable aria-label)
    const fromEl = document.querySelector(
      '[aria-label^="Từ:"], [aria-label^="From:"]',
    );
    const from = fromEl
      ? fromEl
          .getAttribute("aria-label")
          .replace(/^(Từ|From):\s*/i, "")
          .trim()
      : "";

    const isBulk = document.querySelector(
      '[title*="Unsubscribe"], [aria-label*="Unsubscribe"]',
    )
      ? 1
      : 0;

    return {
      subject,
      body,
      from,
      reply_to: "",
      num_to_addresses: 1,
      received_hops: 3,
      has_html: 1,
      has_mime: 1,
      header_date_valid: 1,
      is_bulk: isBulk,
    };
  } catch (e) {
    return null;
  }
}

async function analyzeEmail(body) {
  try {
    const res = await fetch(EMAIL_API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ body: body, explain: false }),
    });
    return await res.json();
  } catch (e) {
    return { error: e.message };
  }
}

function removeBanner() {
  const b = document.getElementById(BANNER_ID);
  if (b) b.remove();
}

function createBanner(result) {
  const hasPhishing = result.summary && result.summary.has_phishing;
  const phishingCount = result.phishing_count || 0;
  const totalUrls = result.total_urls || 0;

  let html = "";
  if (hasPhishing) {
    html = `
      <div style="display:flex;align-items:flex-start;gap:10px;
        background:#fef2f2;border:1.5px solid #fca5a5;border-radius:8px;
        padding:10px 14px;margin:8px 0;font-family:Segoe UI,sans-serif;
        font-size:13px;position:relative;z-index:9999;">
        <span style="font-size:18px">&#x26A0;</span>
        <div style="flex:1">
          <strong style="color:#dc2626;">VAMDC: Cảnh báo lừa đảo!</strong>
          <div style="font-size:11px;color:#991b1b;margin-top:3px;">
            Phát hiện ${phishingCount}/${totalUrls} URL phishing trong email này
          </div>
          <div style="margin-top:6px;font-size:11px;">
            ${result.results && result.results.length > 0 ? result.results.filter(r => r.is_phishing).map(r => `
              <div style="background:#fee2e2;padding:4px 8px;border-radius:4px;margin-top:4px;word-break:break-all;">
                <b>URL:</b> ${r.url}<br/>
                <b>Xác suất:</b> ${((r.probability || 0) * 100).toFixed(1)}%
                ${r.google_safe_browsing && r.google_safe_browsing.is_dangerous ? '<br/><b style="color:#dc2626;">&#x26A0; Google Safe Browsing cảnh báo!</b>' : ''}
              </div>
            `).join('') : ''}
          </div>
        </div>
        <button onclick="document.getElementById('${BANNER_ID}').remove()"
          style="background:none;border:none;cursor:pointer;color:#bbb;font-size:14px">×</button>
      </div>`;
  } else {
    html = `
      <div style="display:flex;align-items:flex-start;gap:10px;
        background:#f0fdf4;border:1.5px solid #86efac;border-radius:8px;
        padding:10px 14px;margin:8px 0;font-family:Segoe UI,sans-serif;
        font-size:13px;position:relative;z-index:9999;">
        <span style="font-size:18px">&#x2714;</span>
        <div style="flex:1">
          <strong style="color:#15803d;">VAMDC: Email an toàn</strong>
          <div style="font-size:11px;color:#166534;margin-top:3px;">
            Không phát hiện URL phishing trong email này (${totalUrls} URL đã kiểm tra)
          </div>
        </div>
        <button onclick="document.getElementById('${BANNER_ID}').remove()"
          style="background:none;border:none;cursor:pointer;color:#bbb;font-size:14px">×</button>
      </div>`;
  }

  const el = document.createElement("div");
  el.id = BANNER_ID;
  el.innerHTML = html;
  return el;
}

function createErrorBanner() {
  const el = document.createElement("div");
  el.id = BANNER_ID;
  el.innerHTML = `
    <div style="background:#fafafa;border:1px solid #e0e0e0;border-radius:8px;padding:10px 14px;margin:6px 0;
      font-family:Segoe UI,sans-serif;font-size:12px;color:#888;
      display:flex;align-items:center;gap:8px;">
      <span>🔌</span>
      <span>VAMDC: Server không phản hồi (port 8000)</span>
      <button onclick="document.getElementById('${BANNER_ID}').remove()"
        style="margin-left:auto;background:none;border:none;cursor:pointer;color:#bbb;font-size:14px">×</button>
    </div>`;
  return el;
}

function injectBanner(banner) {
  // Inject vào đầu vùng "Tin nhắn Email" — aria-label ổn định
  const msgArea = document.querySelector(
    '[aria-label="Tin nhắn Email"], [aria-label="Email message"]',
  );
  if (msgArea) {
    msgArea.prepend(banner);
    return;
  }
  // Fallback: trước body
  const body = document.querySelector('[role="document"]');
  if (body) {
    body.parentNode.insertBefore(banner, body);
    return;
  }
  // Last resort
  const pane = document.querySelector(
    '[data-app-section="ConversationContainer"]',
  );
  if (pane) pane.prepend(banner);
}

async function scan() {
  if (document.getElementById(BANNER_ID)) return;
  const data = extractOutlookEmail();
  if (!data || (!data.subject && !data.body && !data.from)) return;

  // Loading spinner
  const loading = document.createElement("div");
  loading.id = BANNER_ID;
  loading.innerHTML = `
    <div style="background:#f8faff;border:1px solid #dbeafe;border-radius:8px;padding:8px 14px;margin:4px 0;
      font-family:Segoe UI,sans-serif;font-size:12px;color:#3b82f6;display:flex;align-items:center;gap:8px;">
      <span style="display:inline-block;width:12px;height:12px;border:2px solid #3b82f6;
        border-top-color:transparent;border-radius:50%;animation:vamdc-spin .7s linear infinite"></span>
      VAMDC đang phân tích email...
    </div>`;
  injectBanner(loading);

  const result = await analyzeEmail(data.body);
  removeBanner();

  if (result.error) {
    injectBanner(createErrorBanner());
  } else {
    injectBanner(createBanner(result));
    if (result.summary && result.summary.has_phishing) {
      chrome.runtime.sendMessage({
        type: "PHISHING_EMAIL_DETECTED",
        subject: `${result.phishing_count} URL phishing phát hiện trong email`,
      });
    }
  }
}

// Inject keyframe
const _style = document.createElement("style");
_style.textContent =
  "@keyframes vamdc-spin { to { transform: rotate(360deg); } }";
document.head.appendChild(_style);

let scanTimeout = null;
new MutationObserver(() => {
  clearTimeout(scanTimeout);
  scanTimeout = setTimeout(scan, 1500);
}).observe(document.body, { childList: true, subtree: true });

setTimeout(scan, 2000);
console.log("[VAMDC] Outlook email scanner loaded");
