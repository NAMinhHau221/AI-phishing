// content/email_gmail.js — Chạy trên Gmail
// Scan email đang xem, hiển thị banner kết quả

const EMAIL_API_URL = "http://localhost:8000/api/v1/analyze/email";
const BANNER_ID     = "vamdc-email-banner";

function getTextContent(el) {
  return el ? el.innerText || el.textContent || "" : "";
}

function extractEmailData() {
  try {
    const subjectEl = document.querySelector("h2[data-legacy-thread-id], .hP, [data-thread-perm-id] h2");
    const subject   = subjectEl ? getTextContent(subjectEl).trim() : "";

    const bodies = document.querySelectorAll(".a3s.aiL, .ii.gt div");
    const bodyEl  = bodies[bodies.length - 1];
    const body    = bodyEl ? getTextContent(bodyEl).trim() : "";

    const fromEl = document.querySelector(".gD[email], [data-hovercard-id], .go span[email]");
    const from   = fromEl ? (fromEl.getAttribute("email") || fromEl.getAttribute("data-hovercard-id") || "") : "";

    const replyEl = document.querySelector(".ajA span[email]");
    const replyTo = replyEl ? replyEl.getAttribute("email") || "" : "";

    const toEls  = document.querySelectorAll(".g2 span[email]");
    const isBulk = document.querySelector('[data-tooltip="Unsubscribe"]') ? 1 : 0;

    return { subject, body, from, reply_to: replyTo, num_to_addresses: toEls.length || 1,
             received_hops: 3, has_html: bodyEl ? 1 : 0, has_mime: 1, header_date_valid: 1, is_bulk: isBulk };
  } catch (e) {
    console.warn("[VAMDC] extractEmailData error:", e);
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
    if (!res.ok) throw new Error("API " + res.status);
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
  const hasPhishing = result.summary && result.summary.has_phishing;
  const phishingCount = result.phishing_count || 0;
  const totalUrls = result.total_urls || 0;

  let bg, bd, tx, icon, label;
  if (hasPhishing) {
    bg = "#fef2f2"; bd = "#fca5a5"; tx = "#dc2626"; icon = "&#x26A0;";
    label = "Cảnh báo lừa đảo!";
  } else {
    bg = "#f0fdf4"; bd = "#86efac"; tx = "#15803d"; icon = "&#x2714;";
    label = "Email an toàn";
  }

  let phishingDetails = "";
  if (hasPhishing && result.results) {
    const phishingUrls = result.results.filter(r => r.is_phishing);
    phishingDetails = phishingUrls.map(r => `
      <div style="background:#fee2e2;padding:6px 10px;border-radius:6px;margin-top:6px;word-break:break-all;font-size:11px;color:#991b1b;">
        <b>URL nguy hiểm:</b> ${r.url}<br/>
        <b>Xác suất phishing:</b> ${((r.probability || 0) * 100).toFixed(1)}%<br/>
        ${r.google_safe_browsing && r.google_safe_browsing.is_dangerous ? '<b style="color:#dc2626;">&#x26A0; Google Safe Browsing cảnh báo!</b>' : ''}
      </div>
    `).join('');
  }

  const banner = document.createElement("div");
  banner.id = BANNER_ID;
  banner.innerHTML = `
    <div style="display:flex;align-items:flex-start;gap:12px;background:${bg};border:1.5px solid ${bd};
      border-radius:10px;padding:12px 16px;margin:8px 0 4px;
      font-family:'Google Sans',Roboto,sans-serif;font-size:13px;
      box-shadow:0 1px 4px rgba(0,0,0,.08);position:relative;">
      <div style="font-size:20px;line-height:1;margin-top:1px">${icon}</div>
      <div style="flex:1">
        <div style="margin-bottom:5px">
          <strong style="color:${tx};font-size:14px">VAMDC: ${label}</strong>
        </div>
        <div style="font-size:12px;color:${tx};opacity:0.85">
          ${hasPhishing
            ? `Phát hiện <b>${phishingCount}/${totalUrls}</b> URL phishing trong email này`
            : `Không phát hiện URL phishing (${totalUrls} URL đã kiểm tra)`
          }
        </div>
        ${phishingDetails}
      </div>
      <button onclick="document.getElementById('${BANNER_ID}').remove()"
        style="position:absolute;top:8px;right:8px;background:none;border:none;cursor:pointer;color:#999;font-size:16px;line-height:1;padding:2px 5px">×</button>
    </div>`;
  return banner;
}

function createErrorBanner(msg) {
  removeBanner();
  const banner = document.createElement("div");
  banner.id = BANNER_ID;
  banner.innerHTML = `
    <div style="background:#fafafa;border:1px solid #e0e0e0;border-radius:10px;padding:10px 14px;margin:6px 0;
      font-family:'Google Sans',Roboto,sans-serif;font-size:12px;color:#888;
      display:flex;align-items:center;gap:8px;">
      <span>🔌</span>
      <span>VAMDC Email: Server không phản hồi (port 8000)</span>
      <button onclick="document.getElementById('${BANNER_ID}').remove()"
        style="margin-left:auto;background:none;border:none;cursor:pointer;color:#bbb">×</button>
    </div>`;
  return banner;
}

function injectBanner(banner) {
  const targets = [".ha h2", ".hP", ".nH .no", ".g .ii"];
  for (const sel of targets) {
    const el = document.querySelector(sel);
    if (el && el.closest(".nH")) { el.parentNode.insertBefore(banner, el.nextSibling); return true; }
  }
  const bodyEl = document.querySelector(".a3s.aiL");
  if (bodyEl) { bodyEl.parentNode.insertBefore(banner, bodyEl); return true; }
  return false;
}

async function scanCurrentEmail() {
  if (document.getElementById(BANNER_ID)) return;
  const emailData = extractEmailData();
  if (!emailData || (!emailData.subject && !emailData.body)) return;

  const loading = document.createElement("div");
  loading.id = BANNER_ID;
  loading.innerHTML = `
    <div style="background:#f8faff;border:1px solid #dbeafe;border-radius:8px;padding:8px 14px;margin:4px 0;
      font-family:'Google Sans',sans-serif;font-size:12px;color:#93c5fd;display:flex;align-items:center;gap:8px;">
      <span style="display:inline-block;width:12px;height:12px;border:2px solid #3b82f6;
        border-top-color:transparent;border-radius:50%;animation:vamdc-spin .7s linear infinite"></span>
      VAMDC đang phân tích email...
    </div>`;
  injectBanner(loading);

  const result = await analyzeEmail(emailData.body);
  removeBanner();

  let banner;
  if (result.error) {
    banner = createErrorBanner(result.error);
  } else {
    banner = createBanner(result);
    if (result.summary && result.summary.has_phishing) {
      chrome.runtime.sendMessage({ type: "PHISHING_EMAIL_DETECTED",
                                   subject: `${result.phishing_count} URL phishing phát hiện trong email` });
    }
  }
  injectBanner(banner);
}

// ── Observer ───────────────────────────────────────────────────────────────────
let lastUrl = location.href;
let scanTimeout = null;

function scheduleScan() {
  clearTimeout(scanTimeout);
  scanTimeout = setTimeout(scanCurrentEmail, 1200);
}

new MutationObserver(() => {
  if (location.href !== lastUrl) {
    lastUrl = location.href;
    removeBanner();
    if (location.href.includes("#")) scheduleScan();
  }
}).observe(document.body, { childList: true, subtree: true });

new MutationObserver((mutations) => {
  for (const m of mutations) {
    if (m.addedNodes.length > 3) {
      const hasEmailBody = [...m.addedNodes].some(n => n.querySelector && n.querySelector(".a3s, .ii.gt"));
      if (hasEmailBody) scheduleScan();
    }
  }
}).observe(document.body, { childList: true, subtree: true });

const style = document.createElement("style");
style.textContent = "@keyframes vamdc-spin { to { transform: rotate(360deg); } }";
document.head.appendChild(style);

scheduleScan();
console.log("[VAMDC] Gmail email scanner loaded");
