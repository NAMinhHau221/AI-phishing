const API_URL = "http://localhost:5000/predict";
const BANNER_ID = "phishguard-banner-ol";

function getTextContent(el) {
  return el ? el.innerText || el.textContent || "" : "";
}

function extractOutlookEmail() {
  try {
    const subjectEl = document.querySelector(
      '[aria-label*="Subject"] .allowTextSelection, ' +
        ".Z9NH2, " +
        '[role="heading"][aria-level="2"]',
    );
    const subject = subjectEl ? getTextContent(subjectEl).trim() : "";

    const bodyEl = document.querySelector(
      '[aria-label="Message body"], ' +
        ".rps_5c52, " +
        '[role="region"] .dFCbN',
    );
    const body = bodyEl ? getTextContent(bodyEl).trim() : "";

    const fromEl = document.querySelector(
      '[aria-label*="From"] [title], ' + ".EWm9b [title]",
    );
    const from = fromEl
      ? fromEl.getAttribute("title") || getTextContent(fromEl)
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

async function analyzeEmail(data) {
  try {
    const res = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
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
  const { label_vi, confidence, proba, reasons, risk_level } = result;
  const icons = { low: "✓", medium: "⚠", high: "⛔" };
  const colors = { low: "#15803d", medium: "#92400e", high: "#991b1b" };
  const bgs = { low: "#f0fdf4", medium: "#fffbeb", high: "#fef2f2" };
  const bds = { low: "#86efac", medium: "#fcd34d", high: "#fca5a5" };

  const el = document.createElement("div");
  el.id = BANNER_ID;
  el.innerHTML = `
    <div style="
      display:flex;align-items:flex-start;gap:10px;
      background:${bgs[risk_level]};border:1.5px solid ${bds[risk_level]};
      border-radius:8px;padding:10px 14px;margin:8px 0;
      font-family:Segoe UI,sans-serif;font-size:13px;
      position:relative;z-index:9999;
    ">
      <span style="font-size:18px">${icons[risk_level]}</span>
      <div style="flex:1">
        <strong style="color:${colors[risk_level]}">PhishGuard: ${label_vi}</strong>
        ${reasons?.length ? `<div style="font-size:11px;color:${colors[risk_level]};margin-top:3px">${reasons.join(" · ")}</div>` : ""}
      </div>
      <button onclick="document.getElementById('${BANNER_ID}').remove()"
        style="background:none;border:none;cursor:pointer;color:#bbb;font-size:14px">×</button>
    </div>
  `;
  return el;
}

function injectBanner(banner) {
  const targets = ['[aria-label*="Subject"]', ".Z9NH2", '[role="main"] h1'];
  for (const sel of targets) {
    const el = document.querySelector(sel);
    if (el) {
      el.parentNode.insertBefore(banner, el.nextSibling);
      return;
    }
  }
}

let scanTimeout = null;

async function scan() {
  if (document.getElementById(BANNER_ID)) return;
  const data = extractOutlookEmail();
  if (!data || (!data.subject && !data.body)) return;

  const result = await analyzeEmail(data);
  removeBanner();
  if (!result.error) injectBanner(createBanner(result));
}

const observer = new MutationObserver(() => {
  clearTimeout(scanTimeout);
  scanTimeout = setTimeout(scan, 1500);
});
observer.observe(document.body, { childList: true, subtree: true });

setTimeout(scan, 2000);
console.log("[PhishGuard] Outlook script loaded");
