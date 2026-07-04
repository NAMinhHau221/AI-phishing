const BADGE_ID = "vamdc-badge-root";
const CHECK_DELAY_MS = 1200;

if (location.href.startsWith("http")) {
  init();
}

async function init() {
  const stored = await chrome.storage.local.get(["vamdcEnabled"]);
  if (stored.vamdcEnabled === false) return;

  const badge = createBadge();
  document.body.appendChild(badge);

  setTimeout(() => checkUrl(location.href, badge), CHECK_DELAY_MS);
}

async function checkUrl(url, badge) {
  try {
    const result = await chrome.runtime.sendMessage({
      type: "CHECK_URL",
      url: url,
    });

    if (!result || result.error) {
      badge.remove();
      return;
    }

    showVerdict(
      badge,
      result.is_phishing ? "phishing" : "safe",
      result.probability || 0,
      result.confidence || "",
    );
  } catch (e) {
    badge.remove();
  }
}

function createBadge() {
  document.getElementById(BADGE_ID)?.remove();

  const wrap = document.createElement("div");
  wrap.id = BADGE_ID;

  const shadow = wrap.attachShadow({ mode: "open" });
  shadow.innerHTML = `
    <style>
      :host { all: initial; }
      #badge {
        position: fixed;
        bottom: 18px;
        right: 18px;
        z-index: 2147483647;
        font-family: "Segoe UI", -apple-system, sans-serif;
        font-size: 12px;
        display: flex;
        align-items: center;
        gap: 7px;
        padding: 7px 11px 7px 9px;
        border-radius: 999px;
        cursor: pointer;
        user-select: none;
        box-shadow: 0 4px 20px rgba(0,0,0,0.35);
        animation: slideIn 0.3s cubic-bezier(.22,1,.36,1);
        transition: opacity 0.25s, transform 0.25s;
      }
      @keyframes slideIn {
        from { opacity:0; transform:translateY(14px) scale(0.92); }
        to   { opacity:1; transform:translateY(0) scale(1); }
      }
      #badge.loading  { background:#1a1a1a; border:1.5px solid rgba(255,255,255,0.1); color:#707070; }
      #badge.safe     { background:#0d2116; border:1.5px solid rgba(61,186,111,0.45); color:#3dba6f; }
      #badge.phishing { background:#200d0d; border:1.5px solid rgba(224,82,82,0.5);   color:#e05252; }
      .spin-ring {
        width:14px; height:14px;
        border:2px solid rgba(212,160,23,0.2);
        border-top-color:#d4a017;
        border-radius:50%;
        animation:spin 0.75s linear infinite; flex-shrink:0;
      }
      @keyframes spin { to { transform:rotate(360deg); } }
      .label   { font-weight:700; letter-spacing:0.02em; font-size:11px; }
      .conf    { font-size:10px; opacity:0.65; margin-left:1px; }
      .divider { width:1px; height:12px; background:rgba(255,255,255,0.1); flex-shrink:0; }
      .cls     { font-size:11px; opacity:0.4; cursor:pointer; padding:1px 0 1px 2px; transition:opacity 0.15s; }
      .cls:hover { opacity:0.8; }
    </style>
    <div id="badge" class="loading" title="VAMDC đang kiểm tra...">
      <div class="spin-ring"></div>
      <span class="label">Đang check...</span>
    </div>
  `;

  shadow.getElementById("badge").addEventListener("click", (e) => {
    if (e.target.classList.contains("cls")) return;
    chrome.runtime.sendMessage({ type: "OPEN_POPUP" });
  });

  return wrap;
}

function showVerdict(wrap, verdict, prob, confidence) {
  const shadow = wrap.shadowRoot;
  const badge = shadow.getElementById("badge");
  const conf = confLabel(confidence, prob);

  if (verdict === "phishing") {
    badge.className = "phishing";
    badge.title = "VAMDC: Trang này có dấu hiệu PHISHING!";
    badge.innerHTML = `
      <span style="font-size:14px">🚨</span>
      <span class="label">PHISHING</span>
      ${conf ? `<span class="conf">${conf}</span>` : ""}
      <div class="divider"></div>
      <span class="cls">✕</span>
    `;
  } else {
    badge.className = "safe";
    badge.title = "VAMDC: Trang an toàn";
    badge.innerHTML = `
      <span style="font-size:14px">✅</span>
      <span class="label">An toàn</span>
      ${conf ? `<span class="conf">${conf}</span>` : ""}
      <div class="divider"></div>
      <span class="cls">✕</span>
    `;
    setTimeout(() => {
      badge.style.opacity = "0";
      badge.style.transform = "translateY(10px) scale(0.9)";
      setTimeout(() => wrap.remove(), 280);
    }, 4000);
  }

  shadow.querySelector(".cls").addEventListener("click", (e) => {
    e.stopPropagation();
    badge.style.opacity = "0";
    badge.style.transform = "translateY(10px) scale(0.9)";
    setTimeout(() => wrap.remove(), 280);
  });
}

function confLabel(confidence, prob) {
  const map = {
    "RẤT CAO": "chắc chắn",
    CAO: "khá chắc",
    "TRUNG BÌNH": "có thể",
    THẤP: "không chắc",
  };
  if (map[confidence]) return map[confidence];
  if (prob >= 0.9) return "chắc chắn";
  if (prob >= 0.75) return "khá chắc";
  return "";
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "GET_PAGE_URL") {
    sendResponse({ url: location.href, title: document.title });
  }
});
