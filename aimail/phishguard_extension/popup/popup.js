const API = "http://localhost:5000";

const RISK_ICONS = { low: "✅", medium: "⚠️", high: "⛔" };
const RISK_LABELS = { low: "An toàn", medium: "Nghi ngờ", high: "Phishing" };
const HIST_COLORS = { low: "#22c55e", medium: "#f59e0b", high: "#ef4444" };
const HIST_BG = { low: "#052e16", medium: "#1c1a08", high: "#1f0909" };
const HIST_TEXT = { low: "#4ade80", medium: "#fbbf24", high: "#f87171" };

async function checkHealth() {
  try {
    const r = await fetch(`${API}/health`, {
      signal: AbortSignal.timeout(2000),
    });
    if (r.ok) {
      document.getElementById("statusDot").className = "status-dot online";
      document.getElementById("footerStatus").textContent =
        "Server đang chạy ✓";
      document.getElementById("offlineMsg").classList.remove("visible");
      return true;
    }
  } catch {}
  document.getElementById("statusDot").className = "status-dot offline";
  document.getElementById("footerStatus").textContent = "Server offline";
  document.getElementById("offlineMsg").classList.add("visible");
  return false;
}

document.getElementById("scanBtn").addEventListener("click", async () => {
  const btn = document.getElementById("scanBtn");
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Đang quét...`;

  const online = await checkHealth();
  if (!online) {
    btn.disabled = false;
    btn.innerHTML = `<span>⚡</span> Quét email đang xem`;
    return;
  }

  try {
    const [tab] = await chrome.tabs.query({
      active: true,
      currentWindow: true,
    });
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractEmailFromPage,
    });

    const emailData = results?.[0]?.result;
    if (!emailData || (!emailData.subject && !emailData.body)) {
      btn.disabled = false;
      btn.innerHTML = `<span>⚡</span> Quét email đang xem`;
      showToast("Hãy mở một email trước!");
      return;
    }

    const res = await fetch(`${API}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(emailData),
    });
    const result = await res.json();
    showResult(result);

    chrome.storage.local.get({ history: [] }, (data) => {
      const h = data.history;
      h.unshift({
        subject: emailData.subject?.slice(0, 70) || "(không có tiêu đề)",
        label_vi: result.label_vi,
        risk_level: result.risk_level,
        confidence: result.confidence,
        time: new Date().toLocaleTimeString("vi-VN"),
      });
      chrome.storage.local.set({ history: h.slice(0, 50) }, loadHistory);
    });
  } catch (e) {
    console.error(e);
    showToast("Lỗi: " + e.message);
  }

  btn.disabled = false;
  btn.innerHTML = `<span>⚡</span> Quét email đang xem`;
});

function extractEmailFromPage() {
  const isGmail = location.hostname === "mail.google.com";
  const isOutlook = location.hostname.includes("outlook");

  function getText(el) {
    return el ? el.innerText || el.textContent || "" : "";
  }

  if (isGmail) {
    const subject = getText(
      document.querySelector("h2[data-legacy-thread-id], .hP"),
    );
    const bodies = document.querySelectorAll(".a3s.aiL, .ii.gt div");
    const body = getText(bodies[bodies.length - 1]);
    const fromEl = document.querySelector(".gD[email]");
    const from = fromEl ? fromEl.getAttribute("email") : "";
    const isBulk = document.querySelector('[data-tooltip="Unsubscribe"]')
      ? 1
      : 0;
    return { subject, body, from, reply_to: "", is_bulk: isBulk };
  }

  if (isOutlook) {
    const subject = getText(
      document.querySelector(
        '[aria-label*="Subject"] .allowTextSelection, .Z9NH2',
      ),
    );
    const body = getText(
      document.querySelector('[aria-label="Message body"], .rps_5c52'),
    );
    const fromEl = document.querySelector(
      '[aria-label*="From"] [title], .EWm9b [title]',
    );
    const from = fromEl
      ? (fromEl.getAttribute("title") || getText(fromEl)).trim()
      : "";
    const isBulk = document.querySelector('[title*="Unsubscribe"]') ? 1 : 0;
    return { subject, body, from, reply_to: "", is_bulk: isBulk };
  }

  return null;
}

function showResult(result) {
  const card = document.getElementById("resultCard");
  card.className = `result-card visible risk-${result.risk_level}`;

  document.getElementById("resIcon").textContent =
    RISK_ICONS[result.risk_level];
  document.getElementById("resLabel").textContent = result.label_vi;

  const reasonsEl = document.getElementById("resReasons");
  if (result.reasons?.length) {
    reasonsEl.innerHTML = result.reasons
      .map((r) => `<span class="reason-tag">${r}</span>`)
      .join("");
    reasonsEl.style.display = "flex";
  } else {
    reasonsEl.style.display = "none";
  }
}

function setBar(id, val) {
  document.getElementById(`bar${id}`).style.width = val + "%";
  document.getElementById(`val${id}`).textContent = val + "%";
}

function loadHistory() {
  chrome.storage.local.get({ history: [] }, ({ history }) => {
    const el = document.getElementById("historyList");
    if (!history.length) {
      el.innerHTML =
        '<div class="empty-history">Chưa có email nào được quét</div>';
      return;
    }
    el.innerHTML = history
      .map(
        (h) => `
      <div class="history-item">
        <div class="hist-dot" style="background:${HIST_COLORS[h.risk_level]}"></div>
        <span class="hist-subj">${h.subject}</span>
        <span class="hist-badge" style="background:${HIST_BG[h.risk_level]};color:${HIST_TEXT[h.risk_level]}">${h.label_vi}</span>
        <span class="hist-time">${h.time}</span>
      </div>
    `,
      )
      .join("");
  });
}

document.getElementById("clearBtn").addEventListener("click", () => {
  chrome.storage.local.set({ history: [] }, loadHistory);
});

function showToast(msg) {
  const t = document.createElement("div");
  t.style.cssText = `
    position:fixed;bottom:14px;left:50%;transform:translateX(-50%);
    background:#1e2536;color:#d1d5db;font-size:12px;
    padding:7px 14px;border-radius:7px;z-index:99999;
    border:1px solid #374151;white-space:nowrap;
  `;
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 2500);
}

checkHealth();
loadHistory();
setInterval(checkHealth, 8000);
