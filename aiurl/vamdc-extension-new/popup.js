let API_BASE = "http://localhost:8000";
let currentPageUrl = "";
let lastResult = null;

const XAI_TRANSLATIONS = {
  has_ssl: {
    safe: "🔒 HTTPS — data bạn được mã hóa",
    risk: "🔓 Không HTTPS — thông tin bạn nhập bị lộ",
  },
  login_no_ssl: {
    risk: "⚠️ Form đăng nhập không bảo mật — nhập pass là lộ ngay",
  },
  form_no_ssl: { risk: "🚨 Form nhập liệu không được mã hóa" },
  high_script_low_content: { risk: "🕵️ Nhiều code ẩn, ít nội dung hiển thị" },
  minimal_page: { risk: "📋 Trang trống rỗng — giống template phishing" },
  brand_in_domain: {
    risk: "🎭 Tên miền chứa thương hiệu lớn nhưng không chính thức",
  },
  brand_no_meta: { risk: "🎭 Giả danh thương hiệu nhưng trang cực sơ sài" },
  tunnel_abuse: {
    risk: "⚠️ Dùng dịch vụ tunnel — hay dùng để tạo phishing tạm thời",
  },
  tld_risk_score: {
    risk: "🚩 Đuôi domain phổ biến trong lừa đảo (.tk .xyz .top...)",
  },
  suspicious_free_host: { risk: "🗑️ Hosting miễn phí không uy tín" },
  has_ip_in_url: { risk: "🚨 URL dùng địa chỉ IP thay vì tên miền" },
  is_very_new_domain: { risk: "🆕 Domain mới tạo chưa đến 1 tháng" },
  is_new_domain: { risk: "📅 Domain khá mới — đáng chú ý" },
  domain_keyword_risk: {
    risk: "🕵️ Domain chứa từ khóa đáng ngờ: login, secure, verify...",
  },
  security_headers_count: {
    safe: "🛡️ Trang có cài thêm các lớp bảo vệ an ninh",
  },
  suspicious_density: {
    risk: "😤 Nhiều từ tạo áp lực: 'cấp bách', 'xác minh tài khoản'...",
  },
  urgency_financial: {
    risk: "⚡💰 Áp lực + từ tài chính — combo lừa đảo kinh điển",
  },
  zero_links_but_form: {
    risk: "🚩 Chỉ có form nhập liệu, không có link nào khác",
  },
  is_low_content: { risk: "🤔 Gần như không có nội dung — trông rất fake" },
  no_title_no_meta: {
    risk: "🤨 Không có tiêu đề hay mô tả — web thật không thiếu thứ này",
  },
  form_without_security: { risk: "😬 Form nhập liệu không được bảo vệ" },
  has_redirect: { risk: "🔀 Trang chuyển hướng — đang dẫn bạn đi đâu đó khác" },
};

function translateFeature(featureName, direction) {
  const trans = XAI_TRANSLATIONS[featureName];
  if (!trans) return null;
  return direction === "phishing" ? trans.risk : trans.safe;
}

// ── Init — tự động check khi popup mở ─────────────────────────
async function init() {
  // Load API URL
  const stored = await chrome.storage.local.get(["apiUrl"]);
  if (stored.apiUrl) {
    API_BASE = stored.apiUrl;
    document.getElementById("api-url").value = API_BASE;
  }

  // Get current tab URL
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.url) {
    currentPageUrl = tab.url;
    renderUrlBar(tab.url);
  }

  // Check API health (async, don't block)
  checkApiStatus();

  // Kiểm tra pending check từ context menu
  const { pendingCheck } = await chrome.storage.local.get(["pendingCheck"]);
  if (pendingCheck) {
    await chrome.storage.local.remove(["pendingCheck"]);
    currentPageUrl = pendingCheck;
    renderUrlBar(pendingCheck);
    checkUrl(pendingCheck);
    return;
  }

  // TỰ ĐỘNG CHECK trang hiện tại
  if (currentPageUrl && currentPageUrl.startsWith("http")) {
    checkUrl(currentPageUrl);
  } else {
    // Nếu là chrome:// hay trang đặc biệt, hiện thông báo
    document.getElementById("loading-area").style.display = "none";
    const err = document.getElementById("err-box");
    err.textContent =
      "Không check được trang này (chrome:// hoặc trang đặc biệt).";
    err.style.display = "block";
  }
}

function renderUrlBar(url) {
  const curEl = document.getElementById("cur-url");
  try {
    const u = new URL(url);
    const isHttps = u.protocol === "https:";
    const path =
      u.pathname.length > 18 ? u.pathname.substring(0, 18) + "…" : u.pathname;
    curEl.innerHTML = `<span class="${isHttps ? "proto-safe" : "proto-risk"}">${u.protocol}//</span>${u.host}${path}`;
  } catch {
    curEl.textContent = url.substring(0, 50);
  }
}

async function checkApiStatus() {
  const dots = [
    document.getElementById("status-dot"),
    document.getElementById("status-dot2"),
  ];
  try {
    const res = await fetch(`${API_BASE}/api/v1/health`, {
      signal: AbortSignal.timeout(3000),
    });
    const cls = res.ok ? "status-dot online" : "status-dot offline";
    dots.forEach((d) => (d.className = cls));
  } catch {
    dots.forEach((d) => (d.className = "status-dot offline"));
  }
}

async function saveConfig() {
  API_BASE = document.getElementById("api-url").value.trim().replace(/\/$/, "");
  await chrome.storage.local.set({ apiUrl: API_BASE });
  checkApiStatus();
}

// ── Check URL ──────────────────────────────────────────────────
let stepTimers = [];

function startLoadSteps() {
  const steps = [
    ["ls1", "Kết nối"],
    ["ls2", "Phân tích"],
    ["ls3", "AI suy nghĩ"],
  ];
  steps.forEach(([id]) => {
    const el = document.getElementById(id);
    el.className = "lstep";
    el.textContent = "○ " + steps.find((s) => s[0] === id)[1];
  });
  [0, 900, 2100].forEach((d, i) => {
    stepTimers.push(
      setTimeout(() => {
        if (i > 0) {
          const prev = document.getElementById(steps[i - 1][0]);
          prev.className = "lstep done";
          prev.textContent = "✓ " + steps[i - 1][1];
        }
        const el = document.getElementById(steps[i][0]);
        el.className = "lstep active";
        el.textContent = "● " + steps[i][1];
      }, d),
    );
  });
}

function stopLoadSteps() {
  stepTimers.forEach(clearTimeout);
  stepTimers = [];
}

async function checkUrl(url) {
  const errBox = document.getElementById("err-box");
  const loadArea = document.getElementById("loading-area");
  const resultArea = document.getElementById("result-area");

  errBox.style.display = "none";
  resultArea.style.display = "none";
  loadArea.style.display = "block";
  startLoadSteps();

  // Hide auto-badge after check starts
  document.getElementById("auto-badge").style.opacity = "0.5";

  try {
    // Blacklist check first
    const filterRes = await fetch(
      `${API_BASE}/api/v1/filter/check?url=${encodeURIComponent(url)}`,
      { signal: AbortSignal.timeout(3000) },
    );
    if (filterRes.ok) {
      const fData = await filterRes.json();
      if (fData.result === "BLACKLIST") {
        stopLoadSteps();
        loadArea.style.display = "none";
        showResult(
          {
            is_phishing: true,
            probability: 0.99,
            confidence: "RẤT CAO",
            source: "blacklist",
            explanation: {
              top_risk_factors: [],
              top_safe_factors: [],
              summary: "⛔ Domain đã bị đánh dấu phishing trong blacklist",
            },
          },
          url,
        );
        return;
      }
      if (fData.result === "WHITELIST") {
        stopLoadSteps();
        loadArea.style.display = "none";
        showResult(
          {
            is_phishing: false,
            probability: 0.01,
            confidence: "RẤT CAO",
            source: "whitelist",
            explanation: {
              top_risk_factors: [],
              top_safe_factors: [],
              summary: "✅ Domain nằm trong whitelist — được xác nhận an toàn",
            },
          },
          url,
        );
        return;
      }
    }

    const res = await fetch(`${API_BASE}/api/v1/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, explain: true }),
      signal: AbortSignal.timeout(30000),
    });

    stopLoadSteps();
    loadArea.style.display = "none";

    if (!res.ok) {
      const e = await res.json().catch(() => ({}));
      throw new Error(e.detail || "Lỗi server " + res.status);
    }
    showResult(await res.json(), url);
  } catch (e) {
    stopLoadSteps();
    loadArea.style.display = "none";
    errBox.textContent =
      e.message.includes("fetch") || e.message.includes("Failed")
        ? "Không kết nối được API. Kiểm tra server đang chạy chưa."
        : e.message;
    errBox.style.display = "block";
  }
}

function showResult(data, url) {
  lastResult = { ...data, checkedUrl: url };
  const isP = data.is_phishing;
  const resultArea = document.getElementById("result-area");

  const banner = document.getElementById("verdict-banner");
  banner.className = "verdict-banner " + (isP ? "phishing" : "safe");

  document.getElementById("v-icon").textContent = isP ? "🚨" : "✅";
  document.getElementById("v-main").textContent = isP ? "PHISHING" : "AN TOÀN";
  document.getElementById("v-main").className =
    "v-main " + (isP ? "phishing" : "safe");
  const classifyThr =
    data.threshold != null && !Number.isNaN(Number(data.threshold))
      ? Number(data.threshold)
      : 0.5;
  const prob = data.probability;
  let subText = isP
    ? "Đừng nhập thông tin vào trang này!"
    : "Link ổn, không có gì đáng ngờ.";
  if (
    !isP &&
    prob !== undefined &&
    prob !== null &&
    prob >= Math.max(0.35, classifyThr - 0.12) &&
    prob < classifyThr
  ) {
    subText =
      "Xác suất gần ngưỡng AI — chưa đủ kết luận phishing nhưng vẫn nên thận trọng.";
  }
  document.getElementById("v-sub").textContent = subText;

  const conf = data.confidence || "";
  const confMap = {
    "RẤT CAO": "Chắc chắn",
    CAO: "Khá chắc",
    "TRUNG BÌNH": "Có thể",
    THẤP: "Không chắc",
  };
  const confEl = document.getElementById("v-conf");
  confEl.textContent = confMap[conf] || conf;
  confEl.className =
    "v-conf " +
    (isP && (data.probability || 0) >= 0.8
      ? "phishing"
      : !isP
        ? "safe"
        : "warn");

  // XAI mini factors
  const xaiEl = document.getElementById("xai-mini");
  const expl = data.explanation;
  if (expl) {
    const factors = isP
      ? (expl.top_risk_factors || []).slice(0, 2)
      : (expl.top_safe_factors || []).slice(0, 2);
    const items = factors
      .map((f) => {
        const text = translateFeature(f.feature, f.direction) || f.human_label;
        if (!text) return "";
        return `<div class="xai-item ${f.direction === "phishing" ? "risk" : "safe"}">
        <span>${f.direction === "phishing" ? "🔴" : "🟢"}</span>
        <span>${text}</span>
      </div>`;
      })
      .filter(Boolean)
      .join("");

    if (items) {
      xaiEl.innerHTML = `<div class="xai-mini-title">${isP ? "🚩 Tại sao sus?" : "✅ Tại sao ổn?"}</div>${items}`;
      xaiEl.style.display = "block";
    } else {
      xaiEl.style.display = "none";
    }
  } else {
    xaiEl.style.display = "none";
  }

  resultArea.style.display = "block";
}

function copyResult() {
  if (!lastResult) return;
  const isP = lastResult.is_phishing;
  const url = lastResult.checkedUrl || currentPageUrl;
  const text = `VAMDC Check:\nURL: ${url}\nKết quả: ${isP ? "PHISHING 🚨" : "AN TOÀN ✅"}\nĐộ tin cậy: ${lastResult.confidence || "—"}`;
  navigator.clipboard.writeText(text).then(() => {
    const btn = document.getElementById("act-copy");
    btn.textContent = "✓ Đã copy!";
    setTimeout(() => (btn.textContent = "📋 Copy"), 2000);
  });
}

// ── Event listeners ────────────────────────────────────────────
document.getElementById("act-recheck").addEventListener("click", () => {
  const url = document.getElementById("url-inp").value.trim() || currentPageUrl;
  if (url && url.startsWith("http")) {
    document.getElementById("auto-badge").style.opacity = "1";
    checkUrl(url);
  }
});

document.getElementById("act-copy").addEventListener("click", copyResult);

document.getElementById("toggle-manual").addEventListener("click", () => {
  const area = document.getElementById("manual-area");
  const isOpen = area.classList.toggle("open");
  document.getElementById("toggle-manual").textContent = isOpen
    ? "✕ Đóng"
    : "⌨ Check URL khác";
  if (isOpen) document.getElementById("url-inp").focus();
});

document.getElementById("check-btn").addEventListener("click", () => {
  let url = document.getElementById("url-inp").value.trim();
  if (!url) return;
  if (!url.startsWith("http")) url = "https://" + url;
  currentPageUrl = url;
  renderUrlBar(url);
  checkUrl(url);
});

document.getElementById("url-inp").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    let url = e.target.value.trim();
    if (!url) return;
    if (!url.startsWith("http")) url = "https://" + url;
    currentPageUrl = url;
    renderUrlBar(url);
    checkUrl(url);
  }
});

document.getElementById("api-url").addEventListener("blur", saveConfig);

// ── Boot ───────────────────────────────────────────────────────
init();
