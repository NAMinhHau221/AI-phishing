let API_BASE = "http://localhost:8000";
const EMAIL_API = "http://localhost:5000";
let currentPageUrl = "";
let lastResult = null;

// ── XAI Translation Table (đồng bộ với 51 features của model_v8) ─────────────
// CHÚ Ý: Mỗi entry phải có đủ { safe, risk } hoặc chỉ { risk } nếu chỉ là risk factor
// Các feature KHÔNG có trong bảng này sẽ dùng human_label thô từ API
const XAI_TRANSLATIONS = {
  // SSL / HTTPS
  has_ssl: {
    safe: "🔒 Kết nối HTTPS — dữ liệu được mã hóa",
    risk: "🔓 Không có HTTPS — thông tin có thể bị lộ",
  },
  login_no_ssl: { risk: "🚨 Form đăng nhập không có HTTPS — rất nguy hiểm" },
  form_without_ssl: { risk: "🚨 Form nhập liệu không được mã hóa HTTPS" },
  ssl_mismatch_risk: { risk: "🔴 Thiếu SSL kết hợp với dấu hiệu nguy hiểm" },
  login_hidden_combo: {
    risk: "🕵️ Form đăng nhập + nhiều phần tử ẩn — bẫy phishing",
  },

  // Domain age
  is_very_new_domain: {
    risk: "🆕 Domain mới tạo dưới 30 ngày — cực kỳ đáng ngờ",
  },
  is_new_domain: { risk: "📅 Domain 30–90 ngày tuổi — tương đối mới" },
  is_young_domain: { risk: "📅 Domain dưới 1 năm tuổi" },
  domain_age_unknown: { risk: "❓ Không tra được thông tin domain" },
  domain_age_risk_score: { risk: "📅 Điểm rủi ro tuổi domain" },
  registration_risk_score: {
    risk: "🚩 Nhiều dấu hiệu đăng ký domain để lừa đảo",
  },
  whois_privacy_protected: {
    risk: "🎭 Đăng ký ẩn danh — chủ đang giấu thân phận",
  },
  whois_registrar_cheap: {
    risk: "🗑️ Dùng nhà đăng ký domain giá rẻ — thường mua hàng loạt",
  },

  // URL structure
  has_ip_in_url: { risk: "🚨 URL dùng địa chỉ IP thay vì tên miền" },
  url_hyphen_count: { risk: "⚠️ Nhiều dấu gạch ngang trong domain" },
  url_digit_ratio: { risk: "⚠️ Tỷ lệ chữ số cao trong domain" },
  url_has_random_subdomain: {
    risk: "🤖 Subdomain ngẫu nhiên — pattern phishing tự động",
  },
  url_length_log: { risk: "📏 URL quá dài — thường dùng để che địa chỉ thật" },
  subdomain_depth: { risk: "⚠️ Subdomain nhiều cấp bất thường" },
  tld_risk: { risk: "🚩 TLD nguy hiểm (.xyz .top .cc .tk ...)" },
  has_at_in_url: { risk: "🚨 Ký tự @ trong URL — thủ thuật phishing cổ điển" },
  has_port: { risk: "⚠️ URL chứa port bất thường" },

  // Free platform
  is_free_platform: { risk: "🗑️ Hosted trên nền tảng miễn phí không uy tín" },
  fp_subdomain_brand: {
    risk: "🎭 Subdomain giả mạo thương hiệu lớn trên host miễn phí",
  },
  fp_subdomain_susp: {
    risk: "🕵️ Subdomain chứa từ đáng ngờ trên host miễn phí",
  },
  fp_subdomain_len: { risk: "⚠️ Subdomain dài bất thường trên host miễn phí" },
  fp_path_brand: { risk: "🎭 Path chứa tên thương hiệu trên host miễn phí" },
  fp_has_login_form: {
    risk: "🚨 Form đăng nhập trên host miễn phí — rất đáng ngờ",
  },
  fp_has_password: { risk: "🚨 Ô nhập mật khẩu trên host miễn phí" },
  fp_brand_in_content: {
    risk: "🎭 Nội dung giả mạo thương hiệu trên host miễn phí",
  },
  fp_risk_score: { risk: "🚩 Điểm rủi ro tổng hợp free-platform" },

  // Content / HTML
  has_login_form: {
    safe: "✅ Không có form đăng nhập",
    risk: "⚠️ Có form đăng nhập (xem thêm các dấu hiệu khác)",
  },
  has_password_field: { risk: "🔑 Có ô nhập mật khẩu" },
  zero_links_but_form: {
    risk: "🚩 Chỉ có form nhập liệu, không có link nào khác",
  },
  minimal_page: { risk: "📋 Trang gần như trống — giống template phishing" },
  is_low_content: { risk: "🤔 Rất ít nội dung — trông giả tạo" },
  no_title_no_meta: { risk: "🤨 Không có tiêu đề hay mô tả trang" },
  has_title: { safe: "✅ Trang có tiêu đề rõ ràng" },
  has_meta_description: {
    safe: "✅ Có meta description — trang được tối ưu đàng hoàng",
  },
  visible_text_ratio: { safe: "✅ Nội dung văn bản phong phú" },
  suspicious_keywords_in_content: {
    risk: "😤 Có từ khóa đáng ngờ trong nội dung trang",
  },
  urgency_keywords_count: {
    risk: "⚡ Từ ngữ tạo gấp gáp: 'khẩn cấp', 'hết hạn'...",
  },
  brand_impersonation_score: { risk: "🎭 Dấu hiệu giả mạo thương hiệu lớn" },
  suspicious_density: { risk: "😤 Mật độ từ tạo áp lực cao" },
  urgency_financial: {
    risk: "⚡💰 Áp lực + từ tài chính — combo lừa đảo kinh điển",
  },

  // JavaScript
  js_entropy: {
    safe: "✅ Mức độ phức tạp JS bình thường",
    risk: "🟡 JS có độ phức tạp cao — có thể bị làm rối mã",
  },
  js_length_log: {
    safe: "✅ JS đủ lớn — thường là website thật có nội dung",
    risk: "⚠️ Lượng JS bất thường",
  },
  js_large_legit_signal: { safe: "✅ JS lớn >30KB — dấu hiệu website hợp lệ" },
  high_script_low_content: { risk: "🕵️ Nhiều code ẩn, ít nội dung hiển thị" },

  // HTTP / Headers
  has_server_header: { safe: "✅ Server header bình thường" },
  security_headers_count: { safe: "🛡️ Trang có các lớp bảo vệ an ninh HTTP" },
  has_redirect: { risk: "🔀 Trang chuyển hướng đến địa chỉ khác" },

  // Resources
  // external_link_ratio và external_resource_ratio: KHÔNG dịch trực tiếp
  // vì giá trị 0.00 thường bị SHAP đánh risk nhưng thực ra vô hại với site nhỏ
  // Để trống để dùng human_label có kèm giá trị từ API
  external_link_ratio: null, // dùng human_label — giá trị quan trọng hơn label
  external_resource_ratio: null, // dùng human_label
  high_ext_resource: { risk: "⚠️ Tải >60% tài nguyên từ domain bên ngoài" },

  favicon_domain_mismatch: {
    risk: "🎭 Icon trang tải từ domain khác — dấu hiệu giả mạo",
  },

  // Free platform extras
  tunnel_abuse: {
    risk: "⚠️ Dùng dịch vụ tunnel — thường dùng cho phishing tạm thời",
  },
  suspicious_free_host: { risk: "🗑️ Hosting miễn phí không uy tín" },
  brand_in_domain: {
    risk: "🎭 Tên miền chứa thương hiệu lớn nhưng không chính thức",
  },
  brand_no_meta: { risk: "🎭 Giả danh thương hiệu nhưng trang cực sơ sài" },
  domain_keyword_risk: {
    risk: "🕵️ Domain chứa từ khóa đáng ngờ: login, secure, verify...",
  },
  login_no_ssl_combo: { risk: "⚠️ Form đăng nhập không bảo mật" },
  form_no_ssl: { risk: "🚨 Form nhập liệu không được mã hóa" },
};

/**
 * Dịch feature sang text thân thiện.
 * Trả về null nếu không có translation (sẽ dùng human_label).
 * Với external_link_ratio/external_resource_ratio: trả null (dùng human_label có giá trị).
 */
function translateFeature(name, direction) {
  const t = XAI_TRANSLATIONS[name];
  if (t === null) return null; // explicitly null = dùng human_label
  if (t === undefined) return null; // không có entry = dùng human_label
  return direction === "phishing" ? t.risk || null : t.safe || null;
}

// ── Tab switching ──────────────────────────────────────────────────────────────
function switchTab(tab) {
  document
    .querySelectorAll(".tab")
    .forEach((t) => t.classList.remove("active"));
  document
    .querySelectorAll(".panel")
    .forEach((p) => p.classList.remove("active"));
  document.getElementById("tab-" + tab).classList.add("active");
  document.getElementById("panel-" + tab).classList.add("active");
  if (tab === "email") {
    checkEmailApiStatus();
    loadEmailHistory();
  }
}

document
  .getElementById("tab-url")
  .addEventListener("click", () => switchTab("url"));
document
  .getElementById("tab-email")
  .addEventListener("click", () => switchTab("email"));

// ── Init ───────────────────────────────────────────────────────────────────────
async function init() {
  const stored = await chrome.storage.local.get(["apiUrl"]);
  if (stored.apiUrl) {
    API_BASE = stored.apiUrl;
    document.getElementById("api-url").value = API_BASE;
  }

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.url) {
    currentPageUrl = tab.url;
    renderUrlBar(tab.url);
  }

  checkApiStatus();
  checkEmailApiStatus();

  const { pendingCheck } = await chrome.storage.local.get(["pendingCheck"]);
  if (pendingCheck) {
    await chrome.storage.local.remove(["pendingCheck"]);
    currentPageUrl = pendingCheck;
    renderUrlBar(pendingCheck);
    checkUrl(pendingCheck);
    return;
  }

  if (currentPageUrl && currentPageUrl.startsWith("http")) {
    checkUrl(currentPageUrl);
  } else {
    document.getElementById("loading-area").style.display = "none";
    const err = document.getElementById("err-box");
    err.textContent =
      "Không check được trang này (chrome:// hoặc trang đặc biệt).";
    err.style.display = "block";
  }
}

function renderUrlBar(url) {
  const el = document.getElementById("cur-url");
  try {
    const u = new URL(url);
    const isHttps = u.protocol === "https:";
    const path =
      u.pathname.length > 18 ? u.pathname.substring(0, 18) + "…" : u.pathname;
    el.innerHTML =
      '<span class="' +
      (isHttps ? "proto-safe" : "proto-risk") +
      '">' +
      u.protocol +
      "//</span>" +
      u.host +
      path;
  } catch {
    el.textContent = url.substring(0, 50);
  }
}

async function checkApiStatus() {
  const dots = [
    document.getElementById("status-dot"),
    document.getElementById("status-dot2"),
  ];
  try {
    const res = await fetch(API_BASE + "/api/v1/health", {
      signal: AbortSignal.timeout(3000),
    });
    const cls = res.ok ? "status-dot online" : "status-dot offline";
    dots.forEach((d) => (d.className = cls));
  } catch {
    dots.forEach((d) => (d.className = "status-dot offline"));
  }
}

async function checkEmailApiStatus() {
  const dot = document.getElementById("email-dot");
  const txt = document.getElementById("email-server-txt");
  try {
    const res = await fetch(EMAIL_API + "/health", {
      signal: AbortSignal.timeout(3000),
    });
    if (res.ok) {
      dot.className = "email-server-dot online";
      txt.textContent = "Server email đang chạy (port 5000) ✓";
    } else throw new Error();
  } catch {
    dot.className = "email-server-dot offline";
    txt.textContent = "Server email offline — chạy api_server_v7.py";
  }
}

async function saveConfig() {
  API_BASE = document.getElementById("api-url").value.trim().replace(/\/$/, "");
  await chrome.storage.local.set({ apiUrl: API_BASE });
  checkApiStatus();
}

// ── URL Check ──────────────────────────────────────────────────────────────────
let stepTimers = [];

function startLoadSteps() {
  const steps = [
    ["ls1", "Kết nối"],
    ["ls2", "Phân tích"],
    ["ls3", "AI suy nghĩ"],
  ];
  steps.forEach(([id, label]) => {
    const el = document.getElementById(id);
    el.className = "lstep";
    el.textContent = "○ " + label;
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
  document.getElementById("auto-badge").style.opacity = "0.5";

  try {
    // ── Bước 1: Kiểm tra blacklist/whitelist trước ─────────────────────────
    try {
      const fr = await fetch(
        API_BASE + "/api/v1/filter/check?url=" + encodeURIComponent(url),
        { signal: AbortSignal.timeout(3000) },
      );
      if (fr.ok) {
        const fd = await fr.json();
        if (fd.result === "BLACKLIST") {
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
        if (fd.result === "WHITELIST") {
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
                summary:
                  "✅ Domain nằm trong whitelist — được xác nhận an toàn",
              },
            },
            url,
          );
          return;
        }
      }
    } catch (_) {
      // filter/check lỗi hoặc timeout — tiếp tục dùng AI predict
    }

    // ── Bước 2: Gọi AI predict với explain:true ────────────────────────────
    const res = await fetch(API_BASE + "/api/v1/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url, explain: true }),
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

// ── Show Result ────────────────────────────────────────────────────────────────
function showResult(data, url) {
  lastResult = { ...data, checkedUrl: url };

  // is_phishing đến TRỰC TIẾP từ API — không suy luận lại từ probability
  const isP = data.is_phishing === true;

  document.getElementById("result-area").style.display = "block";

  const banner = document.getElementById("verdict-banner");
  banner.className = "verdict-banner " + (isP ? "phishing" : "safe");
  document.getElementById("v-icon").textContent = isP ? "🚨" : "✅";
  document.getElementById("v-main").textContent = isP ? "PHISHING" : "AN TOÀN";
  document.getElementById("v-main").className =
    "v-main " + (isP ? "phishing" : "safe");

  // Sub-text: thêm thông tin confidence và score nếu có
  const prob = data.probability;
  const conf = data.confidence || "";
  const classifyThr =
    data.threshold != null && !Number.isNaN(Number(data.threshold))
      ? Number(data.threshold)
      : 0.5;
  let subText = isP
    ? "Đừng nhập thông tin vào trang này!"
    : "Link ổn, không có gì đáng ngờ.";

  // AN TOÀN nhưng xác suất gần ngưỡng API (vd. threshold 0.61): nhắc thận trọng
  if (
    !isP &&
    prob !== undefined &&
    prob >= Math.max(0.35, classifyThr - 0.12) &&
    prob < classifyThr
  ) {
    subText =
      "Xác suất gần ngưỡng AI — chưa đủ để kết luận phishing nhưng vẫn nên thận trọng.";
  }
  document.getElementById("v-sub").textContent = subText;

  // ── XAI mini ──────────────────────────────────────────────────────────────
  const xaiEl = document.getElementById("xai-mini");
  const expl = data.explanation;

  if (expl) {
    // Nếu có summary đặc biệt (blacklist/whitelist), hiện nó
    if (data.source === "blacklist" || data.source === "whitelist") {
      xaiEl.innerHTML =
        '<div class="xai-mini-title">' + (expl.summary || "") + "</div>";
      xaiEl.style.display = "block";
      return;
    }

    // Lấy đúng factor list theo verdict
    // isP=true  → hiện top_risk_factors (lý do bị đánh là phishing)
    // isP=false → hiện top_safe_factors (lý do được coi là an toàn)
    const factors = isP
      ? (expl.top_risk_factors || []).slice(0, 2)
      : (expl.top_safe_factors || []).slice(0, 2);

    const items = factors
      .map((f) => {
        // Thử dịch; nếu null thì dùng human_label (có kèm giá trị)
        const text = translateFeature(f.feature, f.direction) || f.human_label;
        if (!text) return "";
        // Màu theo direction của factor, không phải theo verdict tổng
        const isRiskFactor = f.direction === "phishing";
        return (
          '<div class="xai-item ' +
          (isRiskFactor ? "risk" : "safe") +
          '">' +
          "<span>" +
          (isRiskFactor ? "🔴" : "🟢") +
          "</span>" +
          "<span>" +
          text +
          "</span>" +
          "</div>"
        );
      })
      .filter(Boolean)
      .join("");

    if (items) {
      xaiEl.innerHTML =
        '<div class="xai-mini-title">' +
        (isP ? "🚩 Tại sao sus?" : "✅ Tại sao ổn?") +
        "</div>" +
        items;
      xaiEl.style.display = "block";
    } else {
      xaiEl.style.display = "none";
    }
  } else {
    xaiEl.style.display = "none";
  }
}

// ── Copy result ────────────────────────────────────────────────────────────────
function copyResult() {
  if (!lastResult) return;
  const url = lastResult.checkedUrl || currentPageUrl;
  const text =
    "VAMDC Check:\nURL: " +
    url +
    "\nKết quả: " +
    (lastResult.is_phishing ? "PHISHING 🚨" : "AN TOÀN ✅");
  navigator.clipboard.writeText(text).then(() => {
    const btn = document.getElementById("act-copy");
    btn.textContent = "✓ Đã copy!";
    setTimeout(() => (btn.textContent = "📋 Copy"), 2000);
  });
}

// ── Email History ──────────────────────────────────────────────────────────────
const HIST_COLORS = { low: "#22c55e", medium: "#f59e0b", high: "#ef4444" };
const HIST_BG = { low: "#052e16", medium: "#1c1a08", high: "#1f0909" };
const HIST_TEXT = { low: "#4ade80", medium: "#fbbf24", high: "#f87171" };

function loadEmailHistory() {
  chrome.storage.local.get({ emailHistory: [] }, ({ emailHistory }) => {
    const el = document.getElementById("email-hist-list");
    if (!emailHistory.length) {
      el.innerHTML =
        '<div class="empty-history">Chưa có email nào được quét</div>';
      return;
    }
    el.innerHTML = emailHistory
      .map(
        (h) => `
      <div class="hist-item">
        <div class="hist-dot" style="background:${HIST_COLORS[h.risk_level] || "#888"}"></div>
        <span class="hist-subj">${h.subject}</span>
        <span class="hist-badge" style="background:${HIST_BG[h.risk_level]};color:${HIST_TEXT[h.risk_level]}">${h.label_vi}</span>
        <span class="hist-time">${h.time}</span>
      </div>`,
      )
      .join("");
  });
}

document.getElementById("email-clear").addEventListener("click", () => {
  chrome.storage.local.set({ emailHistory: [] }, loadEmailHistory);
});

// ── Events ─────────────────────────────────────────────────────────────────────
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
  if (e.key !== "Enter") return;
  let url = e.target.value.trim();
  if (!url) return;
  if (!url.startsWith("http")) url = "https://" + url;
  currentPageUrl = url;
  renderUrlBar(url);
  checkUrl(url);
});

document.getElementById("api-url").addEventListener("blur", saveConfig);

setInterval(checkApiStatus, 8000);
init();
