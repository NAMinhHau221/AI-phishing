const API = "http://localhost:8000/api/v1";

// ── THEME ──────────────────────────────────────────────────────
const tbtn = document.getElementById("theme-btn");
let dark = localStorage.getItem("theme") !== "light";
document.documentElement.dataset.theme = dark ? "dark" : "light";
tbtn.textContent = dark ? "🌙" : "☀️";
tbtn.onclick = () => {
  dark = !dark;
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  tbtn.textContent = dark ? "🌙" : "☀️";
  localStorage.setItem("theme", dark ? "dark" : "light");
};

// ── PAGE NAV ───────────────────────────────────────────────────
function showPage(n) {
  document
    .querySelectorAll(".page")
    .forEach((p) => p.classList.remove("active"));
  document
    .querySelectorAll(".nav-link")
    .forEach((l) => l.classList.remove("active"));
  document.getElementById("page-" + n).classList.add("active");
  const navEl = document.getElementById("nav-" + n);
  if (navEl) navEl.classList.add("active");
  if (n === "feed" && !feedLoaded) loadFeed();
  if (n === "filter") loadFilterData();
  if (n === "stats") loadStats();
}

// ── TABS ───────────────────────────────────────────────────────
function switchTab(n, btn) {
  document
    .querySelectorAll(".tpane")
    .forEach((p) => p.classList.remove("active"));
  document
    .querySelectorAll(".rtab")
    .forEach((t) => t.classList.remove("active"));
  document.getElementById("tab-" + n).classList.add("active");
  btn.classList.add("active");
  if (n === "preview" && currentUrl) {
    loadScreenshot(currentUrl);
  }
}

// ── SCREENSHOT PREVIEW ─────────────────────────────────────────
function loadScreenshot(url) {
  const frame = document.querySelector("#tab-preview .prev-frame");
  if (!frame) return;

  frame.innerHTML = `
    <div style="display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%;gap:12px;color:var(--text2);font-size:13px">
      <div class="spin" style="width:28px;height:28px;border-width:3px"></div>
      <div>Đang chụp ảnh màn hình...</div>
    </div>`;

  fetch(`${API}/screenshot?url=${encodeURIComponent(url)}`)
    .then((r) => r.json())
    .then((data) => {
      if (!data.ok || !data.image) throw new Error("no image");
      frame.innerHTML = "";
      const img = document.createElement("img");
      img.src = data.image;
      img.style.cssText =
        "width:100%;height:100%;object-fit:cover;object-position:top;border-radius:8px;display:block;cursor:zoom-in;";
      img.title = "Click để mở trang gốc";
      img.onclick = () => window.open(url, "_blank", "noopener,noreferrer");
      frame.appendChild(img);
    })
    .catch(() => {
      frame.innerHTML = `
        <div style="display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%;gap:8px;color:var(--text3);font-size:13px;text-align:center;padding:24px">
          <div style="font-size:32px">📷</div>
          <div style="color:var(--text2);font-weight:600">Không chụp được ảnh màn hình</div>
          <div>Trang có thể đã offline hoặc từ chối kết nối</div>
          <a href="${url}" target="_blank" rel="noopener noreferrer"
            style="margin-top:12px;padding:8px 18px;background:var(--acc);color:#fff;border-radius:8px;text-decoration:none;font-size:13px">
            Mở trang trong tab mới ↗
          </a>
        </div>`;
    });
}

// ── LOAD STEPS ─────────────────────────────────────────────────
let sT = [],
  currentUrl = "";
function startSteps() {
  const ids = ["ls1", "ls2", "ls3", "ls4"];
  ids.forEach((id) => (document.getElementById(id).className = "load-step"));
  const L = [
    "⟳ Đang kết nối trang web...",
    "⟳ Phân tích nội dung trang...",
    "⟳ AI đang suy nghĩ...",
    "⟳ Tổng hợp kết quả...",
  ];
  [0, 700, 1500, 2200].forEach((d, i) => {
    sT.push(
      setTimeout(() => {
        if (i > 0) {
          const p = document.getElementById(ids[i - 1]);
          p.className = "load-step done";
          p.innerHTML = "✓ " + p.innerHTML.slice(2);
        }
        const e = document.getElementById(ids[i]);
        e.className = "load-step active";
        e.innerHTML = L[i];
      }, d),
    );
  });
}
function stopSteps() {
  sT.forEach(clearTimeout);
  sT = [];
}

// ── CHECK ──────────────────────────────────────────────────────
// FIX: Không gọi /filter/check riêng nữa.
// API /predict đã tích hợp filter fast-path bên trong.
// Nhận biết qua data.source === "filter_cache"

async function doCheck(rawUrl, forceRecheck = false) {
  const eb = document.getElementById("err-box"),
    ld = document.getElementById("loading"),
    ra = document.getElementById("result-area"),
    btn = document.getElementById("btn-check");
  eb.classList.remove("show");
  ra.classList.remove("show");

  let url = rawUrl.trim();
  if (!url) {
    eb.textContent = "Bạn chưa nhập URL nè 👀";
    eb.classList.add("show");
    return;
  }
  if (!url.startsWith("http")) url = "https://" + url;
  try {
    new URL(url);
  } catch {
    eb.textContent = "URL này trông không hợp lệ lắm 🤔";
    eb.classList.add("show");
    return;
  }

  currentUrl = url;
  btn.disabled = true;
  btn.innerHTML =
    '<div class="spin" style="width:16px;height:16px;border-width:2px"></div>';

  ld.classList.add("show");
  startSteps();

  try {
    const res = await fetch(API + "/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, explain: true, force_recheck: forceRecheck }),
    });
    stopSteps();
    ld.classList.remove("show");

    if (!res.ok) {
      const e = await res.json().catch(() => ({}));
      throw new Error(e.detail || "Lỗi server " + res.status);
    }

    const data = await res.json();

    // Filter cache fast-path — hiển thị alert đặc biệt nếu là blacklist
    if (data.source === "filter_cache" && data.filter_result === "BLACKLIST") {
      btn.disabled = false;
      btn.innerHTML = "Check ngay →";
      showBlacklistAlert(url, data.filter_reason, data);
      return;
    }

    renderResult(data, url);
  } catch (e) {
    stopSteps();
    ld.classList.remove("show");
    let m = e.message;
    if (m.includes("fetch") || m.includes("Failed"))
      m = "Không kết nối được API. Chạy: python start_api.py";
    eb.textContent = m;
    eb.classList.add("show");
  } finally {
    btn.disabled = false;
    btn.innerHTML = "Check ngay →";
  }
}

// ── BLACKLIST ALERT ────────────────────────────────────────────
function showBlacklistAlert(url, reason, data) {
  const ra = document.getElementById("result-area");
  const gsbHtml = buildGsbBadge(data?.google_safe_browsing);
  ra.innerHTML = `
    <div class="bl-alert">
      <div class="bl-icon">⛔</div>
      <div class="bl-title">LINK NÀY CỰC KỲ NGUY HIỂM!</div>
      <div class="bl-sub">Link này đã bị đánh dấu là lừa đảo trong danh sách đen</div>
      <div class="bl-url">${url}</div>
      <div class="bl-reason">${reason || "Domain bị chặn"}</div>
      ${gsbHtml}
      <div class="bl-actions">
        <button class="bl-btn-ok" onclick="closeBlacklistAlert()">Hiểu rồi, thoát thôi</button>
        <button class="bl-btn-check" onclick="forceAICheck('${url.replace(/'/g, "\\'")}')">Vẫn muốn AI check thêm</button>
      </div>
    </div>`;
  ra.classList.add("show");
  setTimeout(
    () => ra.scrollIntoView({ behavior: "smooth", block: "start" }),
    100,
  );
}

function closeBlacklistAlert() {
  const ra = document.getElementById("result-area");
  ra.classList.remove("show");
  document.getElementById("url-input").value = "";
}

// FIX: forceAICheck dùng force_recheck=true qua doCheck()
async function forceAICheck(url) {
  document.getElementById("url-input").value = url;
  restoreResultCard();
  await doCheck(url, true);
}

function restoreResultCard() {
  const ra = document.getElementById("result-area");
  ra.innerHTML = `<div class="result-card">
    <div class="vbanner">
      <div class="vleft"><div class="vicon" id="ri"></div><div><div class="vmain" id="vm"></div><div class="vdesc" id="vd"></div></div></div>
      <div class="vright"><span class="cpill" id="cp"></span></div>
    </div>
    <div class="url-bar"><span class="url-proto" id="up"></span><span class="url-rest" id="ur"></span></div>
    <div id="gsb-banner" style="display:none"></div>
    <div class="rtabs">
      <button class="rtab active" onclick="switchTab('overview',this)">Tổng quan</button>
      <button class="rtab" onclick="switchTab('xai',this)">Tại sao vậy? 🤖</button>
      <button class="rtab" onclick="switchTab('preview',this)">Xem trước</button>
    </div>
    <div class="tpane active" id="tab-overview">
      <div class="verdict-big" id="verdict-big"></div>
      <div class="model-grid">
        <div class="model-card"><div class="model-icon">🌲</div><div class="model-name">XGBoost</div><div class="model-verdict" id="mv-x">—</div></div>
        <div class="model-card"><div class="model-icon">🧠</div><div class="model-name">Deep Learning</div><div class="model-verdict" id="mv-m">—</div></div>
        <div class="model-card model-main"><div class="model-icon">⚡</div><div class="model-name">Kết quả cuối</div><div class="model-verdict" id="mv-e">—</div></div>
      </div>
      <div class="feature-strip" id="feature-strip"></div>
      <div id="filter-cache-note" style="display:none" class="filter-cache-note"></div>
    </div>
    <div class="tpane" id="tab-xai">
      <div class="xai-headline" id="xai-headline">🤖 Đang tải...</div>
      <div id="xai-risk-section" style="display:none"><div class="xai-section-title danger-title">🚩 Những thứ trông sus lắm</div><div id="xai-rlist" class="xai-list"></div></div>
      <div id="xai-safe-section" style="display:none"><div class="xai-section-title safe-title">✅ Những thứ trông ổn áp</div><div id="xai-slist" class="xai-list"></div></div>
      <div class="xai-empty" id="xai-empty" style="display:none">Không có đủ thông tin để giải thích chi tiết.</div>
      <div class="xai-disclaimer">💡 AI phân tích dựa trên hành vi thực của trang web, không chỉ nhìn vào tên miền.</div>
    </div>
    <div class="tpane" id="tab-preview">
      <div class="prev-warn" id="prev-warn">⚠️ Trang này có thể là lừa đảo — chỉ xem thôi nhé</div>
      <div class="prev-frame"></div>
      <div class="prev-note">ℹ️ Ảnh chụp màn hình trang web. Click ảnh để mở trang gốc.</div>
    </div>
  </div>`;
}

// ── GOOGLE SAFE BROWSING BADGE ─────────────────────────────────
function buildGsbBadge(gsb) {
  if (!gsb || !gsb.checked) return "";
  if (!gsb.is_dangerous) {
    return `<div class="gsb-badge gsb-ok">🔵 Google Safe Browsing: Không có cảnh báo</div>`;
  }
  const threats = (gsb.threats || []).map((t) => t.label).join(", ");
  return `<div class="gsb-badge gsb-danger">
    🔴 <strong>Google cảnh báo trang này!</strong><br>
    <span>${threats || gsb.warning_message || "Nguy hiểm"}</span><br>
    <small>Chrome sẽ hiện màn hình đỏ khi truy cập trang này</small>
  </div>`;
}

// ── VERDICT helpers ────────────────────────────────────────────
function verdictLabel(isPhishing) {
  return isPhishing ? "PHISHING" : "AN TOÀN";
}

// ── GEN Z XAI TRANSLATION ──────────────────────────────────────
const XAI_TRANSLATIONS = {
  has_ssl: {
    safe: "Trang này dùng HTTPS nên data của bạn được mã hóa 🔒",
    risk: "Không có HTTPS — thông tin bạn nhập bị lộ hết 😱",
  },
  login_no_ssl: {
    risk: "Có form đăng nhập nhưng không có bảo mật — nhập pass vào là lộ ngay 🔓",
  },
  form_no_ssl: {
    risk: "Có form nhập liệu nhưng không được mã hóa — nguy hiểm nếu bạn điền gì vào 🚨",
  },
  password_no_ssl: {
    risk: "Form nhập mật khẩu mà không có HTTPS — recipe cướp tài khoản classic 💀",
  },
  security_headers_count: {
    safe: "Trang có cài thêm các lớp bảo vệ an ninh 🛡️",
    risk: "Gần như không có biện pháp bảo mật nào 🤕",
  },
  no_server_no_ssl: {
    risk: "Trang web ẩn danh + không có mã hóa = red flag cực lớn 🚩",
  },
  has_login_form: {
    risk: "Có form đăng nhập — check kỹ xem có phải trang thật không nhé 👀",
  },
  has_password_field: {
    risk: "Yêu cầu nhập mật khẩu — hãy chắc chắn đây là trang thật trước khi nhập gì nhé",
  },
  high_script_low_content: {
    risk: "Trang chạy nhiều code ẩn nhưng nội dung hiển thị rất ít — dấu hiệu đáng ngờ 🕵️",
  },
  minimal_page: {
    risk: "Trang quá đơn giản, trống rỗng — giống template phishing kinh điển 📋",
  },
  is_low_content: {
    risk: "Trang gần như không có nội dung gì — trông rất fake 🤔",
  },
  zero_links_but_form: {
    risk: "Chỉ có form nhập liệu, không có link nào khác — web thật thì không như vậy 🚩",
  },
  brand_impersonation_score: {
    risk: "Trang này đang cố giả mạo thương hiệu nổi tiếng 🎭",
    safe: "Không phát hiện dấu hiệu giả mạo thương hiệu ✓",
  },
  tld_risk_score: {
    risk: "Đuôi tên miền (.tk, .xyz, .top...) rất phổ biến trong lừa đảo 🚩",
  },
  has_ip_in_url: {
    risk: "URL dùng địa chỉ IP thay vì tên miền — không có trang thật nào làm vậy 🚨",
  },
  is_very_new_domain: {
    risk: "Tên miền mới tạo chưa đến 1 tháng — lừa đảo thường dùng domain mới để tránh bị block 🆕",
  },
  is_new_domain: { risk: "Domain khá mới (dưới 3 tháng) — vẫn đáng chú ý 📅" },
  domain_age_unknown: {
    risk: "Không tìm được thông tin về tuổi domain — thường do cố tình ẩn 🕵️",
  },
  js_to_content_ratio: {
    risk: "Tỉ lệ code ẩn quá cao so với nội dung hiển thị — có gì đó đang chạy bí mật 🤫",
  },
  login_hidden_combo: {
    risk: "Form đăng nhập kết hợp nhiều element ẩn — thiết kế để đánh cắp dữ liệu 💀",
  },
  suspicious_density: {
    risk: "Trang chứa nhiều từ như 'cấp bách', 'xác minh', 'khóa tài khoản'... đây là chiêu tạo áp lực 😤",
  },
  has_meta_description: {
    safe: "Trang có đầy đủ thông tin SEO — dấu hiệu của trang chuyên nghiệp ✓",
    risk: "Thiếu thông tin mô tả trang — web thật thường không bỏ qua điều này",
  },
  has_redirect: {
    risk: "Trang có chuyển hướng — đang dẫn bạn đi đâu đó khác 🔀",
    safe: "Không phát hiện redirect đáng ngờ ✓",
  },
  security_composite: { safe: "Trang có nhiều lớp bảo mật tốt 🛡️" },
};

function humanizeFeatureName(featureName) {
  if (!featureName) return "";
  return featureName
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function translateFeature(featureName, direction, humanLabel, value) {
  const trans = XAI_TRANSLATIONS[featureName];
  if (trans) {
    const msg = direction === "phishing" ? trans.risk : trans.safe;
    if (msg) return msg;
  }
  if (humanLabel) return humanLabel;
  const pretty = humanizeFeatureName(featureName);
  if (!pretty) return null;
  if (value !== undefined && value !== null && value !== "") {
    return `${pretty}: ${value}`;
  }
  return pretty;
}

// ── RENDER RESULT ──────────────────────────────────────────────
function renderResult(data, url) {
  if (!document.getElementById("ri")) restoreResultCard();
  const isP = data.is_phishing,
    prob = data.probability;

  // Icon + verdict
  document.getElementById("ri").className = "vicon " + (isP ? "vi-p" : "vi-s");
  document.getElementById("ri").textContent = isP ? "⚠" : "✓";
  document.getElementById("vm").className = "vmain " + (isP ? "vt-p" : "vt-s");
  document.getElementById("vm").textContent = isP ? "PHISHING" : "AN TOÀN";
  document.getElementById("vd").textContent = isP
    ? "Link này có dấu hiệu lừa đảo — đừng nhập thông tin vào nhé! 🚨"
    : "Link này trông ổn áp, có vẻ an toàn 👌";

  // Confidence pill
  const cp = document.getElementById("cp");
  const conf = (data.confidence || "").replace("_", " ");
  cp.className =
    "cpill " + (isP && prob >= 0.8 ? "cp-p" : !isP ? "cp-s" : "cp-w");
  const confMap = {
    "RAT CAO": "Chắc chắn",
    "RẤT CAO": "Chắc chắn",
    CAO: "Khá chắc",
    "TRUNG BÌNH": "Có thể",
    THẤP: "Không chắc",
  };
  cp.textContent = confMap[conf] || conf;

  // URL bar
  try {
    const u = new URL(url);
    document.getElementById("up").textContent = u.protocol + "//";
    document.getElementById("ur").textContent = u.host + u.pathname + u.search;
  } catch {
    document.getElementById("up").textContent = "";
    document.getElementById("ur").textContent = url;
  }

  // Google Safe Browsing banner
  const gsbBanner = document.getElementById("gsb-banner");
  if (gsbBanner) {
    const gsbHtml = buildGsbBadge(data.google_safe_browsing);
    if (gsbHtml) {
      gsbBanner.innerHTML = gsbHtml;
      gsbBanner.style.display = "block";
    }
    // Google override warning
    if (data.google_override) {
      gsbBanner.innerHTML += `<div class="gsb-override">⚠️ <strong>Lưu ý:</strong> AI cho là an toàn nhưng Google đang chặn trang này. Khuyến nghị <strong>KHÔNG truy cập</strong>.</div>`;
      gsbBanner.style.display = "block";
    }
  }

  // Filter cache note
  const cacheNote = document.getElementById("filter-cache-note");
  if (cacheNote) {
    if (data.source === "filter_cache") {
      cacheNote.style.display = "block";
      cacheNote.innerHTML = `📋 Kết quả từ danh sách cached — <a href="#" onclick="forceAICheck('${url.replace(/'/g, "\\'")}');return false" style="color:var(--acc)">Check lại bằng AI</a>`;
    } else {
      cacheNote.style.display = "none";
    }
  }

  // Verdict big card
  const vbig = document.getElementById("verdict-big");
  if (vbig) {
    vbig.className = "verdict-big " + (isP ? "vb-phishing" : "vb-safe");
    vbig.innerHTML = isP
      ? `<div class="vb-emoji">🚨</div><div class="vb-text">PHISHING<br><small>Đừng tin link này!</small></div>`
      : `<div class="vb-emoji">✅</div><div class="vb-text">AN TOÀN<br><small>Link này trông ổn</small></div>`;
  }

  // Model cards — PHẢI dùng cùng ngưỡng với API (`data.threshold`), không hardcode 0.5
  const classifyThr =
    data.threshold != null && !Number.isNaN(Number(data.threshold))
      ? Number(data.threshold)
      : 0.5;
  const bd = data.model_breakdown || {};
  const models = {
    "mv-x": bd.xgboost ?? prob,
    "mv-m": bd.mlp_deep_learning ?? prob,
    "mv-e": bd.ensemble ?? prob,
  };
  Object.entries(models).forEach(([id, p]) => {
    const el = document.getElementById(id);
    if (!el) return;
    // Nếu filter_cache → hiển thị nguồn thay vì model breakdown
    if (data.source === "filter_cache" && id === "mv-e") {
      el.textContent = isP ? "BLACKLIST" : "WHITELIST";
    } else {
      el.textContent = p >= classifyThr ? "PHISHING" : "AN TOÀN";
    }
    el.className =
      "model-verdict " + (p >= classifyThr ? "mv-danger" : "mv-safe");
  });

  // Feature strip
  const fs = document.getElementById("feature-strip");
  if (fs && data.feature_highlights) {
    const fh = data.feature_highlights;
    const chips = [];
    if (fh.has_ssl !== null && fh.has_ssl !== undefined)
      chips.push({
        label: fh.has_ssl ? "🔒 HTTPS" : "🔓 Không HTTPS",
        ok: fh.has_ssl,
      });
    if (fh.has_login_form)
      chips.push({ label: "📝 Có form đăng nhập", ok: false });
    if (fh.security_headers > 0)
      chips.push({
        label: `🛡️ ${fh.security_headers} security header`,
        ok: true,
      });
    if (fh.login_no_ssl > 0)
      chips.push({ label: "⚠️ Login không HTTPS", ok: false });
    fs.innerHTML = chips
      .map(
        (c) =>
          `<span class="fchip ${c.ok ? "fchip-ok" : "fchip-risk"}">${c.label}</span>`,
      )
      .join("");
  }

  // Reset preview frame
  const prevFrame = document.querySelector("#tab-preview .prev-frame");
  if (prevFrame) prevFrame.innerHTML = "";

  // XAI
  renderXAI(data.explanation, isP, data.feature_highlights);

  // Preview warn
  document.getElementById("prev-warn").className =
    "prev-warn" + (isP ? " show" : "");

  // Reset tabs
  document
    .querySelectorAll(".tpane")
    .forEach((p) => p.classList.remove("active"));
  document
    .querySelectorAll(".rtab")
    .forEach((t) => t.classList.remove("active"));
  document.getElementById("tab-overview").classList.add("active");
  document.querySelector(".rtab").classList.add("active");

  const ra = document.getElementById("result-area");
  ra.classList.add("show");
  setTimeout(
    () => ra.scrollIntoView({ behavior: "smooth", block: "start" }),
    100,
  );
}

// ── GEN Z XAI RENDER ──────────────────────────────────────────
function renderXAI(expl, isP, featureHighlights = {}) {
  const headline = document.getElementById("xai-headline");
  const riskSec = document.getElementById("xai-risk-section");
  const safeSec = document.getElementById("xai-safe-section");
  const emp = document.getElementById("xai-empty");
  const rl = document.getElementById("xai-rlist");
  const sl = document.getElementById("xai-slist");

  if (!expl || expl.method === "filter") {
    headline.textContent = expl?.summary || "Kết quả từ danh sách cached.";
    if (riskSec) riskSec.style.display = safeSec.style.display = "none";
    if (emp) emp.style.display = "block";
    return;
  }

  if (emp) emp.style.display = "none";
  const sum = expl.summary || "";
  if (isP) {
    headline.innerHTML = `🚨 <strong>AI phát hiện link này đang cố trick bạn!</strong> ${sum ? "<br><span>" + cleanSummary(sum) + "</span>" : ""}`;
  } else {
    headline.innerHTML = `✅ <strong>Link này trông ổn áp, không có gì đáng ngờ lắm.</strong> ${sum ? "<br><span>" + cleanSummary(sum) + "</span>" : ""}`;
  }

  function cleanSummary(s) {
    return s
      .replace(
        /\b(SHAP|feature|XGBoost|MLP|ensemble|score|ratio|density|entropy)\b/gi,
        "",
      )
      .replace(/\s+/g, " ")
      .trim();
  }

  function normalizeFactors(factors, fallbackDirection) {
    if (Array.isArray(factors) && factors.length) return factors;
    return [];
  }

  function buildFallbackFactorsFromHighlights(fh) {
    const risk = [];
    const safe = [];
    if (!fh || typeof fh !== "object") return { risk, safe };

    if (fh.has_ssl === false)
      risk.push({ feature: "has_ssl", direction: "phishing", value: "Không" });
    if (fh.has_ssl === true)
      safe.push({ feature: "has_ssl", direction: "safe", value: "Có" });
    if (fh.has_login_form)
      risk.push({
        feature: "has_login_form",
        direction: "phishing",
        value: "Có",
      });
    if ((fh.security_headers || 0) > 0) {
      safe.push({
        feature: "security_headers_count",
        direction: "safe",
        value: fh.security_headers,
      });
    } else {
      risk.push({
        feature: "security_headers_count",
        direction: "phishing",
        value: 0,
      });
    }
    if ((fh.login_no_ssl || 0) > 0) {
      risk.push({
        feature: "login_no_ssl",
        direction: "phishing",
        value: "Có",
      });
    }
    if ((fh.suspicious_density || 0) > 0) {
      risk.push({
        feature: "suspicious_density",
        direction: "phishing",
        value: Number(fh.suspicious_density).toFixed(2),
      });
    }
    return { risk, safe };
  }

  function renderFactorList(factors, dir, container) {
    container.innerHTML = "";
    if (!factors || !factors.length) return false;
    let rendered = 0;
    factors.slice(0, 6).forEach((f) => {
      const translated = translateFeature(
        f.feature,
        f.direction,
        f.human_label,
        f.value,
      );
      if (!translated) return;
      const d = document.createElement("div");
      d.className =
        "xai-item " + (dir === "risk" ? "xai-item-risk" : "xai-item-safe");
      d.innerHTML = `<div class="xai-item-icon">${dir === "risk" ? "🔴" : "🟢"}</div><div class="xai-item-text">${translated}</div>`;
      container.appendChild(d);
      rendered++;
    });
    return rendered > 0;
  }

  let riskFactors = normalizeFactors(expl.top_risk_factors, "phishing");
  let safeFactors = normalizeFactors(expl.top_safe_factors, "safe");
  if (!riskFactors.length && !safeFactors.length) {
    const fb = buildFallbackFactorsFromHighlights(featureHighlights);
    riskFactors = fb.risk;
    safeFactors = fb.safe;
  }

  const hR = renderFactorList(riskFactors, "risk", rl);
  const hS = renderFactorList(safeFactors, "safe", sl);
  riskSec.style.display = hR ? "block" : "none";
  safeSec.style.display = hS ? "block" : "none";
  if (!hR && !hS && emp) emp.style.display = "block";
}

// ── EVENTS ─────────────────────────────────────────────────────
document.getElementById("btn-check").onclick = () =>
  doCheck(document.getElementById("url-input").value);
document.getElementById("url-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") doCheck(e.target.value);
});
document.getElementById("url-input").addEventListener("focus", async () => {
  if (document.getElementById("url-input").value) return;
  try {
    const t = await navigator.clipboard.readText();
    if (t.startsWith("http") && t.length < 500)
      document.getElementById("url-input").value = t;
  } catch {}
});

// ── STATS ──────────────────────────────────────────────────────
async function loadStats() {
  try {
    const [statsRes, modelRes] = await Promise.all([
      fetch(`${API}/stats`, { signal: AbortSignal.timeout(5000) }),
      fetch(`${API}/model/info`, { signal: AbortSignal.timeout(5000) }),
    ]);
    if (statsRes.ok) {
      const s = await statsRes.json();
      document.getElementById("st-wl").textContent =
        s.filter?.whitelist_domains ?? "—";
      document.getElementById("st-bl").textContent =
        s.filter?.blacklist_domains ?? "—";
      document.getElementById("st-feed").textContent = s.feed?.total ?? "—";
      // Google Safe Browsing status
      const gsbEl = document.getElementById("st-gsb");
      if (gsbEl)
        gsbEl.textContent = s.integrations?.google_safe_browsing
          ? "✅ Bật"
          : "⚠️ Chưa cấu hình";
    }
    if (modelRes.ok) {
      const m = await modelRes.json();
      document.getElementById("st-fc").textContent = m.feature_count ?? "—";
      document.getElementById("st-shap").textContent = m.shap_enabled
        ? "✅ Bật"
        : "⚠️ Tắt";
      document.getElementById("st-thr").textContent = m.threshold ?? "—";
    }
  } catch {}
}

// ── FEED ───────────────────────────────────────────────────────
let feedData = [],
  feedFilter = "all",
  feedLoaded = false;
let dailyData = null,
  dailyTab = "phishing",
  dailyLoaded = false,
  dailyLoading = false;

function timeAgo(m) {
  if (m === null || m === undefined) return "—";
  if (m < 60) return m + "p trước";
  if (m < 1440) return Math.round(m / 60) + "h trước";
  return Math.round(m / 1440) + "d trước";
}

function renderFeed() {
  const tb = document.getElementById("ftbody"),
    tbl = document.getElementById("ftable"),
    emp = document.getElementById("feed-empty2");
  const rows =
    feedFilter === "all"
      ? feedData
      : feedData.filter((r) => r.source === feedFilter);
  if (!rows.length) {
    tbl.style.display = "none";
    emp.style.display = "block";
    return;
  }
  emp.style.display = "none";
  tbl.style.display = "table";
  tb.innerHTML = "";
  const srcCls = {
    openphish: "src-op",
    phishtank: "src-pt",
    urlhaus: "src-uh",
    phishstats: "src-ps",
  };
  rows.slice(0, 300).forEach((r, i) => {
    const score = r.score || 0;
    const sc = score >= 9 ? "sh" : score >= 8 ? "sm" : "sl";
    const urlSafe = (r.url || "").replace(/'/g, "\\'");
    const tr = document.createElement("tr");
    tr.innerHTML = `<td style="color:var(--text3);font-size:12px">${i + 1}</td>
    <td><a class="furl" href="#" onclick="fillCheck('${urlSafe}');return false" title="${r.url || ""}">${r.url || ""}</a></td>
    <td><span class="fsrc ${srcCls[r.source] || ""}">${r.source || ""}</span></td>
    <td><span class="fscore ${sc}">${score.toFixed(1)}</span></td>
    <td class="ftime">${timeAgo(r.mins_ago)}</td>
    <td><button class="btn-cf" onclick="fillCheck('${urlSafe}')">Check →</button></td>`;
    tb.appendChild(tr);
  });
}

// ── DAILY FEED ─────────────────────────────────────────────────
async function loadFeed() {
  feedLoaded = true;
  const btn = document.getElementById("ref-btn");
  const ld = document.getElementById("feed-load");
  if (ld) ld.style.display = "none"; // ẩn spinner cũ ngay
  if (btn) {
    btn.classList.add("loading");
    btn.disabled = true;
  }

  // Reset boxes to loading state
  const pbox = document.getElementById("daily-phishing-box");
  const lbox = document.getElementById("daily-legit-box");
  if (pbox)
    pbox.innerHTML = `<div class="daily-loading"><div class="daily-loading-inner"><div class="spin" style="margin:0 auto 8px"></div><div style="color:var(--text2);font-size:13px">Đang tải...</div></div></div>`;
  if (lbox)
    lbox.innerHTML = `<div class="daily-loading"><div class="daily-loading-inner"><div class="spin" style="margin:0 auto 8px"></div><div style="color:var(--text2);font-size:13px">Đang tải...</div></div></div>`;

  try {
    const res = await fetch(`${API}/public/daily`, {
      signal: AbortSignal.timeout(60000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    dailyData = await res.json();
    dailyLoaded = true;

    // Update header stats
    const phishCount = dailyData.phishing?.count || 0;
    const legitCount = dailyData.legit?.count || 0;
    const dateVal = dailyData.date || new Date().toISOString().slice(0, 10);
    const el = document.getElementById("fs-tot");
    if (el) el.textContent = phishCount;
    const el2 = document.getElementById("fs-new");
    if (el2) el2.textContent = legitCount;
    const el3 = document.getElementById("fs-upd");
    if (el3) el3.textContent = dateVal;

    renderDailyPhishing();
    renderDailyLegit();
  } catch (e) {
    console.warn("Daily feed error:", e.message);
    const errHtml = `<div class="daily-error">
      <div>⚠️ Không tải được feed</div>
      <div style="font-size:12px;color:var(--text3);margin-top:4px">${e.message}</div>
      <button class="ref-btn" onclick="feedLoaded=false;loadFeed()" style="margin:12px auto 0;display:block">↻ Thử lại</button>
    </div>`;
    if (pbox) pbox.innerHTML = errHtml;
    if (lbox)
      lbox.innerHTML = `<div class="daily-error">⚠️ Không tải được</div>`;
  } finally {
    if (btn) {
      btn.classList.remove("loading");
      btn.disabled = false;
    }
  }
}

function renderDailyPhishing() {
  const box = document.getElementById("daily-phishing-box");
  if (!box || !dailyData) return;
  const items = dailyData.phishing?.items || [];
  const dateVal = dailyData.date || "";

  const el = document.getElementById("daily-phishing-date");
  if (el) el.textContent = `📅 ${dateVal}`;
  const cnt = document.getElementById("daily-phishing-count");
  if (cnt) cnt.textContent = items.length;

  if (!items.length) {
    box.innerHTML =
      '<div class="daily-empty">Không có dữ liệu phishing hôm nay</div>';
    return;
  }
  box.innerHTML = `<div class="daily-list">${items
    .map((item, i) => {
      const urlSafe = (item.url || "").replace(/'/g, "\\'");
      const urlDisplay =
        (item.url || "").length > 55
          ? (item.url || "").slice(0, 52) + "…"
          : item.url || "";
      const prob = item.probability
        ? `<span class="daily-prob">${(item.probability * 100).toFixed(0)}%</span>`
        : "";
      const verified = item.verified_by_model
        ? '<span class="daily-verified">✓ AI</span>'
        : "";
      const srcBadge = item.source
        ? `<span class="daily-src">${item.source.replace("raw_unverified", "raw")}</span>`
        : "";
      return `<div class="daily-item">
      <span class="daily-num">${i + 1}</span>
      <a class="furl daily-url" href="#" onclick="fillCheck('${urlSafe}');return false" title="${item.url || ""}">${urlDisplay}</a>
      <span class="daily-badges">${verified}${prob}${srcBadge}</span>
    </div>`;
    })
    .join("")}</div>`;
}

function renderDailyLegit() {
  const box = document.getElementById("daily-legit-box");
  if (!box || !dailyData) return;
  // Hiển thị tối đa 20 URL an toàn
  const items = (dailyData.legit?.items || []).slice(0, 20);
  const dateVal = dailyData.date || "";

  const el = document.getElementById("daily-legit-date");
  if (el) el.textContent = `📅 ${dateVal}`;
  const cnt = document.getElementById("daily-legit-count");
  if (cnt) cnt.textContent = items.length;

  if (!items.length) {
    box.innerHTML =
      '<div class="daily-empty">Không có dữ liệu an toàn hôm nay</div>';
    return;
  }
  box.innerHTML = `<div class="daily-list">${items
    .map((item, i) => {
      const urlSafe = (item.url || "").replace(/'/g, "\\'");
      const urlDisplay =
        (item.url || "").length > 55
          ? (item.url || "").slice(0, 52) + "…"
          : item.url || "";
      const srcBadge = item.source
        ? `<span class="daily-src">${item.source.replace("tranco_majestic_umbrella", "tranco")}</span>`
        : "";
      return `<div class="daily-item daily-item-legit">
      <span class="daily-num">${i + 1}</span>
      <a class="furl daily-url" href="#" onclick="fillCheck('${urlSafe}');return false" title="${item.url || ""}">${urlDisplay}</a>
      <span class="daily-badges"><span class="daily-verified daily-verified-safe">✓ Safe</span>${srcBadge}</span>
    </div>`;
    })
    .join("")}</div>`;
}

async function rebuildDailyFeed() {
  const box = document.getElementById("daily-phishing-box");
  if (box)
    box.innerHTML = `<div class="daily-loading"><div class="daily-loading-inner"><div class="spin" style="margin:0 auto 8px"></div><div style="font-size:13px;color:var(--text2)">Đang rebuild...</div></div></div>`;
  try {
    await fetch(`${API}/public/daily/rebuild`, { method: "POST" });
  } catch {}
  feedLoaded = false;
  dailyLoaded = false;
  dailyData = null;
  loadFeed();
}
function fillCheck(url) {
  // Điền URL vào ô check ở home rồi navigate — nhưng giữ nguyên trang nếu user đang xem feed
  const inp = document.getElementById("url-input");
  if (inp) inp.value = url;
  showPage("home");
  if (inp) inp.focus();
}

// ── FILTER PAGE ────────────────────────────────────────────────
let filterTabActive = "blacklist";
function switchFilterTab(tab) {
  filterTabActive = tab;
  document
    .querySelectorAll(".ftab-btn")
    .forEach((b) => b.classList.remove("active"));
  document.getElementById("ftab-" + tab).classList.add("active");
  document
    .querySelectorAll(".ftab-pane")
    .forEach((p) => p.classList.remove("active"));
  document.getElementById("fpane-" + tab).classList.add("active");
}
async function loadFilterData() {
  await Promise.all([loadWhitelist(), loadBlacklist()]);
}
// ── WHITELIST: hiển thị 10 URL đầu + tổng count ─────────────
async function loadWhitelist() {
  const box = document.getElementById("wl-list");
  box.innerHTML = '<div class="flist-loading">Đang tải...</div>';
  try {
    const res = await fetch(`${API}/filter/whitelist/public`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error();
    const data = await res.json();
    const all = data.items || [];
    renderFilterList(
      all.slice(0, 20),
      "wl-list",
      "whitelist",
      data.count || all.length,
    );
    document.getElementById("wl-count").textContent = data.count || 0;
  } catch {
    box.innerHTML = '<div class="flist-err">Không tải được. API offline?</div>';
  }
}
// ── BLACKLIST: hiển thị 50 URL đầu + tổng count ──────────────
async function loadBlacklist() {
  const box = document.getElementById("bl-list");
  box.innerHTML = '<div class="flist-loading">Đang tải...</div>';
  try {
    const res = await fetch(`${API}/filter/blacklist/public`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error();
    const data = await res.json();
    const all = data.items || [];
    renderFilterList(
      all.slice(0, 20),
      "bl-list",
      "blacklist",
      data.count || all.length,
    );
    document.getElementById("bl-count").textContent = data.count || 0;
  } catch {
    box.innerHTML = '<div class="flist-err">Không tải được. API offline?</div>';
  }
}
// ── Render danh sách filter với badge tổng ────────────────────
function renderFilterList(items, containerId, listType, totalCount) {
  const box = document.getElementById(containerId);
  const isWL = listType === "whitelist";
  const shown = items.length;
  const total = totalCount !== undefined ? totalCount : shown;

  if (!items.length) {
    box.innerHTML = `<div class="flist-empty">Danh sách ${isWL ? "trắng" : "đen"} trống.</div>`;
    return;
  }

  const headerHtml = `<div class="flist-header-info">
    Hiển thị <b>${shown}</b> / <b>${total}</b> domain ${isWL ? "an toàn ✅" : "phishing 🚨"}
    ${total > shown ? `<span class="flist-more-hint">— thêm ${total - shown} domain trong DB</span>` : ""}
  </div>`;

  const rowsHtml = items
    .map((item) => {
      const d =
        item.added_at === "excel"
          ? "Excel"
          : item.added_at
            ? new Date(item.added_at).toLocaleDateString("vi-VN")
            : "—";
      const urlEsc = (item.url || item.domain || "").replace(/'/g, "\\'");
      const srcClass = `src-tag-${(item.source || "manual").replace(/[^a-z0-9_]/g, "_")}`;
      return `<div class="flist-item">
      <div class="flist-left">
        <div class="flist-domain">${item.domain || "—"}</div>
        <div class="flist-meta">
          <span class="flist-src ${srcClass}">${item.source || "manual"}</span>
          ${item.note ? `<span class="flist-note" title="${item.note}">${item.note.substring(0, 40)}${item.note.length > 40 ? "…" : ""}</span>` : ""}
          <span class="flist-time">${d}</span>
        </div>
      </div>
      <button class="flist-del" onclick="deleteFilter('${listType}','${urlEsc}')" title="Xóa">✕</button>
    </div>`;
    })
    .join("");

  box.innerHTML = headerHtml + rowsHtml;
}
async function addFilter(listType) {
  const pfx = listType === "whitelist" ? "wl" : "bl";
  const input = document.getElementById(pfx + "-input");
  const noteEl = document.getElementById(pfx + "-note");
  const msgEl = document.getElementById(pfx + "-msg");
  const url = input.value.trim();
  if (!url) return;
  const note = noteEl ? noteEl.value.trim() : "";
  const btn = document.getElementById(pfx + "-add-btn");

  btn.disabled = true;
  btn.innerHTML = '<i class="fi fi-rr-robot"></i> AI đang xác minh...';
  if (msgEl) {
    msgEl.className = "filter-msg filter-msg-loading";
    msgEl.textContent = "AI đang phân tích URL, vui lòng đợi...";
  }

  let success = false;

  try {
    const res = await fetch(`${API}/filter/${listType}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, note }),
    });

    let data = {};
    try {
      data = await res.json();
    } catch {}

    if (!res.ok) {
      // ── AI reject hoặc lỗi khác ──────────────────────────
      const detail = data.detail || data;
      const isAiReject =
        (typeof detail === "object" && detail?.error === "AI_REJECTED") ||
        (typeof detail === "string" && detail.includes("AI_REJECTED"));

      if (isAiReject) {
        const d = typeof detail === "object" ? detail : {};
        const prob =
          d.probability != null ? `${(d.probability * 100).toFixed(1)}%` : "";
        const isWL = listType === "whitelist";
        const icon = isWL
          ? '<i class="fi fi-sr-siren-on" style="color:#ef4444"></i>'
          : '<i class="fi fi-sr-check-circle" style="color:#22c55e"></i>';
        const label = isWL ? "PHISHING" : "AN TOÀN";
        if (msgEl) {
          msgEl.className = `filter-msg filter-msg-${isWL ? "danger" : "safe"}`;
          msgEl.innerHTML = `${icon} <b>AI từ chối:</b> URL này được AI xác định là
            <b>${label}</b>${prob ? ` (${prob})` : ""} — không thể thêm vào ${listType}.<br>
            <small style="opacity:.8">${d.message || ""}</small><br>
            <a href="#" onclick="fillCheck('${url.replace(/'/g, "\\'")}');return false"
               style="color:inherit;text-decoration:underline;font-size:12px">
              → Xem kết quả AI chi tiết
            </a>`;
        }
      } else {
        const msg =
          typeof detail === "string"
            ? detail
            : detail?.message || JSON.stringify(detail);
        if (msgEl) {
          msgEl.className = "filter-msg filter-msg-danger";
          msgEl.innerHTML =
            '<i class="fi fi-sr-cross-circle" style="color:#ef4444"></i> ' +
            msg;
        }
      }
      return; // ← dừng tại đây, không chạy tiếp
    }

    // ── Thành công ────────────────────────────────────────
    success = true;
    input.value = "";
    if (noteEl) noteEl.value = "";
    const prob =
      data.ai_probability != null
        ? ` (AI: ${(data.ai_probability * 100).toFixed(1)}%)`
        : "";
    if (msgEl) {
      msgEl.className = "filter-msg filter-msg-ok";
      msgEl.innerHTML = `<i class="fi fi-sr-check-circle" style="color:#22c55e"></i>
        Đã thêm vào ${listType}${prob} — AI đã xác minh.`;
      setTimeout(() => {
        if (msgEl) msgEl.innerHTML = "";
      }, 5000);
    }
  } catch (e) {
    if (msgEl) {
      msgEl.className = "filter-msg filter-msg-danger";
      msgEl.innerHTML =
        '<i class="fi fi-sr-cross-circle" style="color:#ef4444"></i> ' +
        (e.message.includes("fetch") ? "Không kết nối được API." : e.message);
    }
  } finally {
    btn.disabled = false;
    btn.textContent =
      listType === "whitelist" ? "+ Thêm Whitelist" : "+ Thêm Blacklist";
  }

  // ── Reload danh sách BÊN NGOÀI try/catch — không làm crash UI ──
  if (success) {
    try {
      await loadFilterData();
    } catch {}
  }
}
async function deleteFilter(listType, url) {
  if (!confirm(`Xóa khỏi ${listType}?\n${url}`)) return;
  try {
    const res = await fetch(`${API}/filter/${listType}`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || "Lỗi xóa");
    await loadFilterData();
  } catch (e) {
    alert("Lỗi: " + e.message);
  }
}
async function reloadFilter() {
  const btn = document.getElementById("filter-reload-btn");
  btn.disabled = true;
  btn.textContent = "Đang reload...";
  try {
    await fetch(`${API}/filter/reload`, { method: "POST" });
    await loadFilterData();
  } finally {
    btn.disabled = false;
    btn.textContent = "↻ Reload từ Excel";
  }
}
