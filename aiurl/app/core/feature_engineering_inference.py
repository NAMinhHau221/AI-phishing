"""
feature_engineering_inference.py  — v2 (sync-fixed)

Nguyên tắc: file này PHẢI tạo ra đúng y hệt test.py khi nhận cùng input.
Mỗi lần sửa logic, kiểm tra lại bằng unit test ở cuối file.

Danh sách bugs đã fix so với version cũ:
  FIX-1  HIGH_RISK_TLDS đồng bộ chính xác với test.py (22 TLD, không thêm tự ý)
  FIX-2  ssl_mismatch_risk: bỏ uses_http thừa — test.py KHÔNG dùng uses_http
  FIX-3  domain_age_risk_score: KHÔNG giảm theo tld_trust (test.py không làm vậy)
  FIX-4  registration_risk_score: KHÔNG giảm theo tld_trust (test.py không làm vậy)
  FIX-5  _build_engineered: bỏ url_risk_score / brand_impersonation_risk /
          overall_risk_score / tld_trust_bonus — không trong model, test.py không tính
  FIX-6  features.py (FeatureExtractor) cần extract external_link_ratio +
          favicon_domain_mismatch — hai feature có trong model_v8
  FIX-7  has_login_form: đồng bộ với test.py (input type=text|email, không regex form str)
  FIX-8  hidden_elements_count: đồng bộ với test.py (input type=hidden)
  FIX-9  brand_impersonation_score: đồng bộ test.py — chỉ đếm brand xuất hiện trong
          content MÀ KHÔNG xuất hiện trong domain (test.py dùng known_brands nhỏ hơn)
"""

import re
import math
import logging
import numpy as np
import pandas as pd
from collections import Counter
from typing import Dict, Any
from urllib.parse import urlparse

log = logging.getLogger(__name__)


# ── FREE HOSTING PLATFORMS ─────────────────────────────────────────────────
# Đồng bộ với test.py _FREE_PLATFORMS
_FREE_PLATFORMS = {
    "weebly.com", "weeblysite.com", "wixsite.com", "blogspot.com", "wordpress.com",
    "blogger.com", "tumblr.com", "000webhostapp.com", "pages.dev", "netlify.app",
    "vercel.app", "github.io", "gitlab.io", "glitch.me", "replit.app",
    "web.app", "firebaseapp.com", "framer.app", "webflow.io", "cargo.site", "carrd.co",
    "backblazeb2.com", "b-cdn.net", "run.place", "contactsite.us",
    "gitbook.io", "notion.site", "ipfs.dweb.link", "ipfs.io", "cf-ipfs.com",
}

# ── FIX-1: HIGH_RISK_TLDS — ĐÚNG Y HỆT test.py, không thêm bớt ─────────────
# Model v8 được TRAIN với TLD set nhỏ này. Nếu thêm TLD mới → feature drift.
HIGH_RISK_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "pw", "cc", "su", "buzz", "icu",
    "live", "online", "site", "club", "info", "biz", "mobi", "cam", "work", "link",
}

# ── BRAND KEYWORDS — đồng bộ với test.py extract_features ───────────────────
_BRAND_KW = [
    "paypal", "google", "facebook", "amazon", "apple", "microsoft", "netflix", "instagram",
    "dropbox", "chase", "wellsfargo", "citibank", "dhl", "fedex", "linkedin", "twitter",
    "youtube", "whatsapp", "telegram", "discord", "tiktok", "shopee", "lazada", "ebay",
    "roblox", "steam", "coinbase", "binance", "vietcombank", "bidv", "momo", "zalopay",
]

# ── SUSPICIOUS URL WORDS — đồng bộ test.py ──────────────────────────────────
_SUSP_W = [
    "login", "secure", "signin", "account", "verify",
    "update", "confirm", "banking", "wallet", "password",
]

# ── KNOWN BRANDS cho brand_impersonation_score — đồng bộ test.py ────────────
_KNOWN_BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "facebook",
    "instagram", "netflix", "vietcombank", "vcb", "bidv", "agribank",
    "vietinbank", "mbbank", "techcombank", "vpbank", "tpbank", "momo", "zalopay",
]

# ── KEYWORD LISTS — đồng bộ test.py constants ────────────────────────────────
URGENCY_WORDS = [
    "urgent", "immediately", "verify now", "account suspended", "limited time",
    "act now", "expires", "click here", "confirm your", "unusual activity",
    "khẩn cấp", "xác minh ngay", "tài khoản bị", "hết hạn", "nhấn vào đây",
]
SUSPICIOUS_CONTENT_WORDS = [
    "password", "credit card", "social security", "bank account", "ssn",
    "wire transfer", "western union", "bitcoin", "gift card", "mật khẩu",
    "thẻ tín dụng", "chuyển khoản", "đăng nhập ngay",
]
FINANCIAL_KEYWORDS = [
    "bank", "payment", "account", "transfer", "deposit", "withdraw", "invest",
    "trading", "wallet", "crypto", "ngân hàng", "thanh toán", "tài khoản",
]


# ── HELPERS ──────────────────────────────────────────────────────────────────

def _char_entropy(s: str) -> float:
    """Shannon entropy — dùng phát hiện domain random."""
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _is_free(netloc: str) -> int:
    return int(any(p in netloc for p in _FREE_PLATFORMS))


def _strip_www(netloc: str) -> str:
    return re.sub(r"^www\d*\.", "", netloc.lower())


def _calc_tld_risk(netloc: str) -> int:
    """
    Tính tld_risk (0/1) — ĐÚNG Y HỆT test.py.
    test.py: feats["tld_risk"] = int(_tld in HIGH_RISK_TLDS)
    Không có trusted bonus, không có SLD check phức tạp.
    """
    clean = _strip_www(netloc)
    # Bỏ port nếu có
    clean = clean.split(":")[0]
    parts = clean.split(".")
    tld = parts[-1] if parts else ""
    return int(tld in HIGH_RISK_TLDS)


# ── URL FEATURE EXTRACTION ────────────────────────────────────────────────────

def _extract_url_features(url: str, feats: dict) -> dict:
    """
    Tính URL-based features — đồng bộ với test.py extract_features() phần URL.
    """
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc.lower()
        path   = parsed.path.lower()

        # Bỏ www prefix và port
        clean = _strip_www(netloc).split(":")[0]
        parts = clean.split(".")

        tld = parts[-1] if parts else ""
        sld = parts[-2] if len(parts) >= 2 else ""
        sub = parts[0]  if len(parts) > 2 else ""

        # FIX-1: tld_risk đơn giản, đúng như test.py
        feats["tld_risk"]        = int(tld in HIGH_RISK_TLDS)
        feats["is_free_platform"] = _is_free(netloc)

        is_fp     = feats["is_free_platform"]
        _brand_sub = int(any(b in netloc for b in _BRAND_KW))
        _susp_sub  = int(any(w in netloc for w in _SUSP_W))
        _brand_pth = int(any(b in path   for b in _BRAND_KW))

        feats["has_ip_in_url"] = int(bool(
            re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", netloc)
        ))
        feats["has_at_in_url"] = int("@" in url)

        # subdomain_depth — đồng bộ test.py: max(len(parts)-2, 0)
        feats["subdomain_depth"] = max(len(parts) - 2, 0)

        feats["has_port"] = int(bool(
            parsed.port and parsed.port not in (80, 443)
        ))

        feats["url_length"] = len(url)

        # fp_* URL features
        feats["fp_subdomain_brand"] = is_fp * _brand_sub
        feats["fp_subdomain_susp"]  = is_fp * _susp_sub
        feats["fp_subdomain_len"]   = is_fp * int(len(sub) > 20)
        feats["fp_path_brand"]      = is_fp * _brand_pth

        feats["url_has_random_subdomain"] = int(
            len(sub) > 12 and sum(c.isdigit() for c in sub) > 3
        )
        feats["url_hyphen_count"] = netloc.count("-")
        feats["url_digit_ratio"]  = round(
            sum(c.isdigit() for c in netloc) / max(len(netloc), 1), 4
        )

    except Exception as e:
        log.warning(f"_extract_url_features error for {url}: {e}")

    return feats


# ── ENGINEERED FEATURES ───────────────────────────────────────────────────────

def _build_engineered(feats: dict) -> dict:
    """
    Tính engineered/composite features — ĐỒng bộ CHÍNH XÁC với test.py build_engineered().

    Chỉ trả về những features có trong model_v8 feature_names (51 features).
    Không tính thêm url_risk_score, brand_impersonation_risk, overall_risk_score
    vì chúng không trong model và gây nhầm lẫn.
    """
    ssl = feats.get("has_ssl", 0)
    tld = feats.get("tld_risk", 0)
    fp  = feats.get("is_free_platform", 0)
    fc  = feats.get("form_count", 0)
    lf  = feats.get("has_login_form", 0)
    llc = feats.get("_link_count", 1)

    # ── Log transforms ─────────────────────────────────────────────────────
    url_length_log   = math.log1p(feats.get("url_length", 0))
    title_length_log = math.log1p(feats.get("title_length", 0))
    js_length_log    = math.log1p(feats.get("_js_length", 0))

    # ── Domain age buckets ─────────────────────────────────────────────────
    age = feats.get("domain_age_days", -1)
    domain_age_unknown  = int(age == -1)
    is_very_new_domain  = int(0  <= age <  30)
    is_new_domain       = int(30 <= age <  90)
    is_young_domain     = int(90 <= age < 365)

    # FIX-3: KHÔNG giảm domain_age_risk_score theo tld_trust — test.py không làm vậy
    domain_age_risk_score = min(
        is_very_new_domain * 4.0 +
        is_new_domain      * 2.5 +
        is_young_domain    * 1.0 +
        domain_age_unknown * 0.5,
        4.0
    )

    # ── WHOIS combo ────────────────────────────────────────────────────────
    # FIX-4: KHÔNG giảm registration_risk_score theo tld_trust — test.py không làm vậy
    reg  = float(domain_age_risk_score >= 2)
    reg += min(feats.get("whois_privacy_protected", 0), 1)
    reg += min(feats.get("whois_registrar_cheap",   0), 1)
    reg += min(feats.get("whois_expiry_short",       0), 1)
    reg += min(feats.get("whois_country_risk",       0), 1)
    registration_risk_score = min(reg, 5.0)

    # ── Security combos ────────────────────────────────────────────────────
    login_no_ssl        = int(lf and ssl == 0)
    form_without_ssl    = int(fc > 0 and ssl == 0)
    zero_links_but_form = int(llc < 3 and fc > 0)
    high_ext_resource   = int(feats.get("external_resource_ratio", 0) > 0.6)

    # FIX-2: ssl_mismatch_risk KHÔNG dùng uses_http — test.py chỉ dùng 4 thành phần
    no_ssl = int(ssl == 0)
    ssl_mismatch_risk = min(no_ssl * (
        tld +
        fp +
        int(fc > 0) +
        feats.get("has_ip_in_url", 0)
    ), 4.0)

    # ── Free platform combos ───────────────────────────────────────────────
    fp_has_login_form   = fp * lf
    fp_has_password     = fp * feats.get("has_password_field", 0)
    fp_brand_in_content = fp * min(feats.get("brand_impersonation_score", 0), 1)

    fp_sub_brand  = feats.get("fp_subdomain_brand", 0)
    fp_path_brand = feats.get("fp_path_brand",      0)
    fp_sub_susp   = feats.get("fp_subdomain_susp",  0)
    fp_sub_len    = feats.get("fp_subdomain_len",   0)
    fp_risk_score = min(
        min(fp_sub_brand,        1) * 2.0 +
        min(fp_path_brand,       1) * 1.5 +
        min(fp_has_login_form,   1) * 1.5 +
        min(fp_has_password,     1) * 1.5 +
        min(fp_sub_susp,         1) * 1.0 +
        min(fp_brand_in_content, 1) * 1.0 +
        int(fp_sub_len > 15)         * 0.5,
        5.0
    )

    # ── Content keywords ───────────────────────────────────────────────────
    skw = feats.get("suspicious_keywords_in_content", 0)
    fkw = feats.get("financial_keywords_count",        0)
    ukw = feats.get("urgency_keywords_count",          0)
    has_any_keyword = int((skw + fkw + ukw) > 0)
    text_len        = max(feats.get("_text_length", 1), 1)
    keyword_density = min((skw + fkw + ukw) / math.log1p(text_len), 10.0)

    # ── JS legit signal ────────────────────────────────────────────────────
    js_large_legit_signal = int(feats.get("_js_length", 0) > 30_000)

    # FIX-5: Chỉ trả về features có trong model — bỏ url_risk_score,
    #         brand_impersonation_risk, overall_risk_score, tld_trust_bonus
    return {
        "url_length_log":          round(url_length_log, 4),
        "title_length_log":        round(title_length_log, 4),
        "js_length_log":           round(js_length_log, 4),
        "is_very_new_domain":      is_very_new_domain,
        "is_new_domain":           is_new_domain,
        "is_young_domain":         is_young_domain,
        "domain_age_unknown":      domain_age_unknown,
        "domain_age_risk_score":   round(domain_age_risk_score, 3),
        "login_no_ssl":            login_no_ssl,
        "form_without_ssl":        form_without_ssl,
        "zero_links_but_form":     zero_links_but_form,
        "high_ext_resource":       high_ext_resource,
        "ssl_mismatch_risk":       round(ssl_mismatch_risk, 3),
        "fp_risk_score":           round(fp_risk_score, 3),
        "fp_has_login_form":       fp_has_login_form,
        "fp_has_password":         fp_has_password,
        "fp_brand_in_content":     fp_brand_in_content,
        "registration_risk_score": round(registration_risk_score, 3),
        "has_any_keyword":         has_any_keyword,
        "keyword_density":         round(keyword_density, 4),
        "js_large_legit_signal":   js_large_legit_signal,
    }


# ── PUBLIC API ────────────────────────────────────────────────────────────────

def build_inference_features(features_dict: Dict[str, Any]) -> pd.DataFrame:
    """
    Từ raw features dict (output của FeatureExtractor),
    build toàn bộ 51 features khớp CHÍNH XÁC với model_v8 / test.py / train_v4.

    Mapping tên field từ features.py → internal names:
      js_length      → _js_length
      link_count     → _link_count
      script_count   → _script_count
      text_length    → _text_length
      content_length → _content_length
      title_length   → title_length (giữ nguyên)
    """
    feats: Dict[str, Any] = {}

    # 1. Copy tất cả raw features vào
    for k, v in features_dict.items():
        feats[k] = v

    # 2. Map private/internal fields
    feats["_js_length"]      = features_dict.get("js_length",      0)
    feats["_link_count"]     = features_dict.get("link_count",     0)
    feats["_script_count"]   = features_dict.get("script_count",   0)
    feats["_text_length"]    = features_dict.get("text_length",    0)
    feats["_content_length"] = max(features_dict.get("content_length", 1), 1)
    feats["title_length"]    = features_dict.get("title_length",   0)

    # 3. WHOIS defaults (khi chưa tra được)
    feats.setdefault("domain_age_days",         -1)
    feats.setdefault("whois_privacy_protected",  0)
    feats.setdefault("whois_registrar_cheap",    0)
    feats.setdefault("whois_expiry_short",       0)
    feats.setdefault("whois_country_risk",       0)

    # 4. brand_impersonation_score — đã được FeatureExtractor tính theo cách test.py
    #    (chỉ đếm brand trong content mà không có trong domain)
    #    Clamp tối đa 5
    feats["brand_impersonation_score"] = min(
        features_dict.get("brand_impersonation_score", 0), 5
    )

    # 5. URL features — extract từ URL string
    url = str(features_dict.get("url", features_dict.get("final_url", "")))
    feats = _extract_url_features(url, feats)

    # 6. Engineered features
    engineered = _build_engineered(feats)

    # 7. Merge
    merged = {**feats, **engineered}

    # 8. Tạo DataFrame
    df = pd.DataFrame([merged])

    # 9. Convert numeric, fillna
    for col in df.columns:
        if col in ("url", "final_url", "fetch_error"):
            continue
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    return df.fillna(0)


# ── UNIT TESTS ────────────────────────────────────────────────────────────────
# Chạy: python feature_engineering_inference.py

if __name__ == "__main__":
    import json, sys

    PASS = "\033[92mPASS\033[0m"
    FAIL = "\033[91mFAIL\033[0m"
    errors = 0

    def check(name, got, expected, tol=0):
        global errors
        ok = abs(got - expected) <= tol if tol else (got == expected)
        status = PASS if ok else FAIL
        if not ok:
            errors += 1
            print(f"  [{status}] {name}: got={got!r}, expected={expected!r}")
        else:
            print(f"  [{status}] {name}")

    print("\n=== TEST: tld_risk ===")
    check("xyz → risk=1",      _calc_tld_risk("evil.xyz"),       1)
    check("cc → risk=1",       _calc_tld_risk("evil.cc"),        1)
    check("com → risk=0",      _calc_tld_risk("google.com"),     0)
    check("vn → risk=0",       _calc_tld_risk("hospital.vn"),    0)
    check("gov.vn → risk=0",   _calc_tld_risk("mof.gov.vn"),     0)
    check("shop → risk=0",     _calc_tld_risk("store.shop"),     0)  # shop KHÔNG trong set

    print("\n=== TEST: ssl_mismatch_risk (FIX-2) ===")
    # HTTP + tld_risk=1 + no form + no ip → 1*(1+0+0+0) = 1.0
    feats_test = {
        "has_ssl": 0, "tld_risk": 1, "is_free_platform": 0,
        "form_count": 0, "has_ip_in_url": 0,
        "has_login_form": 0, "_link_count": 10,
        "external_resource_ratio": 0.0,
        "domain_age_days": -1,
        "whois_privacy_protected": 0, "whois_registrar_cheap": 0,
        "whois_expiry_short": 0, "whois_country_risk": 0,
        "_js_length": 0, "url_length": 20, "title_length": 0,
        "_text_length": 100, "suspicious_keywords_in_content": 0,
        "financial_keywords_count": 0, "urgency_keywords_count": 0,
        "brand_impersonation_score": 0, "has_password_field": 0,
        "fp_subdomain_brand": 0, "fp_path_brand": 0,
        "fp_subdomain_susp": 0, "fp_subdomain_len": 0,
    }
    eng = _build_engineered(feats_test)
    check("ssl_mismatch_risk HTTP+tld", eng["ssl_mismatch_risk"], 1.0)

    # HTTPS → no_ssl=0 → ssl_mismatch_risk=0
    feats_test2 = dict(feats_test); feats_test2["has_ssl"] = 1
    eng2 = _build_engineered(feats_test2)
    check("ssl_mismatch_risk HTTPS=0", eng2["ssl_mismatch_risk"], 0.0)

    print("\n=== TEST: domain_age_risk_score (FIX-3) ===")
    feats_age = dict(feats_test)
    feats_age["domain_age_days"] = -1
    eng_age = _build_engineered(feats_age)
    # domain_age_unknown=1 → 0.5, min(0.5, 4.0) = 0.5
    check("age_unknown → 0.5", eng_age["domain_age_risk_score"], 0.5)

    feats_age["domain_age_days"] = 10
    eng_age2 = _build_engineered(feats_age)
    # is_very_new_domain=1 → 4.0
    check("age=10 → 4.0", eng_age2["domain_age_risk_score"], 4.0)

    print("\n=== TEST: build_inference_features pipeline ===")
    raw = {
        "url": "http://evil.xyz/login",
        "has_ssl": 0, "status_code": 200, "response_time": 0.5,
        "has_redirect": 0, "redirect_count": 0, "content_length": 5000,
        "is_html": 1, "has_server_header": 1, "has_x_powered_by": 0,
        "has_cache_control": 0, "security_headers_count": 0,
        "has_title": 1, "title_length": 20, "meta_count": 2,
        "has_charset": 1, "has_meta_description": 0,
        "meta_description_length": 0, "form_count": 1,
        "has_login_form": 1, "has_password_field": 1, "has_input_fields": 1,
        "script_count": 3, "link_count": 5, "img_count": 2, "iframe_count": 0,
        "text_length": 500, "visible_text_ratio": 0.1,
        "js_length": 2000, "js_entropy": 4.5,
        "suspicious_keywords_in_content": 2, "financial_keywords_count": 1,
        "urgency_keywords_count": 0, "brand_impersonation_score": 1,
        "hidden_elements_count": 0, "external_resource_ratio": 0.3,
        "external_link_ratio": 0.2, "favicon_domain_mismatch": 0,
        "fetch_error": "",
    }
    df = build_inference_features(raw)
    check("tld_risk=1 for .xyz",   float(df["tld_risk"].iloc[0]),           1.0)
    check("login_no_ssl=1",        float(df["login_no_ssl"].iloc[0]),        1.0)
    check("domain_age_unknown=1",  float(df["domain_age_unknown"].iloc[0]),  1.0)
    check("js_length_log>0",       float(df["js_length_log"].iloc[0]) > 0,  True)
    check("has_login_form=1",      float(df["has_login_form"].iloc[0]),      1.0)

    print("\n=== TEST: safe domain không bị phạt oan ===")
    raw_safe = dict(raw)
    raw_safe.update({
        "url": "https://hust.edu.vn/",
        "has_ssl": 1, "form_count": 0, "has_login_form": 0,
        "has_password_field": 0, "suspicious_keywords_in_content": 0,
        "financial_keywords_count": 0, "urgency_keywords_count": 0,
        "brand_impersonation_score": 0,
    })
    df_safe = build_inference_features(raw_safe)
    check("tld_risk=0 for .edu.vn", float(df_safe["tld_risk"].iloc[0]),    0.0)
    check("login_no_ssl=0 (HTTPS)", float(df_safe["login_no_ssl"].iloc[0]), 0.0)
    check("ssl_mismatch_risk=0",    float(df_safe["ssl_mismatch_risk"].iloc[0]), 0.0)

    # Kiểm tra 51 features model đều có mặt
    try:
        fi = json.load(open("models/model_v8/feature_info.json"))
        missing = [f for f in fi["feature_names"] if f not in df.columns]
        if missing:
            print(f"  [{FAIL}] Missing model features: {missing}")
            errors += 1
        else:
            print(f"  [{PASS}] Tất cả 51 features model đều có trong DataFrame")
    except FileNotFoundError:
        print("  [SKIP] Không tìm thấy feature_info.json (chạy từ thư mục gốc)")

    print(f"\n{'='*50}")
    if errors == 0:
        print(f"  ✅ Tất cả tests PASSED")
    else:
        print(f"  ❌ {errors} test(s) FAILED")
    sys.exit(errors)