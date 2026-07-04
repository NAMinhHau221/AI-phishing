import os, sys, json, argparse, warnings, math, time
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.metrics import (
    roc_auc_score, f1_score, recall_score,
    precision_score, accuracy_score, confusion_matrix,
)
from sklearn.preprocessing import StandardScaler
from sklearn.neural_network import MLPClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.dummy import DummyClassifier
import xgboost as xgb
import joblib
from typing import List, Tuple, Dict, Optional

# PHẦN 1: FEATURE DEFINITIONS

# ── A. URL-based features (LUÔN có, không bị fetch-fail ảnh hưởng) ──────────
URL_FEATURES = [
    "tld_risk",            # TLD nằm trong HIGH_RISK_TLDS
    "is_free_platform",    # weebly, blogspot, github.io, etc.
    "has_ip_in_url",       # 192.168.x.x trong URL
    "has_at_in_url",       # @ trong URL (phishing trick)
    "subdomain_depth",     # số cấp subdomain - 2 (bình thường = 0)
    "path_depth",          # độ sâu path
    "has_port",            # có port bất thường trong URL
    "url_length",          # độ dài URL (log transform sau)
    # [NEW v3] Free-platform sub-features — detect phishing ẩn trên legit hosts
    # Đây là nhóm feature QUAN TRỌNG NHẤT để fix 89% miss rate trên OpenPhish
    "fp_subdomain_brand",  # microsoft365niyn.weebly.com  1
    "fp_subdomain_susp",   # login-secure.vercel.app  1
    "fp_subdomain_len",    # subdomain dài bất thường (accountterminationalert  26 chars)
    "fp_path_brand",       # github.io/Netflix-Clone/  1
    "fp_has_login_form",   # login form trên free platform = red flag mạnh
    "fp_has_password",     # password field trên free platform = red flag mạnh
    "fp_brand_in_content", # content mention brand khi hosted trên free platform
    # [NEW v3] URL structure signals
    "url_has_random_subdomain",  # bafkrei123abc.ipfs.dweb.link  1
    "url_hyphen_count",          # login-verify-account-secure.weebly.com  nhiều -
    "url_digit_ratio",           # tỷ lệ chữ số trong domain
]

# ── B. HTTP/TLS features — ĐÃ LOẠI has_ssl, has_redirect, security_headers ──
# [FIX v3] Ablation test: HTTP-only (SSL+redirect+sec_headers) cho AUC=0.922
#  3 features này chiếm 68% importance nhưng không generalize ra phishing có SSL
#  Chỉ giữ features không bị platform-level bias
HTTP_FEATURES = [
    # has_ssl             LOẠI — 42% importance, shortcut, không generalize
    # has_redirect        LOẠI — 17% importance, legit redirect HTTPHTTPS
    # redirect_count      LOẠI — cùng lý do với has_redirect
    # cross_domain_redirect LOẠI — không đủ signal khi platform là Cloudflare/Vercel
    # security_headers_count LOẠI — platform tự thêm headers, không phải site owner
    # response_time       LOẠI v4b — data thật: legit chậm hơn phishing (2.04 vs 1.83)
    #                      feature bị ngược, thêm noise không giúp ích
    "has_server_header",        # có Server header (ít bias hơn security_headers)
]

# ── C. HTML Structure features ────────────────────────────────────────────────
HTML_FEATURES = [
    "has_title",
    "title_length",
    "has_charset",
    "has_meta_description",
    "meta_description_length",
    "meta_count",
    "form_count",
    "has_login_form",
    "has_password_field",
    "has_input_fields",
    "hidden_elements_count",
    "iframe_count",
    "domain_mismatch_score",
    "favicon_domain_mismatch",
]

# ── D. Resource Ratio features ────────────────────────────────────────────────
RATIO_FEATURES = [
    "external_link_ratio",
    "external_resource_ratio",
    "visible_text_ratio",
]

# ── E. Content & Keyword features ─────────────────────────────────────────────
CONTENT_FEATURES = [
    "suspicious_keywords_in_content",
    "financial_keywords_count",
    "urgency_keywords_count",
    "brand_impersonation_score",
    "js_entropy",
]

# ── F. WHOIS features ─────────────────────────────────────────────────────────
WHOIS_FEATURES = [
    "domain_age_days",
    "whois_privacy_protected",
    "whois_registrar_cheap",
    "whois_expiry_short",
    "whois_country_risk",
]

# ── G. Engineered features ────────────────────────────────────────────────────
ENGINEERED_FEATURES = [
    # Log transforms
    "url_length_log",
    "title_length_log",
    "js_length_log",
    # Domain age buckets
    "is_very_new_domain",
    "is_new_domain",
    "is_young_domain",
    "domain_age_unknown",
    "domain_age_risk_score",
    # Security combo — dùng interaction thay vì raw SSL feature
    "login_no_ssl",             # login form + no HTTPS (vẫn giữ vì là interaction)
    "form_without_ssl",         # any form + no HTTPS
    "login_hidden_combo",
    "zero_links_but_form",
    "high_ext_resource",
    # [NEW v3] SSL mismatch risk — thay thế cho has_ssl raw
    "ssl_mismatch_risk",        # no SSL + (tld_risk | is_free_platform | có form)
    # [NEW v3] Free-platform risk score tổng hợp
    "fp_risk_score",            # tổng hợp tất cả fp_* signals [0–5]
    # WHOIS combo
    "registration_risk_score",
    # Content
    "has_any_keyword",
    "keyword_density",
    # [FIX v4] js lớn = legit signal (đảo ngược bias js_length_log)
    "js_large_legit_signal",
]

# Chú thích feature bị loại
DROPPED_FEATURES_EXPLANATION = {
    "has_ssl":               "SHORTCUT: 42% importance, phishing hiện đại đều có SSL. Dùng ssl_mismatch_risk thay thế",
    "has_redirect":          "SHORTCUT: 17% importance, legit redirect HTTPHTTPS tạo bias ngược",
    "redirect_count":        "SHORTCUT: cùng lý do với has_redirect",
    "cross_domain_redirect": "BIAS: Cloudflare/Vercel redirect tự động tạo false legit signal",
    "security_headers_count":"PLATFORM_BIAS: Vercel/GitHub Pages tự thêm CSP/HSTS, không phải site owner",
    "link_count":            "SIZE_BIAS: raw count",
    "img_count":             "SIZE_BIAS: raw count",
    "script_count":          "SIZE_BIAS: raw count",
    "text_length":           "SIZE_BIAS: raw count",
    "content_length":        "SIZE_BIAS: raw count",
    "js_length":             "SIZE_BIAS  dùng js_length_log + js_entropy",
    "meta_count":            "SIZE_BIAS: raw count",
}

# SHAP explanations tiếng Việt
FEATURE_VN = {
    "tld_risk":                     " TLD nguy hiểm (.xyz/.top/.cc...)",
    "is_free_platform":             " Hosted trên nền tảng miễn phí",
    "fp_subdomain_brand":           " Subdomain giả mạo tên thương hiệu (microsoft365.weebly.com)",
    "fp_subdomain_susp":            " Subdomain chứa từ nghi ngờ trên free platform",
    "fp_subdomain_len":             " Subdomain dài bất thường trên free platform",
    "fp_path_brand":                " Path chứa tên thương hiệu trên free platform",
    "fp_has_login_form":            " Form đăng nhập trên free platform",
    "fp_has_password":              " Ô nhập mật khẩu trên free platform",
    "fp_brand_in_content":          " Nội dung giả mạo brand trên free platform",
    "fp_risk_score":                " Điểm rủi ro tổng hợp free-platform",
    "url_has_random_subdomain":     " Subdomain ngẫu nhiên (bafkrei123.ipfs.dweb.link)",
    "url_hyphen_count":             "️ Nhiều dấu gạch ngang trong domain",
    "has_ip_in_url":                " URL chứa địa chỉ IP",
    "has_at_in_url":                " URL chứa ký tự @",
    "login_no_ssl":                 " Form đăng nhập KHÔNG có HTTPS",
    "form_without_ssl":             " Form nhập liệu không mã hóa HTTPS",
    "ssl_mismatch_risk":            " Thiếu SSL kết hợp với dấu hiệu nguy hiểm",
    "login_hidden_combo":           " Form đăng nhập + nhiều trường ẩn",
    "zero_links_but_form":          " Có form nhưng không có link",
    "is_very_new_domain":           " Domain mới < 30 ngày",
    "whois_privacy_protected":      " Chủ đăng ký ẩn danh",
    "brand_impersonation_score":    " Nội dung giả mạo thương hiệu",
    "has_login_form":               "️ Có form đăng nhập",
    "has_password_field":           "️ Có ô nhập mật khẩu",
    "suspicious_keywords_in_content":"️ Từ khóa đáng ngờ (login, verify...)",
    "urgency_keywords_count":       "️ Tạo cảm giác gấp gáp (urgent, expire...)",
    "financial_keywords_count":     "️ Từ khóa tài chính",
    "domain_mismatch_score":        "️ Form action trỏ đến domain khác",
    "favicon_domain_mismatch":      " Favicon từ domain khác",
    "registration_risk_score":      " Điểm rủi ro đăng ký domain",
    "domain_age_risk_score":        " Điểm rủi ro tuổi domain",
    "external_resource_ratio":      "️ Nhiều tài nguyên từ domain khác",
    "high_ext_resource":            " > 60% tài nguyên từ domain khác",
    "js_entropy":                   " Độ phức tạp JS (obfuscated JS  cao)",
    "keyword_density":              "️ Mật độ từ đáng ngờ cao",
}

# PHẦN 2: FEATURE ENGINEERING

def build_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Tính toán ENGINEERED_FEATURES từ raw columns.
    An toàn với missing columns (fillna(0) trước).
    """
    d = df.copy()

    # Normalize: chuyển object sang số
    for col in d.select_dtypes(include="object").columns:
        if col in ("url", "final_url", "crawl_error", "fetch_error", "supplement_error"):
            continue
        d[col] = pd.to_numeric(d[col], errors="coerce")
    d = d.fillna(0)

    # ── Fix has_title binary ───────────────────────────────────────────────
    if "has_title" in d.columns and d["has_title"].max() > 1:
        d["title_length"] = d["has_title"].where(d["title_length"].fillna(0) == 0, d["title_length"])
        d["has_title"]    = (d["has_title"] > 0).astype(int)

    # ── Fix has_meta_description binary ───────────────────────────────────
    if "has_meta_description" in d.columns and d["has_meta_description"].max() > 1:
        d["meta_description_length"] = d["has_meta_description"].where(
            d["meta_description_length"].fillna(0) == 0, d["meta_description_length"])
        d["has_meta_description"] = (d["has_meta_description"] > 0).astype(int)

    # ── Normalize has_ssl (dùng trong interaction features, không train raw) ─
    if "has_ssl" in d.columns:
        d["has_ssl"] = pd.to_numeric(
            d["has_ssl"].map({"True": 1, "False": 0, True: 1, False: 0}).fillna(d["has_ssl"]),
            errors="coerce"
        ).fillna(0).astype(int)
    ssl = d.get("has_ssl", pd.Series(0, index=d.index))

    # ── Log transforms ─────────────────────────────────────────────────────
    d["url_length_log"]   = np.log1p(d.get("url_length",   pd.Series(50, index=d.index)).clip(0))
    d["title_length_log"] = np.log1p(d.get("title_length", pd.Series(0,  index=d.index)).clip(0))
    d["js_length_log"]    = np.log1p(d.get("js_length",    pd.Series(0,  index=d.index)).clip(0))

    # ── Domain age buckets ─────────────────────────────────────────────────
    age_raw = pd.to_numeric(
        d.get("domain_age_days", pd.Series(-1, index=d.index)), errors="coerce"
    ).fillna(-1)

    d["domain_age_unknown"] = (age_raw == -1).astype(int)
    d["is_very_new_domain"] = ((age_raw >= 0)  & (age_raw <  30)).astype(int)
    d["is_new_domain"]      = ((age_raw >= 30) & (age_raw <  90)).astype(int)
    d["is_young_domain"]    = ((age_raw >= 90) & (age_raw < 365)).astype(int)

    # [FIX v4] domain_age_unknown giảm 1.51.0
    # [FIX v4b] giảm tiếp 1.00.5: data thật cho thấy domain_age_unknown=0.06 ở phish
    # vs 0.0 ở legit — diff nhỏ, không đủ để phạt nặng. unknown ≠ new domain.
    d["domain_age_risk_score"] = (
        d["is_very_new_domain"] * 4.0 +
        d["is_new_domain"]      * 2.5 +
        d["is_young_domain"]    * 1.0 +
        d["domain_age_unknown"] * 0.5   # giảm từ 1.0  0.5
    ).clip(upper=4.0)

    # ── WHOIS registration risk ────────────────────────────────────────────
    reg = pd.Series(0.0, index=d.index)
    reg += (d["domain_age_risk_score"] >= 2.0).astype(float)
    reg += d.get("whois_privacy_protected", pd.Series(0, index=d.index)).clip(0, 1)
    reg += d.get("whois_registrar_cheap",   pd.Series(0, index=d.index)).clip(0, 1)
    reg += d.get("whois_expiry_short",      pd.Series(0, index=d.index)).clip(0, 1)
    reg += d.get("whois_country_risk",      pd.Series(0, index=d.index)).clip(0, 1)
    d["registration_risk_score"] = reg.clip(upper=5.0)

    # ── Security combo features ────────────────────────────────────────────
    lf  = d.get("has_login_form",        pd.Series(0, index=d.index))
    fc  = d.get("form_count",            pd.Series(0, index=d.index))
    he  = d.get("hidden_elements_count", pd.Series(0, index=d.index))
    llc = d.get("link_count",            pd.Series(1, index=d.index))
    tld = d.get("tld_risk",              pd.Series(0, index=d.index))
    fp  = d.get("is_free_platform",      pd.Series(0, index=d.index))

    d["login_no_ssl"]        = (lf * (1 - ssl)).clip(0, 1)
    d["form_without_ssl"]    = ((fc > 0) & (ssl == 0)).astype(int)
    d["login_hidden_combo"]  = ((lf > 0) & (he > 2)).astype(int)
    d["zero_links_but_form"] = ((llc < 3) & (fc > 0)).astype(int)
    d["high_ext_resource"]   = (
        d.get("external_resource_ratio", pd.Series(0, index=d.index)) > 0.6
    ).astype(int)

    # [NEW v3] SSL mismatch risk — thay thế cho has_ssl raw
    # no-SSL kết hợp với các dấu hiệu nguy hiểm = rủi ro thực sự
    no_ssl = (ssl == 0).astype(int)
    d["ssl_mismatch_risk"] = (
        no_ssl * (
            tld.clip(0, 1) +
            fp.clip(0, 1) +
            (fc > 0).astype(int) +
            d.get("has_ip_in_url", pd.Series(0, index=d.index)).clip(0, 1)
        )
    ).clip(upper=4.0)

    # [NEW v3] Free-platform risk score tổng hợp
    fp_sub_brand  = d.get("fp_subdomain_brand",  pd.Series(0, index=d.index))
    fp_sub_susp   = d.get("fp_subdomain_susp",   pd.Series(0, index=d.index))
    fp_sub_len    = d.get("fp_subdomain_len",     pd.Series(0, index=d.index))
    fp_path_brand = d.get("fp_path_brand",        pd.Series(0, index=d.index))
    fp_login      = d.get("fp_has_login_form",    pd.Series(0, index=d.index))
    fp_password   = d.get("fp_has_password",      pd.Series(0, index=d.index))
    fp_brand_c    = d.get("fp_brand_in_content",  pd.Series(0, index=d.index))

    d["fp_risk_score"] = (
        fp_sub_brand.clip(0, 1)  * 2.0 +  # brand trong subdomain = strongest signal
        fp_path_brand.clip(0, 1) * 1.5 +
        fp_login.clip(0, 1)      * 1.5 +
        fp_password.clip(0, 1)   * 1.5 +
        fp_sub_susp.clip(0, 1)   * 1.0 +
        fp_brand_c.clip(0, 1)    * 1.0 +
        (fp_sub_len > 15).astype(int) * 0.5  # subdomain > 15 chars = bất thường
    ).clip(upper=5.0)

    # ── Content features ───────────────────────────────────────────────────
    skw = d.get("suspicious_keywords_in_content", pd.Series(0, index=d.index))
    fkw = d.get("financial_keywords_count",        pd.Series(0, index=d.index))
    ukw = d.get("urgency_keywords_count",          pd.Series(0, index=d.index))
    d["has_any_keyword"] = ((skw + fkw + ukw) > 0).astype(int)

    text_len = d.get("text_length", pd.Series(1, index=d.index)).clip(lower=1)
    d["keyword_density"] = (
        (skw + fkw + ukw) / np.log1p(text_len)
    ).clip(upper=10.0)

    # [FIX v4] js_large_legit_signal — đảo ngược bias js_length
    # Legit median js=7578, phishing median js=1318  js lớn thực ra là legit signal
    # js > 30KB rất likely legit (9% legit vs 1.3% phishing trong dataset)
    js_raw = d.get("js_length", pd.Series(0, index=d.index))
    d["js_large_legit_signal"] = (js_raw > 30_000).astype(int)

    return d.fillna(0)

def get_feature_columns(df: pd.DataFrame) -> List[str]:
    """
    Lấy danh sách features dùng để train.
    Tự động bỏ các cột không tồn tại, bỏ drop list và meta columns.
    """
    all_wanted = (
        URL_FEATURES + HTTP_FEATURES + HTML_FEATURES +
        RATIO_FEATURES + CONTENT_FEATURES + WHOIS_FEATURES +
        ENGINEERED_FEATURES
    )
    # [FIX v3] Loại has_ssl, has_redirect, security_headers và các raw count
    # [FIX v4b] Loại thêm features bị NGƯỢC CHIỀU trong data thật (legit > phishing)
    dropped = {
        # HTTP shortcut features
        "has_ssl", "has_redirect", "redirect_count",
        "cross_domain_redirect", "security_headers_count",
        # response_time: legit chậm hơn phishing trong data thật  ngược
        "response_time",
        # Raw count / size bias
        "link_count", "img_count", "script_count",
        "text_length", "content_length", "js_length", "meta_count",
        # Meta columns
        "url", "final_url", "label", "is_pro", "status_code",
        "crawl_error", "fetch_error", "supplement_error",
        # Engineered buckets thay thế
        "domain_age_days",
        "url_length",
        "title_length",
        # [FIX v4b] Ngược chiều rõ ràng trong data thật — gây FPR cao:
        "hidden_elements_count",     # legit=3.59 >> phish=0.90
        "iframe_count",              # legit=0.45 >> phish=0.13
        "login_hidden_combo",        # legit=0.116 >> phish=0.043
        "domain_mismatch_score",     # legit=0.033 >> phish=0.014
        "form_count",                # legit=1.53 >> phish=0.71
        "has_password_field",        # legit=0.070 >> phish=0.036
        "brand_impersonation_score", # legit=0.823 >> phish=0.480
        "financial_keywords_count",  # legit=0.557 >> phish=0.439
    }

    seen, result = set(), []
    for f in all_wanted:
        if f in df.columns and f not in dropped and f not in seen:
            seen.add(f)
            result.append(f)
    return result

# PHẦN 3: DATA LOADING

def load_and_clean(path: str) -> pd.DataFrame:
    print(f"\n[DATA] Loading: {path}")
    df = pd.read_csv(path, low_memory=False)
    print(f"  Raw: {df.shape}")

    for col in df.select_dtypes(include="object").columns:
        if col in ("url", "final_url", "crawl_error", "fetch_error", "supplement_error"):
            continue
        df[col] = pd.to_numeric(df[col], errors="coerce")

    if "label" not in df.columns:
        if "status" in df.columns:
            df["label"] = (df["status"] == "phishing").astype(int)
        else:
            print("   Không tìm thấy cột 'label'")
            sys.exit(1)

    if "status_code" in df.columns:
        before = len(df)
        df = df[df["status_code"] == 200].copy()
        print(f"  status=200 filter: {len(df):,}/{before:,}")

    if "crawl_error" in df.columns:
        before = len(df)
        df = df[df["crawl_error"].fillna("") == ""].copy()
        print(f"  No crawl_error: {len(df):,}/{before:,}")

    if "is_html" in df.columns:
        before = len(df)
        df = df[df["is_html"] == 1].copy()
        print(f"  is_html=1: {len(df):,}/{before:,}")

    if "text_length" in df.columns:
        before = len(df)
        df["text_length"] = pd.to_numeric(df["text_length"], errors="coerce").fillna(0)
        df = df[df["text_length"] >= 100].copy()
        print(f"  text>=100: {len(df):,}/{before:,}")

    df = df.fillna(0).sample(frac=1, random_state=42).reset_index(drop=True)

    n0 = (df["label"] == 0).sum()
    n1 = (df["label"] == 1).sum()
    ratio = n1 / (n0 + n1) if (n0 + n1) > 0 else 0.5
    print(f"  Label: legit={n0:,}  phishing={n1:,}  ({ratio*100:.1f}% phishing)")

    if ratio < 0.30 or ratio > 0.70:
        n_min = min(n0, n1)
        df = pd.concat([
            df[df["label"] == 0].sample(n=n_min, random_state=42),
            df[df["label"] == 1].sample(n=n_min, random_state=42),
        ], ignore_index=True).sample(frac=1, random_state=42).reset_index(drop=True)
        print(f"  Rebalanced 1:1: {len(df):,}")

    print(f"  Final: {len(df):,}  {df['label'].value_counts().to_dict()}")
    return df

def make_synthetic_demo(n: int = 8000) -> pd.DataFrame:
    """
    Synthetic dataset phản ánh đúng phishing 2024-2025:
    - 40% phishing dùng free platforms (weebly/blogspot/vercel/webflow...)
    - Phishing đều có SSL
    - Không dùng SSL làm proxy để distinguish
    """
    print(f"\n[DEMO] Tạo synthetic dataset v3 (n={n:,})...")
    rng  = np.random.default_rng(42)
    half = n // 2
    rows = []

    def _legit_row():
        return {
            "label": 0,
            "tld_risk": 0, "is_free_platform": 0,
            "has_ip_in_url": 0, "has_at_in_url": 0,
            "subdomain_depth": rng.integers(0, 2),
            "path_depth": rng.integers(0, 4), "has_port": 0,
            "url_length": rng.integers(20, 80),
            # [v3] Free-platform features — legit không có
            "fp_subdomain_brand": 0, "fp_subdomain_susp": 0,
            "fp_subdomain_len": 0, "fp_path_brand": 0,
            "fp_has_login_form": 0, "fp_has_password": 0, "fp_brand_in_content": 0,
            "url_has_random_subdomain": 0,
            "url_hyphen_count": rng.integers(0, 2),
            "url_digit_ratio": rng.uniform(0, 0.1),
            # HTTP (bỏ has_ssl, has_redirect khỏi train nhưng vẫn lưu để tính interaction)
            "has_ssl": 1, "has_redirect": rng.choice([0, 1], p=[0.5, 0.5]),
            "redirect_count": rng.integers(0, 3), "cross_domain_redirect": 0,
            "has_server_header": 1, "security_headers_count": rng.integers(2, 7),
            "response_time": rng.uniform(0.1, 2.0),
            # HTML
            "has_title": 1, "title_length": rng.integers(20, 80),
            "has_charset": 1, "has_meta_description": rng.choice([0, 1], p=[0.2, 0.8]),
            "meta_description_length": rng.integers(50, 200),
            "meta_count": rng.integers(3, 12),
            "form_count": rng.integers(0, 3),
            "has_login_form": rng.choice([0, 1], p=[0.75, 0.25]),
            "has_password_field": rng.choice([0, 1], p=[0.75, 0.25]),
            "has_input_fields": 1, "hidden_elements_count": rng.integers(0, 3),
            "iframe_count": rng.integers(0, 2),
            "domain_mismatch_score": 0.0, "favicon_domain_mismatch": 0,
            "external_link_ratio": rng.uniform(0.05, 0.4),
            "external_resource_ratio": rng.uniform(0.1, 0.5),
            "visible_text_ratio": rng.uniform(0.1, 0.4),
            "suspicious_keywords_in_content": rng.integers(0, 2),
            "financial_keywords_count": rng.integers(0, 3),
            "urgency_keywords_count": 0,
            "brand_impersonation_score": 0,
            "js_entropy": rng.uniform(2.5, 4.2),
            "domain_age_days": rng.integers(365, 5000),
            "whois_privacy_protected": 0, "whois_registrar_cheap": rng.choice([0, 1], p=[0.8, 0.2]),
            "whois_expiry_short": rng.choice([0, 1], p=[0.7, 0.3]), "whois_country_risk": 0,
            "link_count": rng.integers(20, 150),
            "text_length": rng.integers(500, 5000), "js_length": rng.integers(500, 15000),
        }

    def _phish_traditional():
        """Phishing kiểu cũ: domain lạ, no-SSL"""
        return {
            "label": 1,
            "tld_risk": rng.choice([0, 1], p=[0.3, 0.7]),
            "is_free_platform": 0,
            "has_ip_in_url": rng.choice([0, 1], p=[0.85, 0.15]),
            "has_at_in_url": rng.choice([0, 1], p=[0.9, 0.1]),
            "subdomain_depth": rng.integers(0, 5),
            "path_depth": rng.integers(0, 6), "has_port": rng.choice([0, 1], p=[0.9, 0.1]),
            "url_length": rng.integers(50, 200),
            "fp_subdomain_brand": 0, "fp_subdomain_susp": 0,
            "fp_subdomain_len": 0, "fp_path_brand": 0,
            "fp_has_login_form": 0, "fp_has_password": 0, "fp_brand_in_content": 0,
            "url_has_random_subdomain": rng.choice([0, 1], p=[0.6, 0.4]),
            "url_hyphen_count": rng.integers(1, 6),
            "url_digit_ratio": rng.uniform(0.05, 0.3),
            "has_ssl": rng.choice([0, 1], p=[0.45, 0.55]),
            "has_redirect": rng.choice([0, 1], p=[0.4, 0.6]),
            "redirect_count": rng.integers(0, 4), "cross_domain_redirect": rng.choice([0, 1]),
            "has_server_header": rng.choice([0, 1], p=[0.4, 0.6]),
            "security_headers_count": rng.integers(0, 2),
            "response_time": rng.uniform(0.1, 3.0),
            "has_title": rng.choice([0, 1], p=[0.2, 0.8]), "title_length": rng.integers(0, 50),
            "has_charset": rng.choice([0, 1], p=[0.4, 0.6]),
            "has_meta_description": rng.choice([0, 1], p=[0.6, 0.4]),
            "meta_description_length": rng.integers(0, 80),
            "meta_count": rng.integers(0, 6),
            "form_count": rng.integers(1, 4),
            "has_login_form": rng.choice([0, 1], p=[0.2, 0.8]),
            "has_password_field": rng.choice([0, 1], p=[0.1, 0.9]),
            "has_input_fields": 1, "hidden_elements_count": rng.integers(1, 8),
            "iframe_count": rng.integers(0, 4),
            "domain_mismatch_score": rng.uniform(0, 0.8),
            "favicon_domain_mismatch": rng.choice([0, 1], p=[0.4, 0.6]),
            "external_link_ratio": rng.uniform(0.2, 0.9),
            "external_resource_ratio": rng.uniform(0.3, 1.0),
            "visible_text_ratio": rng.uniform(0.02, 0.25),
            "suspicious_keywords_in_content": rng.integers(2, 10),
            "financial_keywords_count": rng.integers(1, 6),
            "urgency_keywords_count": rng.integers(1, 5),
            "brand_impersonation_score": rng.integers(1, 5),
            "js_entropy": rng.uniform(3.5, 5.5),
            "domain_age_days": rng.integers(0, 365),
            "whois_privacy_protected": rng.choice([0, 1], p=[0.25, 0.75]),
            "whois_registrar_cheap": rng.choice([0, 1], p=[0.3, 0.7]),
            "whois_expiry_short": rng.choice([0, 1], p=[0.3, 0.7]),
            "whois_country_risk": rng.choice([0, 1], p=[0.5, 0.5]),
            "link_count": rng.integers(0, 30),
            "text_length": rng.integers(100, 3000), "js_length": rng.integers(50, 5000),
        }

    def _phish_free_platform():
        """
        [NEW v3] Phishing trên free platform — kiểu phishing hiện đại 2024-2025
        Đặc điểm: SSL=1, security_headers cao (của platform), subdomain có brand/susp words
        Model cũ bị miss 100% loại này vì học shortcut SSL
        """
        has_brand_sub = rng.choice([True, False], p=[0.55, 0.45])
        has_susp_sub  = rng.choice([True, False], p=[0.6, 0.4])
        has_login     = rng.choice([True, False], p=[0.8, 0.2])
        return {
            "label": 1,
            "tld_risk": 0,           # free platform dùng TLD hợp pháp
            "is_free_platform": 1,   # KEY signal
            "has_ip_in_url": 0, "has_at_in_url": 0,
            "subdomain_depth": rng.integers(1, 4),
            "path_depth": rng.integers(1, 5),
            "has_port": 0,
            "url_length": rng.integers(40, 120),
            # [KEY] Free-platform signals
            "fp_subdomain_brand": int(has_brand_sub),
            "fp_subdomain_susp":  int(has_susp_sub),
            "fp_subdomain_len":   rng.integers(10, 35) if has_brand_sub or has_susp_sub else rng.integers(5, 15),
            "fp_path_brand":      rng.choice([0, 1], p=[0.4, 0.6]),
            "fp_has_login_form":  int(has_login),
            "fp_has_password":    rng.choice([0, 1], p=[0.2, 0.8]) if has_login else 0,
            "fp_brand_in_content":rng.choice([0, 1], p=[0.3, 0.7]),
            "url_has_random_subdomain": rng.choice([0, 1], p=[0.6, 0.4]),
            "url_hyphen_count":   rng.integers(1, 5),
            "url_digit_ratio":    rng.uniform(0.0, 0.15),
            # SSL = 1 (đây là lý do model cũ bị miss!)
            "has_ssl": 1,
            "has_redirect": rng.choice([0, 1], p=[0.3, 0.7]),
            "redirect_count": rng.integers(0, 2),
            "cross_domain_redirect": rng.choice([0, 1], p=[0.7, 0.3]),
            "has_server_header": 1,
            "security_headers_count": rng.integers(2, 6),  # platform thêm tự động
            "response_time": rng.uniform(0.2, 2.0),
            "has_title": 1,
            "title_length": rng.integers(15, 60),
            "has_charset": 1,
            "has_meta_description": rng.choice([0, 1], p=[0.5, 0.5]),
            "meta_description_length": rng.integers(0, 100),
            "meta_count": rng.integers(2, 10),
            "form_count": int(has_login) + rng.integers(0, 2),
            "has_login_form": int(has_login),
            "has_password_field": rng.choice([0, 1], p=[0.15, 0.85]) if has_login else 0,
            "has_input_fields": 1,
            "hidden_elements_count": rng.integers(0, 5),
            "iframe_count": rng.integers(0, 2),
            "domain_mismatch_score": rng.uniform(0, 0.5),
            "favicon_domain_mismatch": rng.choice([0, 1], p=[0.5, 0.5]),
            "external_link_ratio": rng.uniform(0.1, 0.6),
            "external_resource_ratio": rng.uniform(0.4, 0.95),  # load từ CDN của platform
            "visible_text_ratio": rng.uniform(0.05, 0.3),
            "suspicious_keywords_in_content": rng.integers(1, 8),
            "financial_keywords_count": rng.integers(0, 5),
            "urgency_keywords_count": rng.integers(0, 4),
            "brand_impersonation_score": rng.integers(1, 5),
            "js_entropy": rng.uniform(2.5, 5.0),
            "domain_age_days": rng.integers(0, 3650),  # platform domain lâu năm!
            "whois_privacy_protected": 0,
            "whois_registrar_cheap": 0,
            "whois_expiry_short": 0,
            "whois_country_risk": 0,
            "link_count": rng.integers(5, 80),
            "text_length": rng.integers(200, 4000),
            "js_length": rng.integers(1000, 50000),  # platform JS rất nhiều
        }

    for _ in range(half):
        rows.append(_legit_row())

    # [v3] 40% phishing là free-platform type, 60% traditional
    for i in range(half):
        if rng.random() < 0.40:
            rows.append(_phish_free_platform())
        else:
            rows.append(_phish_traditional())

    df = pd.DataFrame(rows).sample(frac=1, random_state=42).reset_index(drop=True)
    df["status_code"] = 200
    df["is_html"]     = 1
    df["crawl_error"] = ""
    print(f"  Synthetic: {len(df):,} rows ({half:,}/class)")
    fp_count = df[(df["label"]==1) & (df["is_free_platform"]==1)].shape[0]
    print(f"  Free-platform phishing: {fp_count} ({fp_count/half*100:.0f}%)")
    return df

# PHẦN 4: LEAKAGE CHECK

def check_leakage(df_feat: pd.DataFrame, feat_cols: List[str],
                  threshold: float = 40.0) -> List[str]:
    """
    Loại features mà legit > phishing với diff > threshold%.
    [FIX v4] Giảm threshold 8040%: loại sớm features bị ngược chiều trong data thật.
    Ví dụ: hidden_elements_count, iframe_count, brand_impersonation_score đều
    cao hơn ở legit hơn phishing  model học ngược, tăng FPR.
    URL-based features và fp_* features được bảo vệ khỏi auto-remove.
    """
    y = df_feat["label"] if "label" in df_feat.columns else None
    if y is None:
        return feat_cols

    # Features được bảo vệ — không auto-remove dù bị reversed
    protected = set(URL_FEATURES) | {
        "has_ssl", "security_headers_count",
        "fp_risk_score", "ssl_mismatch_risk",
        # js features: đã có js_large_legit_signal xử lý chiều ngược đúng hơn
        "js_length_log", "js_entropy", "js_large_legit_signal",
    }

    print(f"\n[LEAKAGE CHECK] threshold={threshold:.0f}%")
    print(f"  {'Feature':<42} {'Phish':>8} {'Legit':>8} {'Diff%':>8}  Status")
    print(f"  {'─'*74}")

    remove = []
    rows = []
    for f in feat_cols:
        if f not in df_feat.columns:
            continue
        m1 = df_feat[y == 1][f].mean()
        m0 = df_feat[y == 0][f].mean()
        denom = max(abs(m0), abs(m1), 1e-8)
        diff  = abs(m1 - m0) / denom * 100
        rows.append((f, m1, m0, diff))

    rows.sort(key=lambda x: -x[3])
    for f, m1, m0, diff in rows[:40]:
        is_protected = f in protected
        should_remove = (diff > threshold and m0 > m1 and not is_protected)
        icon = "" if should_remove else ("" if diff > 30 else "  ")
        direction = "phish>legit" if m1 >= m0 else "legit>phish"
        prot_tag  = "[PROT]" if is_protected else ""
        print(f"  {icon} {f:<40} {m1:>8.3f} {m0:>8.3f} {diff:>+8.1f}%  {direction} {prot_tag}")
        if should_remove:
            remove.append(f)

    if remove:
        print(f"\n  Auto-remove {len(remove)} features: {remove}")
        feat_cols = [f for f in feat_cols if f not in remove]
        print(f"   Còn {len(feat_cols)} features")
    else:
        print(f"   Không có feature nào bị loại")

    return feat_cols

# PHẦN 5: SAMPLE WEIGHTS

def compute_weights(df: pd.DataFrame, df_feat: pd.DataFrame) -> np.ndarray:
    """
    [v3] Upweight mạnh hơn cho free-platform phishing vì dataset underrepresent.
    """
    w = np.ones(len(df))

    # [NEW v3] Free-platform phishing × 3.0 — underrepresented trong training data
    if "is_free_platform" in df_feat.columns:
        fp_mask = (df["label"] == 1) & (df_feat["is_free_platform"] == 1)
        w[fp_mask.values] = 3.0

    # [NEW v3] Free-platform phishing có brand/susp — loại khó nhất × 3.5
    if all(c in df_feat.columns for c in ["fp_subdomain_brand", "fp_has_login_form"]):
        fp_brand_mask = (
            (df["label"] == 1) &
            (df_feat["is_free_platform"] == 1) &
            ((df_feat["fp_subdomain_brand"] == 1) | (df_feat["fp_has_login_form"] == 1))
        )
        w[fp_brand_mask.values] = 3.5

    # Pro phishing (SSL + ít keyword) × 2.0
    if all(c in df_feat.columns for c in ["has_ssl", "suspicious_keywords_in_content"]):
        pro_mask = (
            (df["label"] == 1) &
            (df_feat.get("has_ssl", pd.Series(0, index=df.index)) == 1) &
            (df_feat["suspicious_keywords_in_content"] < 2) &
            (df_feat["is_free_platform"] == 0)
        )

        w[pro_mask.values] = np.maximum(w[pro_mask.values], 2.0)

    # Very new domain × 1.6
    if "is_very_new_domain" in df_feat.columns:
        new_mask = (df["label"] == 1) & (df_feat["is_very_new_domain"] == 1)
        w[new_mask.values] = np.maximum(w[new_mask.values], 1.6)

    return w

# PHẦN 6: MODELS

def build_xgboost(n0: int, n1: int) -> xgb.XGBClassifier:
    return xgb.XGBClassifier(
        n_estimators=700,
        max_depth=5,            # [v3] tăng từ 45 để học fp_* interaction phức tạp hơn
        learning_rate=0.02,
        subsample=0.75,
        colsample_bytree=0.70,
        colsample_bylevel=0.65,
        scale_pos_weight=n0 / max(n1, 1),
        reg_alpha=3.0,
        reg_lambda=6.0,
        min_child_weight=8,     # [v3] giảm từ 208 để học từ ít free-platform samples
        gamma=0.3,
        max_delta_step=1,
        random_state=42,
        verbosity=0,
        n_jobs=-1,
        tree_method="hist",
        eval_metric="logloss",
    )

def build_mlp() -> MLPClassifier:
    # [FIX v4] MLPClassifier không hỗ trợ class_weight.
    # Thay bằng: alpha tăng 0.010.05 (L2 regularization) + balanced sample_weight
    # khi gọi fit() — xem hàm make_mlp_sample_weight() bên dưới.
    return MLPClassifier(
        hidden_layer_sizes=(128, 64, 32),
        activation="relu",
        solver="adam",
        alpha=0.05,             # tăng từ 0.01  0.05 (L2 regularization mạnh hơn)
        batch_size=128,
        learning_rate="adaptive",
        learning_rate_init=0.001,
        max_iter=500,
        early_stopping=True,
        validation_fraction=0.15,
        n_iter_no_change=20,
        random_state=42,
        verbose=False,
    )

def make_mlp_sample_weight(y: pd.Series) -> np.ndarray:
    """
    [FIX v4] Tạo balanced sample_weight cho MLP thủ công (thay thế class_weight="balanced").
    MLPClassifier không có class_weight nên phải tính tay:
      weight_class_i = n_samples / (n_classes * n_samples_class_i)
    Kết quả: legit và phishing đóng góp tổng loss bằng nhau, MLP không bị bias.
    """
    y_arr = np.array(y)
    n = len(y_arr)
    n0 = (y_arr == 0).sum()
    n1 = (y_arr == 1).sum()
    w0 = n / (2.0 * n0)   # weight cho legit
    w1 = n / (2.0 * n1)   # weight cho phishing
    return np.where(y_arr == 1, w1, w0)

# PHẦN 7: THRESHOLD

def find_threshold(proba: np.ndarray, y: pd.Series,
                   recall_weight: float = 1.5) -> float:
    # [FIX v4] recall_weight mặc định giữ 1.5 nhưng argparse default giảm xuống 1.2
    # để bớt thiên về phishing, giảm FPR trên legit URL
    best_t, best_score = 0.5, 0.0
    for t in np.arange(0.20, 0.80, 0.01):
        pred = (proba >= t).astype(int)
        rec  = recall_score(y, pred, zero_division=0)
        prec = precision_score(y, pred, zero_division=0)
        if prec + rec < 1e-6:
            continue
        fb = (1 + recall_weight**2) * prec * rec / (recall_weight**2 * prec + rec)
        if fb > best_score:
            best_score, best_t = fb, t
    return best_t if best_score > 0 else 0.50

def compute_dual_threshold(proba: np.ndarray, y: pd.Series) -> Tuple[float, float]:
    # [FIX v4] t_safe target FPR ≤ 3% thay vì ≤ 5%
    # Lý do: FPR 5% quá cao cho ứng dụng thực tế, legit URL bị block 1/20 lần
    t_safe = 0.35
    for t in np.arange(0.15, 0.80, 0.01):
        fpr = ((proba >= t) & (y == 0)).sum() / max((y == 0).sum(), 1)
        if fpr <= 0.03:          # [FIX v4] giảm FPR target 5%  3%
            t_safe = t
            break

    t_danger = 0.65
    for t in np.arange(0.85, 0.30, -0.01):
        fnr = ((proba < t) & (y == 1)).sum() / max((y == 1).sum(), 1)
        if fnr <= 0.10:
            t_danger = t
            break

    if t_safe >= t_danger:
        mid      = (t_safe + t_danger) / 2
        t_safe   = round(mid - 0.05, 2)
        t_danger = round(mid + 0.05, 2)

    return float(round(t_safe, 2)), float(round(t_danger, 2))

# PHẦN 8: EVALUATION

def print_metrics(proba: np.ndarray, y: pd.Series,
                  threshold: float, name: str) -> dict:
    pred = (proba >= threshold).astype(int)
    auc  = roc_auc_score(y, proba)
    f1   = f1_score(y, pred, zero_division=0)
    rec  = recall_score(y, pred, zero_division=0)
    prec = precision_score(y, pred, zero_division=0)
    acc  = accuracy_score(y, pred)
    fpr  = (pred[y == 0] == 1).mean()
    fnr  = (pred[y == 1] == 0).mean()
    cm   = confusion_matrix(y, pred)

    print(f"\n{'═'*60}")
    print(f"  {name}")
    print(f"{'═'*60}")
    print(f"  AUC-ROC   : {auc:.4f}")

    if acc > 0.93:
        flag = "    > 93%  kiểm tra leakage (has_ssl loại chưa?)"
    elif acc >= 0.75:
        flag = "   Realistic range (75–93%)"
    else:
        flag = "    < 75%  cần thêm data hoặc features"
    print(f"  Accuracy  : {acc:.4f}{flag}")
    print(f"  F1-Score  : {f1:.4f}")
    print(f"  Recall    : {rec:.4f}   phát hiện phishing")
    print(f"  Precision : {prec:.4f}")
    print(f"  FPR       : {fpr:.2%}   legit bị block nhầm")
    print(f"  FNR       : {fnr:.2%}   phishing bỏ lọt")
    print(f"  Threshold : {threshold:.2f}")

    tn, fp, fn, tp = cm.ravel()
    print(f"\n  Confusion Matrix:")
    print(f"                  Predict SAFE    Predict PHISH")
    print(f"  Real SAFE         {tn:8d}        {fp:8d}")
    print(f"  Real PHISH        {fn:8d}        {tp:8d}")
    print(f"\n  FN (bỏ lọt): {fn}  |  FP (block nhầm): {fp}")

    return {
        "auc": float(auc), "f1": float(f1), "recall": float(rec),
        "precision": float(prec), "accuracy": float(acc),
        "fpr": float(fpr), "fnr": float(fnr),
        "threshold": float(threshold),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
    }

# PHẦN 9: SHAP

def export_shap(xgb_model, X_test: pd.DataFrame, y_test: pd.Series,
                feat_cols: List[str], proba: np.ndarray,
                threshold: float, output_dir: str):
    try:
        import shap
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("\n[SHAP] pip install shap matplotlib")
        return

    xai_dir = os.path.join(output_dir, "xai")
    os.makedirs(xai_dir, exist_ok=True)
    print(f"\n[SHAP]  {xai_dir}/")

    X_c = X_test[feat_cols].fillna(0).astype(np.float64)
    try:
        explainer = shap.TreeExplainer(xgb_model)
        sv = explainer.shap_values(X_c)
        if isinstance(sv, list):
            sv = sv[1] if len(sv) > 1 else sv[0]

        mean_abs = np.abs(sv).mean(axis=0)
        imp_df = pd.DataFrame({
            "feature":     feat_cols,
            "mean_abs_shap": mean_abs,
            "explanation": [FEATURE_VN.get(f, f) for f in feat_cols],
        }).sort_values("mean_abs_shap", ascending=False)
        imp_df.to_csv(os.path.join(xai_dir, "feature_importance.csv"), index=False)

        fig, ax = plt.subplots(figsize=(12, 9))
        top20 = imp_df.head(20)
        colors = ["#c0392b" if "" in e else "#e67e22" if "️" in e else "#2980b9"
                  for e in top20["explanation"]]
        bars = ax.barh(range(len(top20)), top20["mean_abs_shap"], color=colors, alpha=0.85)
        ax.set_yticks(range(len(top20)))
        ax.set_yticklabels(top20["feature"], fontsize=9)
        ax.invert_yaxis()
        ax.set_xlabel("Mean |SHAP value|")
        ax.set_title("Feature Importance (SHAP) — BachPhu Phishing Detector v8\n"
                     "[v3 fix: has_ssl removed, free-platform features added]")
        for bar, val in zip(bars, top20["mean_abs_shap"]):
            ax.text(bar.get_width() + 0.001, bar.get_y() + bar.get_height()/2,
                    f"{val:.4f}", va="center", fontsize=8)
        plt.tight_layout()
        plt.savefig(os.path.join(xai_dir, "shap_global_bar.png"), dpi=150, bbox_inches="tight")
        plt.close()
        print(f"   feature_importance.csv, shap_global_bar.png")
        print(f"\n  Top-5 SHAP:")
        for i, row in imp_df.head(5).iterrows():
            bar = "█" * int(row["mean_abs_shap"] / imp_df["mean_abs_shap"].max() * 25)
            print(f"    {feat_cols.index(row['feature'])+1:>2}. {row['feature']:<42} {row['mean_abs_shap']:.4f}  {bar}")
    except Exception as e:
        print(f"  SHAP error: {e}")

# PHẦN 10: MAIN PIPELINE

def main(input_path: str, output_dir: str, recall_weight: float = 1.5):
    print("=" * 65)
    print("  BachPhu Phishing Detector v8")
    print("  XGBoost + MLP Ensemble | No SSL shortcut | Free-platform aware")
    print("  Target: AUC 0.85–0.92 | Accuracy 75–88% (realistic)")
    print("=" * 65)
    t_start = time.time()

    # ── Load ───────────────────────────────────────────────────────────────
    if input_path and os.path.exists(input_path):
        df_raw = load_and_clean(input_path)
    else:
        print(f"\n  '{input_path}' không tìm thấy  dùng synthetic demo v3")
        df_raw = make_synthetic_demo(n=10000)

    if len(df_raw) < 400:
        print(" Cần ít nhất 400 rows")
        sys.exit(1)

    # ── Feature Engineering ────────────────────────────────────────────────
    print("\n[FEATURES] Engineering...")
    df_feat = build_features(df_raw)
    feat_cols = get_feature_columns(df_feat)
    print(f"  Candidates: {len(feat_cols)} features")
    print(f"  [v3] Đã loại: has_ssl, has_redirect, redirect_count, "
          f"cross_domain_redirect, security_headers_count")

    # ── Leakage Check ──────────────────────────────────────────────────────
    df_feat_labeled = df_feat.copy()
    df_feat_labeled["label"] = df_raw["label"].values
    feat_cols = check_leakage(df_feat_labeled, feat_cols, threshold=40.0)

    url_n  = len([f for f in feat_cols if f in URL_FEATURES])
    http_n = len([f for f in feat_cols if f in HTTP_FEATURES])
    html_n = len([f for f in feat_cols if f in HTML_FEATURES])
    eng_n  = len([f for f in feat_cols if f in ENGINEERED_FEATURES])
    fp_n   = len([f for f in feat_cols if f.startswith("fp_")])
    print(f"\n  Features ({len(feat_cols)} total):")
    print(f"    URL={url_n} (fp_*={fp_n})  HTTP={http_n}  HTML={html_n}  Engineered={eng_n}")

    # ── Sample Weights ─────────────────────────────────────────────────────
    sw = compute_weights(df_raw, df_feat)
    fp_heavy = (sw >= 3.0).sum()
    pro_heavy = ((sw >= 2.0) & (sw < 3.0)).sum()
    print(f"\n[WEIGHTS] FP phishing (×3.0+): {fp_heavy:,}  "
          f"Pro phishing (×2.0): {pro_heavy:,}")

    # ── Prepare X, y ──────────────────────────────────────────────────────
    X = df_feat[feat_cols].fillna(0).astype(float)
    y = df_raw["label"]
    print(f"\n[DATASET] X={X.shape}  label={y.value_counts().to_dict()}")

    # ── Train/Holdout split ────────────────────────────────────────────────
    X_dev, X_hold, y_dev, y_hold, sw_dev, _ = train_test_split(
        X, y, sw, test_size=0.20, random_state=17, stratify=y
    )
    print(f"[SPLIT] Dev={len(X_dev):,}  Holdout={len(X_hold):,}")
    sw_dev = np.array(sw_dev)

    # ── 5-fold CV ──────────────────────────────────────────────────────────
    print("\n[CV] 5-fold Stratified Cross Validation...")
    cv  = StratifiedKFold(n_splits=5, shuffle=True, random_state=7)
    cvr = {m: [] for m in ["xgb_auc", "mlp_auc", "ens_auc", "ens_f1",
                             "ens_acc", "recall", "precision", "fpr", "fnr"]}
    cv_thresholds = []

    for fi, (tr_idx, te_idx) in enumerate(cv.split(X_dev, y_dev)):
        X_tr, X_te = X_dev.iloc[tr_idx], X_dev.iloc[te_idx]
        y_tr, y_te = y_dev.iloc[tr_idx], y_dev.iloc[te_idx]
        sw_tr = sw_dev[tr_idx]

        X_tr_in, X_val, y_tr_in, y_val, sw_in, _ = train_test_split(
            X_tr, y_tr, sw_tr, test_size=0.15, random_state=fi, stratify=y_tr
        )

        sc = StandardScaler()
        Xin_s  = sc.fit_transform(X_tr_in)
        Xval_s = sc.transform(X_val)
        Xte_s  = sc.transform(X_te)

        n0, n1 = (y_tr_in == 0).sum(), (y_tr_in == 1).sum()

        xm = build_xgboost(n0, n1)
        xm.fit(X_tr_in, y_tr_in, sample_weight=sw_in)

        mm = build_mlp()
        # [FIX v4] balanced sample_weight thủ công (MLPClassifier không có class_weight)
        mm.fit(Xin_s, y_tr_in, sample_weight=make_mlp_sample_weight(y_tr_in))

        xp_v = xm.predict_proba(X_val)[:, 1]
        mp_v = mm.predict_proba(Xval_s)[:, 1]
        ep_v = 0.70 * xp_v + 0.30 * mp_v   # [FIX v4] đồng bộ với feature_info (0.7/0.3)
        t    = find_threshold(ep_v, y_val, recall_weight)
        cv_thresholds.append(t)

        xp = xm.predict_proba(X_te)[:, 1]
        mp = mm.predict_proba(Xte_s)[:, 1]
        ep = 0.70 * xp + 0.30 * mp
        pr = (ep >= t).astype(int)

        cvr["xgb_auc"].append(roc_auc_score(y_te, xp))
        cvr["mlp_auc"].append(roc_auc_score(y_te, mp))
        cvr["ens_auc"].append(roc_auc_score(y_te, ep))
        cvr["ens_f1"].append(f1_score(y_te, pr, zero_division=0))
        cvr["ens_acc"].append(accuracy_score(y_te, pr))
        cvr["recall"].append(recall_score(y_te, pr, zero_division=0))
        cvr["precision"].append(precision_score(y_te, pr, zero_division=0))
        cvr["fpr"].append((pr[y_te == 0] == 1).mean())
        cvr["fnr"].append((pr[y_te == 1] == 0).mean())

        print(
            f"  Fold {fi+1}: XGB={cvr['xgb_auc'][-1]:.4f}  "
            f"ENS={cvr['ens_auc'][-1]:.4f}  "
            f"F1={cvr['ens_f1'][-1]:.4f}  "
            f"Acc={cvr['ens_acc'][-1]:.4f}  "
            f"FNR={cvr['fnr'][-1]:.1%}  t={t:.2f}"
        )

    best_threshold = float(np.median(cv_thresholds))
    print(f"\n  CV thresholds: {[round(t, 2) for t in cv_thresholds]}")
    print(f"   Best threshold (median): {best_threshold:.2f}")
    print(f"\n  CV Mean ± Std:")
    for k, v in cvr.items():
        a = np.array(v)
        print(f"    {k:<14}: {a.mean():.4f} ± {a.std():.4f}")

    # ── Train final model ──────────────────────────────────────────────────
    print("\n[FINAL] Training trên toàn bộ dev set...")
    scaler_f  = StandardScaler()
    X_dev_s   = scaler_f.fit_transform(X_dev)
    n0f, n1f  = (y_dev == 0).sum(), (y_dev == 1).sum()
    xgb_final = build_xgboost(n0f, n1f)
    xgb_final.fit(X_dev, y_dev, sample_weight=sw_dev)
    mlp_final = build_mlp()
    # [FIX v4] balanced sample_weight thủ công cho MLP
    mlp_final.fit(X_dev_s, y_dev, sample_weight=make_mlp_sample_weight(y_dev))

    # ── Holdout eval ───────────────────────────────────────────────────────
    X_hold_s = scaler_f.transform(X_hold)
    p_xgb    = xgb_final.predict_proba(X_hold)[:, 1]
    p_mlp    = mlp_final.predict_proba(X_hold_s)[:, 1]
    p_ens    = 0.70 * p_xgb + 0.30 * p_mlp   # [FIX v4] đồng bộ 0.7/0.3

    metrics = print_metrics(p_ens, y_hold, best_threshold,
                            "ENSEMBLE v8 — HOLDOUT SET")

    t_safe, t_danger = compute_dual_threshold(p_ens, y_hold)
    print(f"\n[DUAL THRESHOLD]")
    print(f"  t_safe   = {t_safe:.2f}  (score < này  AN TOÀN, FPR ≤ 5%)")
    print(f"  t_danger = {t_danger:.2f}  (score ≥ này  PHISHING, FNR ≤ 10%)")
    print(f"  Vùng [{t_safe:.2f}, {t_danger:.2f}]  KHÔNG CHẮC")

    # ── Overfitting check ──────────────────────────────────────────────────
    cv_auc   = np.mean(cvr["ens_auc"])
    hold_auc = metrics["auc"]
    gap      = cv_auc - hold_auc
    print(f"\n[OVERFIT] CV AUC={cv_auc:.4f}  Holdout={hold_auc:.4f}  Gap={gap:+.4f}")
    if gap > 0.05:
        print(f"    Gap > 0.05  overfit! Tăng regularization / thêm data")
    elif hold_auc > 0.93:
        print(f"    Holdout > 0.93  kiểm tra leakage (has_ssl còn trong features?)")
    else:
        print(f"   Generalization OK — model buộc học real signals")

    # ── Feature importance ─────────────────────────────────────────────────
    print("\n[IMPORTANCE] Top 20 (XGBoost):")
    imp = pd.Series(xgb_final.feature_importances_, index=feat_cols).sort_values(ascending=False)
    for i, (fname, fval) in enumerate(imp.head(20).items(), 1):
        group = ("URL/FP" if fname in URL_FEATURES or fname.startswith("fp_")
                 else "HTTP" if fname in HTTP_FEATURES
                 else "HTML" if fname in HTML_FEATURES
                 else "ENG")
        bar = "█" * int(fval * 200)
        # Cảnh báo nếu has_ssl vẫn dominate
        warn = "  KIỂM TRA!" if fname == "has_ssl" and fval > 0.15 else ""
        print(f"  {i:>2}. [{group:6}] {fname:<42} {fval:.4f} {bar}{warn}")

    # ── SHAP ──────────────────────────────────────────────────────────────
    os.makedirs(output_dir, exist_ok=True)
    export_shap(xgb_final, X_hold, y_hold, feat_cols, p_ens, best_threshold, output_dir)

    # ── Save ───────────────────────────────────────────────────────────────
    print(f"\n[SAVE]  {output_dir}/")
    xgb_final.save_model(os.path.join(output_dir, "xgb_model.json"))
    joblib.dump(mlp_final,  os.path.join(output_dir, "mlp_model.pkl"))
    joblib.dump(scaler_f,   os.path.join(output_dir, "scaler.pkl"))
    joblib.dump(FEATURE_VN, os.path.join(output_dir, "shap_vi.pkl"))

    feature_info = {
        "version":        "v8_no_ssl_shortcut",
        "feature_names":  feat_cols,
        "feature_count":  len(feat_cols),
        "best_threshold": best_threshold,
        "threshold":      best_threshold,
        "t_safe":         t_safe,
        "t_danger":       t_danger,
        "recall_weight":  recall_weight,
        "cv_results":     {k: float(np.mean(v)) for k, v in cvr.items()},
        "cv_std":         {k: float(np.std(v)) for k, v in cvr.items()},
        "cv_auc":         float(cv_auc),
        "cv_f1":          float(np.mean(cvr["ens_f1"])),
        "ensemble_weights": {"xgb": 0.70, "mlp": 0.30},
        "architecture": {
            "xgboost": {"n_estimators": 700, "max_depth": 5,
                        "min_child_weight": 8, "reg_alpha": 3.0},
            "mlp": {"hidden_layer_sizes": [128, 64, 32], "alpha": 0.05,
                    "class_weight": "balanced"},
            "ensemble": "0.70 * XGBoost + 0.30 * MLP",
        },
        "feature_groups": {
            "url":        [f for f in feat_cols if f in URL_FEATURES],
            "http":       [f for f in feat_cols if f in HTTP_FEATURES],
            "html":       [f for f in feat_cols if f in HTML_FEATURES],
            "ratio":      [f for f in feat_cols if f in RATIO_FEATURES],
            "content":    [f for f in feat_cols if f in CONTENT_FEATURES],
            "whois":      [f for f in feat_cols if f in WHOIS_FEATURES],
            "engineered": [f for f in feat_cols if f in ENGINEERED_FEATURES],
        },
        "v3_fixes": [
            "REMOVED has_ssl (was 42% importance — SSL shortcut)",
            "REMOVED has_redirect (was 17% importance — redirect bias)",
            "REMOVED redirect_count, cross_domain_redirect, security_headers_count",
            "ADDED fp_subdomain_brand, fp_subdomain_susp, fp_subdomain_len",
            "ADDED fp_path_brand, fp_has_login_form, fp_has_password, fp_brand_in_content",
            "ADDED url_has_random_subdomain, url_hyphen_count, url_digit_ratio",
            "ADDED ssl_mismatch_risk (interaction, not raw SSL)",
            "ADDED fp_risk_score (composite free-platform signal)",
            "INCREASED sample weight: fp phishing x3.0, fp+brand x3.5",
            "INCREASED recall_weight: 1.31.5",
            "DECREASED min_child_weight: 208 (learn from few fp samples)",
            "EXPANDED FREE_PLATFORMS: 1050+ platforms",
        ],
        "v4_fixes": [
            "FIX domain_age_unknown penalty: 1.51.0 (15% legit bị phạt oan)",
            "FIX MLP class_weight=balanced (không còn bias predict phishing liên tục)",
            "FIX MLP alpha: 0.010.05 (tăng L2 regularization chống overfit)",
            "FIX MLP fit không dùng sample_weight (tránh double-count phishing weight)",
            "FIX ensemble weight đồng bộ: 0.65/0.350.70/0.30",
            "FIX recall_weight default: 1.51.2 (bớt bias phishing, giảm FPR)",
            "FIX t_safe target FPR: 5%3% (tighter safe zone)",
            "ADD js_large_legit_signal: js>30KB = legit signal (đảo ngược js bias)",
        ],
    }
    with open(os.path.join(output_dir, "feature_info.json"), "w", encoding="utf-8") as f:
        json.dump(feature_info, f, indent=2, ensure_ascii=False)

    metrics.update({
        "cv_auc": float(cv_auc),
        "cv_f1":  float(np.mean(cvr["ens_f1"])),
        "cv_acc": float(np.mean(cvr["ens_acc"])),
        "cv_fnr": float(np.mean(cvr["fnr"])),
        "cv_fpr": float(np.mean(cvr["fpr"])),
        "t_safe": t_safe, "t_danger": t_danger,
        "n_features": len(feat_cols),
    })
    with open(os.path.join(output_dir, "model_metadata.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2, ensure_ascii=False)

    elapsed = time.time() - t_start

    # ── Summary ────────────────────────────────────────────────────────────
    print(f"\n{'═'*65}")
    print(f"  KẾT QUẢ — BachPhu Phishing Detector v8")
    print(f"{'═'*65}")
    print(f"  5-fold CV:")
    print(f"    AUC    : {cv_auc:.4f} ± {np.std(cvr['ens_auc']):.4f}")
    print(f"    F1     : {np.mean(cvr['ens_f1']):.4f} ± {np.std(cvr['ens_f1']):.4f}")
    print(f"    Acc    : {np.mean(cvr['ens_acc']):.4f} ± {np.std(cvr['ens_acc']):.4f}")
    print(f"    FNR    : {np.mean(cvr['fnr']):.2%}  (phishing bỏ lọt)")
    print(f"    FPR    : {np.mean(cvr['fpr']):.2%}  (legit bị block nhầm)")
    print(f"\n  Holdout (unseen 20%):")
    print(f"    AUC    : {metrics['auc']:.4f}")
    print(f"    F1     : {metrics['f1']:.4f}")
    print(f"    Acc    : {metrics['accuracy']:.4f}")
    print(f"    Recall : {metrics['recall']:.4f}")
    print(f"\n  Thresholds:")
    print(f"    best   : {best_threshold:.2f}")
    print(f"    t_safe : {t_safe:.2f}  (AN TOÀN)")
    print(f"    t_danger:{t_danger:.2f}  (PHISHING)")
    print(f"\n  Features   : {len(feat_cols)}")
    print(f"  Model dir  : {output_dir}/")
    print(f"  Train time : {elapsed:.1f}s")
    print(f"{'═'*65}")

    acc_val = metrics["accuracy"]
    if acc_val > 0.93:
        print(f"\n    Accuracy {acc_val:.1%} > 93% — has_ssl vẫn còn trong features?")
        print(f"     Chạy lại và kiểm tra [IMPORTANCE] top features")
    elif 0.75 <= acc_val <= 0.93:
        print(f"\n   Accuracy {acc_val:.1%} — realistic, model học real signals")
    else:
        print(f"\n    Accuracy {acc_val:.1%} < 75% — cần thêm data free-platform")

    return {
        "feat_cols": feat_cols, "xgb_final": xgb_final,
        "mlp_final": mlp_final, "scaler": scaler_f,
        "best_threshold": best_threshold, "cv_auc": cv_auc,
        "holdout_metrics": metrics,
    }

# ENTRY POINT

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="BachPhu Phishing Detector v8 — No SSL shortcut, Free-platform aware"
    )
    parser.add_argument("--input",  default="data/web_features/web_features_clean.csv",
                        help="CSV từ collect_final.py")
    parser.add_argument("--output", default="models/model_v8",
                        help="Output dir (default: models/model_v8)")
    parser.add_argument("--recall-weight", type=float, default=1.2,
                        help="Recall weight cho threshold (default: 1.2, giảm từ 1.5 để bớt FPR)")
    parser.add_argument("--demo", action="store_true",
                        help="Chạy với synthetic demo data v3 (40%% free-platform phishing)")
    args = parser.parse_args()

    main(
        input_path    = "" if args.demo else args.input,
        output_dir    = args.output,
        recall_weight = args.recall_weight,
    )