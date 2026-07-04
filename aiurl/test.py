import os, sys, re, json, math, warnings, argparse, time
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
import joblib
import xgboost as xgb
from urllib.parse import urlparse
from collections import Counter

try:
    import requests
    from requests.exceptions import RequestException
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False
    print("[WARN] requests chưa cài  sẽ dùng urllib (ít tính năng hơn)")

try:
    from bs4 import BeautifulSoup
    BS4_OK = True
except ImportError:
    BS4_OK = False
    print("[WARN] beautifulsoup4 chưa cài  HTML features sẽ bằng 0")

# CONSTANTS (đồng bộ với train_v4.py / model_v6)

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

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}

# SHAP tiếng Việt (đồng bộ với train_v4.py / model_v6)
FEATURE_EXPLANATIONS = {
    "has_ssl":                        " Có chứng chỉ HTTPS (giảm rủi ro)",
    "login_no_ssl":                   " Form đăng nhập KHÔNG có HTTPS — RẤT nguy hiểm!",
    "form_without_ssl":               " Form nhập liệu không được bảo mật HTTPS",
    "ssl_mismatch_risk":              " Thiếu SSL kết hợp với dấu hiệu nguy hiểm",
    "login_hidden_combo":             " Form đăng nhập + nhiều phần tử ẩn — bẫy phishing!",
    "zero_links_but_form":            " Có form nhưng không có link — bất thường!",
    "has_login_form":                 "️  Có form đăng nhập",
    "has_password_field":             "️  Có ô nhập mật khẩu",
    "is_very_new_domain":             " Domain mới dưới 30 ngày — CỰC KỲ đáng ngờ!",
    "is_new_domain":                  " Domain 30-90 ngày tuổi — tương đối mới",
    "is_young_domain":                " Domain 90-365 ngày tuổi",
    "domain_age_unknown":             " Không tra được thông tin domain",
    "domain_age_risk_score":          " Điểm rủi ro tuổi domain (0-4)",
    "registration_risk_score":        " Nhiều dấu hiệu đăng ký domain để lừa đảo",
    "whois_privacy_protected":        " Đăng ký ẩn danh — chủ đang giấu thân phận",
    "whois_registrar_cheap":          " Dùng nhà đăng ký domain giá rẻ — mua bulk",
    "suspicious_keywords_in_content": "️  Có từ khóa đáng ngờ trong nội dung",
    "urgency_keywords_count":         " Từ ngữ tạo cảm giác gấp gáp (urgent, expire...)",
    "brand_impersonation_score":      " Giả mạo thương hiệu lớn trong nội dung",
    "js_entropy":                     " Độ phức tạp JS cao (có thể bị obfuscate)",
    "external_resource_ratio":        "️  Tỷ lệ tài nguyên từ domain khác",
    "external_link_ratio":            "️  Tỷ lệ link ra ngoài domain",
    "security_headers_count":         " Số lượng security headers HTTP",
    "js_length_log":                  " Độ dài JS (log scale)",
    "js_large_legit_signal":          " JS lớn >30KB — thường là site thật",
    "favicon_domain_mismatch":        " Icon tải từ domain khác — giả mạo!",
    "is_free_platform":               " Hosted trên nền tảng miễn phí",
    "fp_subdomain_brand":             " Subdomain giả mạo tên thương hiệu (microsoft365.weebly.com)",
    "fp_subdomain_susp":              " Subdomain chứa từ nghi ngờ trên free platform",
    "fp_subdomain_len":               " Subdomain dài bất thường trên free platform",
    "fp_path_brand":                  " Path chứa tên thương hiệu trên free platform",
    "fp_has_login_form":              " Login form trên free platform — rất đáng ngờ",
    "fp_has_password":                " Password field trên free platform",
    "fp_brand_in_content":            " Nội dung giả mạo thương hiệu trên free platform",
    "fp_risk_score":                  " Điểm rủi ro tổng hợp free-platform",
    "url_hyphen_count":               "️  Nhiều dấu gạch ngang trong domain",
    "url_digit_ratio":                "️  Tỷ lệ chữ số cao trong domain",
    "url_has_random_subdomain":       " Subdomain ngẫu nhiên (bafkrei123.ipfs.dweb.link)",
    "url_length_log":                 "️  URL dài bất thường",
    "tld_risk":                       " TLD nguy hiểm (.xyz/.top/.cc...)",
    "has_ip_in_url":                  " URL chứa địa chỉ IP",
    "subdomain_depth":                "️  Subdomain nhiều cấp bất thường",
    "high_ext_resource":              "️  Tải nhiều tài nguyên từ ngoài (>60%)",
}

# HELPER

def _char_entropy(s):
    if not s: return 0.0
    c = Counter(s); n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())

# HTML FETCHER

# ── Platform & Brand constants (cho post-processing) ─────────────
_FREE_PLATFORMS = {
    "weebly.com","weeblysite.com","wixsite.com","blogspot.com","wordpress.com",
    "blogger.com","tumblr.com","000webhostapp.com","pages.dev","netlify.app",
    "vercel.app","github.io","gitlab.io","glitch.me","replit.app",
    "web.app","firebaseapp.com","framer.app","webflow.io","cargo.site","carrd.co",
    "backblazeb2.com","b-cdn.net","run.place","contactsite.us",
    "gitbook.io","notion.site","ipfs.dweb.link","ipfs.io","cf-ipfs.com",
}
_ABUSE_PRONE = {
    "webflow.io","framer.app","workers.dev","pages.dev","gitbook.io",
    "notion.site","ipfs.dweb.link","ipfs.io","cf-ipfs.com",
    "backblazeb2.com","b-cdn.net","run.place","vercel.app","netlify.app","github.io",
}
_BRAND_KW_EXT = [
    "paypal","google","facebook","amazon","apple","microsoft","netflix",
    "instagram","dropbox","chase","wellsfargo","citibank","dhl","fedex",
    "linkedin","twitter","youtube","whatsapp","telegram","discord","tiktok",
    "shopee","lazada","ebay","roblox","steam","coinbase","binance",
    "metamask","trezor","ledger","docusign","adobe","att","verizon",
    "bankofamerica","capitalone","vietcombank","bidv","momo","zalopay",
]

def _is_free(netloc: str) -> int:
    return int(any(p in netloc for p in _FREE_PLATFORMS))

def _is_abuse(netloc: str) -> int:
    return int(any(p in netloc for p in _ABUSE_PRONE))

def _brand_in(s: str) -> int:
    return int(any(b in s for b in _BRAND_KW_EXT))

def adjust_score_postprocess(score: float, url: str, final_url: str,
                              has_redirect: int, has_login_form: int,
                              has_meta_description: int) -> float:
    """Post-processing rules bắt phishing trên free/abuse platforms."""
    from urllib.parse import urlparse as _up
    check = (final_url or url).lower()
    try:
        p = _up(check)
        netloc = p.netloc.lower()
        path   = p.path.lower()
    except Exception:
        return score

    is_free  = _is_free(netloc)
    is_abuse = _is_abuse(netloc)
    b_sub    = _brand_in(netloc)
    b_pth    = _brand_in(path)

    _IPFS = {"ipfs.dweb.link","ipfs.io","cf-ipfs.com"}

    # Rule 1: Brand trong subdomain của free/abuse platform  phishing chắc chắn
    if (is_free or is_abuse) and b_sub:
        score = max(score, 0.72)

    # Rule 2: Brand trong path của free platform  suspicious
    elif (is_free or is_abuse) and b_pth:
        score = max(score, 0.58)

    # Rule 3: Abuse platform + login form  credential harvesting
    elif is_abuse and has_login_form:
        score = max(score, 0.68)

    # Rule 4: IPFS + redirect  phishing pattern 2024
    if any(p in netloc for p in _IPFS) and has_redirect:
        score = max(score, 0.68)

    # Rule 5: Free platform + không có meta description  trang giả/blank
    elif is_free and not has_meta_description and score > 0.25:
        score = max(score, 0.48)

    return round(score, 4)

def fetch_html(url: str, timeout: int = 10):
    """Fetch HTML. Trả về (html_text, final_url, has_ssl, status_code, response_headers)."""
    if not url.startswith("http"):
        url = "https://" + url
    has_ssl = url.startswith("https://")
    try:
        if REQUESTS_OK:
            r = requests.get(
                url, headers=HEADERS, timeout=timeout,
                allow_redirects=True, verify=False
            )
            return r.text, r.url, r.url.startswith("https://"), r.status_code, dict(r.headers)
        else:
            import urllib.request
            req = urllib.request.Request(url, headers=HEADERS)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return (
                    resp.read().decode("utf-8", "ignore"),
                    resp.url,
                    resp.url.startswith("https://"),
                    resp.status,
                    dict(resp.headers),
                )
    except Exception:
        return "", url, has_ssl, 0, {}

# FEATURE EXTRACTION — đồng bộ với train_v4.py / model_v6

def _count_security_headers(headers: dict) -> int:
    """Đếm security headers theo danh sách chuẩn."""
    security_keys = {
        "strict-transport-security", "content-security-policy",
        "x-frame-options", "x-content-type-options",
        "referrer-policy", "permissions-policy", "x-xss-protection",
    }
    return sum(1 for k in headers if k.lower() in security_keys)

def _js_entropy(soup) -> float:
    if soup is None:
        return 0.0
    scripts = soup.find_all("script")
    js_text = " ".join(s.get_text() for s in scripts if not s.get("src"))
    if not js_text.strip():
        return 0.0
    return round(_char_entropy(js_text[:4000]), 3)

def extract_features(html: str, url: str, has_ssl: bool,
                     status_code: int, response_headers: dict,
                     response_time: float) -> dict:
    """
    Trích xuất toàn bộ BASE_CONTENT_FEATURES từ HTML + HTTP response.
    Kết quả là dict với key khớp chính xác với feature_names trong feature_info.json.
    """
    # Giá trị mặc định (tất cả = 0 / safe)
    feats = {
        # HTTP/TLS
        "has_ssl":                    int(has_ssl),
        "has_redirect":               0,
        "redirect_count":             0,
        "has_server_header":          int("server" in {k.lower() for k in response_headers}),
        "security_headers_count":     _count_security_headers(response_headers),
        "response_time":              round(response_time, 3),
        # HTML Structure
        "has_title":                  0,
        "has_charset":                0,
        "has_meta_description":       0,
        "form_count":                 0,
        "has_login_form":             0,
        "has_password_field":         0,
        "has_input_fields":           0,
        "hidden_elements_count":      0,
        "iframe_count":               0,
        "meta_count":                 0,
        "title_length":               0,
        # Resources
        "external_resource_ratio":    0.0,
        "visible_text_ratio":         0.0,
        # Content / Keywords
        "suspicious_keywords_in_content": 0,
        "financial_keywords_count":   0,
        "urgency_keywords_count":     0,
        "brand_impersonation_score":  0,
        "js_entropy":                 0.0,
        # WHOIS (không thể tra realtime  để mặc định = unknown)
        "domain_age_days":            -1,
        "whois_privacy_protected":    0,
        "whois_registrar_cheap":      0,
        "whois_expiry_short":         0,
        "whois_country_risk":         0,
        # URL platform features (đồng bộ train_v4)
        "is_free_platform":           0,
        "tld_risk":                   0,
        "has_ip_in_url":              0,
        "has_at_in_url":              0,
        "subdomain_depth":            0,
        "has_port":                   0,
        "url_length":                 0,
        "fp_subdomain_brand":         0,
        "fp_subdomain_susp":          0,
        "fp_subdomain_len":           0,
        "fp_path_brand":              0,
        "fp_has_login_form":          0,
        "fp_has_password":            0,
        "fp_brand_in_content":        0,
        "url_has_random_subdomain":   0,
        "url_hyphen_count":           0,
        "url_digit_ratio":            0.0,
        "external_link_ratio":        0.0,
        "favicon_domain_mismatch":    0,
        # Raw counts (dùng để tính engineered, không train trực tiếp)
        "_text_length":               0,
        "_content_length":            max(len(html), 1),
        "_script_count":              0,
        "_link_count":                0,
        "_js_length":                 0,
    }

    if not html:
        return feats

    parsed_url = urlparse(url)

    # Tính URL features từ URL string (đồng bộ train_v4 URL_FEATURES)
    _netloc = parsed_url.netloc.lower()
    _path   = parsed_url.path.lower()
    _parts  = _netloc.lstrip("www.").split(".")
    _tld    = _parts[-1] if _parts else ""
    _sub    = _parts[0] if len(_parts) > 2 else ""
    HIGH_RISK_TLDS = {
        "xyz","top","tk","ml","ga","cf","gq","pw","cc","su","buzz","icu",
        "live","online","site","club","info","biz","mobi","cam","work","link",
    }
    _BRAND_KW = [
        "paypal","google","facebook","amazon","apple","microsoft","netflix","instagram",
        "dropbox","chase","wellsfargo","citibank","dhl","fedex","linkedin","twitter",
        "youtube","whatsapp","telegram","discord","tiktok","shopee","lazada","ebay",
        "roblox","steam","coinbase","binance","vietcombank","bidv","momo","zalopay",
    ]
    _SUSP_W = ["login","secure","signin","account","verify","update","confirm","banking","wallet","password"]
    _brand_sub = int(any(b in _netloc for b in _BRAND_KW))
    _susp_sub  = int(any(w in _netloc for w in _SUSP_W))
    _brand_pth = int(any(b in _path for b in _BRAND_KW))
    is_fp = _is_free(_netloc)

    feats["tld_risk"]               = int(_tld in HIGH_RISK_TLDS)
    feats["is_free_platform"]       = is_fp
    feats["has_ip_in_url"]          = int(bool(re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', _netloc)))
    feats["has_at_in_url"]          = int("@" in url)
    feats["subdomain_depth"]        = max(len(_parts) - 2, 0)
    feats["has_port"]               = int(bool(parsed_url.port and parsed_url.port not in (80, 443)))
    feats["url_length"]             = len(url)
    feats["fp_subdomain_brand"]     = is_fp * _brand_sub
    feats["fp_subdomain_susp"]      = is_fp * _susp_sub
    feats["fp_subdomain_len"]       = is_fp * int(len(_sub) > 20)
    feats["fp_path_brand"]          = is_fp * _brand_pth
    feats["url_has_random_subdomain"] = int(len(_sub) > 12 and sum(c.isdigit() for c in _sub) > 3)
    feats["url_hyphen_count"]       = _netloc.count("-")
    feats["url_digit_ratio"]        = round(sum(c.isdigit() for c in _netloc) / max(len(_netloc), 1), 4)

    if not BS4_OK:
        # Fallback regex nếu không có BeautifulSoup
        feats["has_title"]         = int(bool(re.search(r"<title", html, re.I)))
        feats["has_charset"]       = int(bool(re.search(r"charset", html[:2000], re.I)))
        feats["has_password_field"]= int(bool(re.search(r'type=["\']?password', html, re.I)))
        feats["has_login_form"]    = int(bool(re.search(r'(login|signin|đăng.nhập)', html, re.I)))
        txt = re.sub(r"<[^>]+>", " ", html)
        feats["_text_length"]      = len(txt)
        feats["visible_text_ratio"]= round(len(txt) / max(len(html), 1), 4)
        lc = txt.lower()
        feats["urgency_keywords_count"]         = sum(1 for w in URGENCY_WORDS if w in lc)
        feats["suspicious_keywords_in_content"] = sum(1 for w in SUSPICIOUS_CONTENT_WORDS if w in lc)
        feats["financial_keywords_count"]       = sum(1 for w in FINANCIAL_KEYWORDS if w in lc)
        return feats

    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return feats

    # ── Title ──────────────────────────────────────────────────
    title_tag = soup.find("title")
    feats["has_title"]    = int(title_tag is not None and bool(title_tag.string))
    feats["title_length"] = len(title_tag.string.strip()) if (title_tag and title_tag.string) else 0

    # ── Charset & Meta ─────────────────────────────────────────
    feats["has_charset"] = int(
        bool(soup.find("meta", attrs={"charset": True})) or
        bool(re.search(r"charset", html[:2000], re.I))
    )
    metas = soup.find_all("meta")
    feats["meta_count"] = len(metas)
    feats["has_meta_description"] = int(
        any(m.get("name", "").lower() == "description" for m in metas)
    )

    # ── Forms ──────────────────────────────────────────────────
    forms = soup.find_all("form")
    feats["form_count"]        = len(forms)
    feats["has_login_form"]    = int(bool(
        soup.find("input", attrs={"type": re.compile(r"^(text|email)$", re.I)})
    ))
    feats["has_password_field"]= int(bool(
        soup.find("input", attrs={"type": re.compile(r"^password$", re.I)})
    ))
    feats["has_input_fields"]  = int(bool(soup.find("input")))
    feats["hidden_elements_count"] = len(
        soup.find_all("input", attrs={"type": "hidden"})
    )

    # ── iFrames ─────────────────────────────────────────────────
    feats["iframe_count"] = len(soup.find_all("iframe"))

    # ── Scripts & Links ─────────────────────────────────────────
    scripts = soup.find_all("script")
    links   = soup.find_all("a", href=True)
    feats["_script_count"] = len(scripts)
    feats["_link_count"]   = len(links)

    # ── JS ──────────────────────────────────────────────────────
    js_inline = " ".join(s.get_text() for s in scripts if not s.get("src"))
    feats["_js_length"] = len(js_inline)
    feats["js_entropy"] = _js_entropy(soup)

    # ── Text ────────────────────────────────────────────────────
    for tag in soup(["script", "style", "noscript", "head"]):
        tag.decompose()
    visible_text = soup.get_text(separator=" ", strip=True)
    feats["_text_length"]      = len(visible_text)
    feats["visible_text_ratio"]= round(len(visible_text) / max(len(html), 1), 4)

    # ── Keywords ────────────────────────────────────────────────
    lc = visible_text.lower()
    feats["urgency_keywords_count"]         = sum(1 for w in URGENCY_WORDS if w in lc)
    feats["suspicious_keywords_in_content"] = sum(1 for w in SUSPICIOUS_CONTENT_WORDS if w in lc)
    feats["financial_keywords_count"]       = sum(1 for w in FINANCIAL_KEYWORDS if w in lc)

    # ── Brand impersonation (đơn giản, không cần WHOIS) ─────────
    domain = parsed_url.netloc.lower()
    known_brands = [
        "paypal", "google", "microsoft", "apple", "amazon", "facebook",
        "instagram", "netflix", "vietcombank", "vcb", "bidv", "agribank",
        "vietinbank", "mbbank", "techcombank", "vpbank", "tpbank", "momo", "zalopay",
    ]
    score = 0
    for brand in known_brands:
        if brand in lc and brand not in domain:
            score += 1
    feats["brand_impersonation_score"] = min(score, 5)

    # ── External resources ──────────────────────────────────────
    all_src = (
        [t.get("src", "") for t in soup.find_all(src=True)] +
        [t.get("href", "") for t in soup.find_all(href=True)]
    )
    ext = sum(
        1 for s in all_src
        if s and urlparse(s).netloc and urlparse(s).netloc != parsed_url.netloc
    )
    feats["external_resource_ratio"] = round(ext / max(len(all_src), 1), 3)

    ext_links = sum(1 for a in links if urlparse(a.get("href","")).netloc and
                    urlparse(a.get("href","")).netloc != parsed_url.netloc)
    feats["external_link_ratio"] = round(ext_links / max(len(links), 1), 3)

    # ── Favicon mismatch ────────────────────────────────────────
    fav = soup.find("link", rel=re.compile(r"icon", re.I))
    if fav and fav.get("href"):
        fav_parsed = urlparse(fav["href"])
        if fav_parsed.netloc and fav_parsed.netloc != parsed_url.netloc:
            feats["favicon_domain_mismatch"] = 1

    return feats

# ENGINEERED FEATURES — đồng bộ với build_features() trong train_v4.py / model_v6

def build_engineered(feats: dict) -> dict:
    ssl = feats.get("has_ssl", 0)
    tld = feats.get("tld_risk", 0)
    fp  = feats.get("is_free_platform", 0)
    fc  = feats.get("form_count", 0)
    lf  = feats.get("has_login_form", 0)
    llc = feats.get("_link_count", 1)

    # Log transforms (đồng bộ train_v4 ENGINEERED_FEATURES)
    url_length_log   = math.log1p(feats.get("url_length", 0))
    title_length_log = math.log1p(feats.get("title_length", 0))
    js_length_log    = math.log1p(feats.get("_js_length", 0))

    # Domain age buckets
    age = feats.get("domain_age_days", -1)
    domain_age_unknown = int(age == -1)
    is_very_new_domain = int(0 <= age < 30)
    is_new_domain      = int(30 <= age < 90)
    is_young_domain    = int(90 <= age < 365)
    domain_age_risk_score = min(
        is_very_new_domain * 4.0 + is_new_domain * 2.5 +
        is_young_domain * 1.0 + domain_age_unknown * 0.5,
        4.0
    )

    # WHOIS combo
    reg = float(domain_age_risk_score >= 2)
    reg += min(feats.get("whois_privacy_protected", 0), 1)
    reg += min(feats.get("whois_registrar_cheap",   0), 1)
    reg += min(feats.get("whois_expiry_short",       0), 1)
    reg += min(feats.get("whois_country_risk",       0), 1)
    registration_risk_score = min(reg, 5.0)

    # Security combos
    login_no_ssl      = int(lf and ssl == 0)
    form_without_ssl  = int(fc > 0 and ssl == 0)
    zero_links_but_form = int(llc < 3 and fc > 0)
    high_ext_resource = int(feats.get("external_resource_ratio", 0) > 0.6)

    # ssl_mismatch_risk (train_v4 v3 engineered)
    no_ssl = int(ssl == 0)
    ssl_mismatch_risk = min(no_ssl * (
        tld + fp + int(fc > 0) + feats.get("has_ip_in_url", 0)
    ), 4.0)

    # fp_* HTML-based (cập nhật sau khi biết is_free_platform)
    fp_has_login_form   = fp * lf
    fp_has_password     = fp * feats.get("has_password_field", 0)
    fp_brand_in_content = fp * min(feats.get("brand_impersonation_score", 0), 1)

    # fp_risk_score tổng hợp
    fp_sub_brand  = feats.get("fp_subdomain_brand", 0)
    fp_path_brand = feats.get("fp_path_brand", 0)
    fp_sub_susp   = feats.get("fp_subdomain_susp", 0)
    fp_sub_len    = feats.get("fp_subdomain_len", 0)
    fp_risk_score = min(
        min(fp_sub_brand, 1) * 2.0  +
        min(fp_path_brand, 1) * 1.5 +
        min(fp_has_login_form, 1) * 1.5 +
        min(fp_has_password, 1) * 1.5 +
        min(fp_sub_susp, 1) * 1.0   +
        min(fp_brand_in_content, 1) * 1.0 +
        int(fp_sub_len > 15) * 0.5,
        5.0
    )

    # Content
    skw = feats.get("suspicious_keywords_in_content", 0)
    fkw = feats.get("financial_keywords_count", 0)
    ukw = feats.get("urgency_keywords_count", 0)
    has_any_keyword = int((skw + fkw + ukw) > 0)
    text_len = max(feats.get("_text_length", 1), 1)
    keyword_density = min((skw + fkw + ukw) / math.log1p(text_len), 10.0)

    js_large_legit_signal = int(feats.get("_js_length", 0) > 30_000)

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

def build_full_feature_vector(feat_cols: list, feats: dict, engineered: dict) -> np.ndarray:
    """Tạo feature vector theo đúng thứ tự feat_cols."""
    merged = {**feats, **engineered}
    return np.array([[merged.get(f, 0.0) for f in feat_cols]], dtype=float)

# LOAD MODEL — v5_final format (KHÔNG có calibrator)

def load_model(model_dir: str):
    required = ["xgb_model.json", "mlp_model.pkl", "scaler.pkl", "feature_info.json"]
    for f in required:
        p = os.path.join(model_dir, f)
        if not os.path.exists(p):
            sys.exit(
                f"[ERROR] Không tìm thấy: {p}\n"
                f"   Chạy train trước: python train_v4.py --output {model_dir}"
            )

    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(os.path.join(model_dir, "xgb_model.json"))
    mlp_model = joblib.load(os.path.join(model_dir, "mlp_model.pkl"))
    scaler    = joblib.load(os.path.join(model_dir, "scaler.pkl"))

    with open(os.path.join(model_dir, "feature_info.json"), encoding="utf-8") as f:
        feat_info = json.load(f)

    # Load SHAP explanations (tiếng Việt); fallback sang constant nếu không có file
    shap_vi_path = os.path.join(model_dir, "shap_vi.pkl")
    shap_vi = joblib.load(shap_vi_path) if os.path.exists(shap_vi_path) else FEATURE_EXPLANATIONS

    return xgb_model, mlp_model, scaler, feat_info, shap_vi

# PREDICT 1 URL

def predict_url(url: str,
                xgb_model, mlp_model, scaler,
                feat_cols: list,
                threshold: float, t_safe: float, t_danger: float,
                shap_vi: dict,
                timeout: int = 10) -> dict:
    """Fetch + extract + predict 1 URL. Trả về dict kết quả."""
    clean_url = url.strip()
    if not clean_url.startswith("http"):
        clean_url = "https://" + clean_url

    # Fetch
    t0 = time.time()
    html, final_url, has_ssl, status, resp_headers = fetch_html(clean_url, timeout=timeout)
    fetch_ms = int((time.time() - t0) * 1000)

    # Redirect detection
    has_redirect   = int(final_url.rstrip("/") != clean_url.rstrip("/"))
    response_time  = fetch_ms / 1000.0

    # Extract features
    feats = extract_features(html, final_url, has_ssl, status, resp_headers, response_time)
    feats["has_redirect"]  = has_redirect
    feats["redirect_count"]= has_redirect  # không thể count chính xác từ ngoài, dùng 0/1

    engineered = build_engineered(feats)
    # merge tất cả vào 1 dict để build vector
    all_feats = {**feats, **engineered}

    # Build vector
    x   = np.array([[all_feats.get(f, 0.0) for f in feat_cols]], dtype=float)
    x_s = scaler.transform(x)

    prob_xgb = float(xgb_model.predict_proba(x)[0, 1])
    prob_mlp = float(mlp_model.predict_proba(x_s)[0, 1])
    score    = round(0.70 * prob_xgb + 0.30 * prob_mlp, 4)  # đồng bộ model_v8 feature_info

    # Post-processing: bắt phishing trên free/abuse platforms
    score = adjust_score_postprocess(
        score                = score,
        url                  = clean_url,
        final_url            = final_url,
        has_redirect         = feats.get("has_redirect", 0),
        has_login_form       = feats.get("has_login_form", 0),
        has_meta_description = feats.get("has_meta_description", 0),
    )

    # Verdict
    if score < t_safe:
        verdict = " AN TOÀN"
    elif score < t_danger:
        verdict = "️  ĐÁNG NGỜ"
    else:
        verdict = " PHISHING"

    # Top risk signals: XGBoost importance × |value|
    imp           = xgb_model.feature_importances_
    contributions = imp * np.abs(x[0])
    top_idx       = np.argsort(contributions)[::-1][:5]
    top_signals   = []
    for i in top_idx:
        fname = feat_cols[i]
        fval  = float(x[0, i])
        if contributions[i] > 1e-5 and abs(fval) > 1e-6:
            explain = shap_vi.get(fname, fname)
            top_signals.append((explain, round(fval, 3)))

    # ── Platform combo features (NEW — model v8/v9) ──────────────
    _fp  = feats.get("is_free_platform",   0)
    _ap  = feats.get("is_abuse_platform",  0)
    _bs  = feats.get("brand_in_subdomain", 0)
    _bp  = feats.get("brand_in_path",      0)
    _lf  = feats.get("has_login_form",     0)
    _hmd = feats.get("has_meta_description", 0)
    _hr  = feats.get("has_redirect",       0)

    abuse_platform_with_brand = int((_fp or _ap) and (_bs or _bp))
    free_platform_login       = int(_fp and _lf)
    free_platform_no_meta     = int(_fp and not _hmd)
    ipfs_with_redirect        = int(_ap and _hr)

    return {
        "url":         url,
        "final_url":   final_url,
        "score":       score,
        "prob_xgb":    round(prob_xgb, 4),
        "prob_mlp":    round(prob_mlp, 4),
        "verdict":     verdict,
        "has_ssl":     has_ssl,
        "status_code": status,
        "fetch_ms":    fetch_ms,
        "top_signals": top_signals,
        "fetch_error": (status == 0),
    }

# OUTPUT HELPERS

def print_result(i: int, res: dict, t_safe: float, t_danger: float):
    score   = res["score"]
    bar_len = int(score * 30)
    bar     = "█" * bar_len + "░" * (30 - bar_len)
    warn    = " [FETCH FAILED]" if res["fetch_error"] else ""

    print(f"\n{'─'*70}")
    print(f"  [{i:>2}] {res['url']}{warn}")
    if res["final_url"].rstrip("/") != res["url"].rstrip("/") and not res["fetch_error"]:
        print(f"        redirect  {res['final_url']}")
    print(f"       Score : {score:.4f}  [{bar}]  {score*100:.1f}%")
    print(f"       XGB={res['prob_xgb']:.4f}  MLP={res['prob_mlp']:.4f}"
          f"  (0.70×XGB + 0.30×MLP)")
    print(f"       SSL   : {' HTTPS' if res['has_ssl'] else ' HTTP '}"
          f"  | Status: {res['status_code']}  | Fetch: {res['fetch_ms']}ms")
    print(f"       Kết quả: {res['verdict']}")
    if res["top_signals"]:
        print(f"       Top risk signals:")
        for sig, val in res["top_signals"][:3]:
            print(f"         • {sig}  (value={val})")

def summary_table(results: list, t_safe: float, t_danger: float):
    n = len(results)
    safe    = sum(1 for r in results if r["score"] < t_safe)
    warning = sum(1 for r in results if t_safe <= r["score"] < t_danger)
    phish   = sum(1 for r in results if r["score"] >= t_danger)
    failed  = sum(1 for r in results if r["fetch_error"])

    print(f"\n{'═'*70}")
    print(f"  TÓM TẮT KẾT QUẢ ({n} URL)")
    print(f"{'═'*70}")
    print(f"   AN TOÀN   : {safe:>3}  ({safe/n*100:.0f}%)")
    print(f"  ️  ĐÁNG NGỜ : {warning:>3}  ({warning/n*100:.0f}%)")
    print(f"   PHISHING  : {phish:>3}  ({phish/n*100:.0f}%)")
    if failed:
        print(f"   FETCH FAIL: {failed:>3}")
    print(f"{'─'*70}")
    print(f"  t_safe={t_safe:.2f}  t_danger={t_danger:.2f}  (best_threshold={t_danger:.2f})")
    print(f"{'═'*70}\n")

# URL INPUT

def get_urls_from_input(args) -> list:
    urls = []
    if args.urls:
        if os.path.isfile(args.urls):
            with open(args.urls, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        urls.append(line)
        else:
            urls = [u.strip() for u in args.urls.split(",") if u.strip()]
    else:
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║      PHISHING DETECTOR v5 — Nhập URL để kiểm tra            ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║  Nhập URL (1 dòng 1 URL). Gõ ENTER trống để kết thúc.       ║")
        print("║  Ví dụ: paypal-secure-login.xyz                              ║")
        print("║         https://google.com                                   ║")
        print("╚══════════════════════════════════════════════════════════════╝\n")
        while True:
            try:
                line = input(f"  URL {len(urls)+1:>2}: ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line:
                if urls:
                    break
                print("  (Chưa có URL nào, hãy nhập ít nhất 1)")
                continue
            urls.append(line)
    return urls

# MAIN

def main():
    parser = argparse.ArgumentParser(
        description="Test URL bất kỳ bằng phishing detector (train_v4 / model_v6)"
    )
    parser.add_argument(
        "--model", default="models/model_v6",
        help="Thư mục chứa model (default: models/model_v6)"
    )
    parser.add_argument(
        "--urls", default=None,
        help="File .txt (mỗi dòng 1 URL) hoặc chuỗi 'url1,url2,...'"
    )
    parser.add_argument(
        "--timeout", type=int, default=10,
        help="Timeout fetch mỗi URL (giây, default: 10)"
    )
    parser.add_argument(
        "--output", default=None,
        help="Lưu kết quả ra CSV (vd: results.csv)"
    )
    args = parser.parse_args()

    # ── Load model ─────────────────────────────────────────────
    print(f"\n[MODEL] Loading từ: {args.model}/")
    xgb_model, mlp_model, scaler, feat_info, shap_vi = load_model(args.model)

    feat_cols  = feat_info["feature_names"]
    # v5_final lưu cả "best_threshold", "threshold", "t_safe", "t_danger"
    threshold  = feat_info.get("best_threshold") or feat_info.get("threshold", 0.5)
    t_safe     = feat_info.get("t_safe",   round(threshold * 0.75, 2))
    t_danger   = feat_info.get("t_danger", threshold)

    print(f"   {feat_info['feature_count']} features")
    print(f"   best_threshold={threshold:.2f} | t_safe={t_safe:.2f} | t_danger={t_danger:.2f}")
    print(f"   CV AUC={feat_info.get('cv_auc', 'N/A')}  CV F1={feat_info.get('cv_f1', 'N/A')}")
    print(f"   Ensemble: 0.65 × XGBoost + 0.35 × MLP  (train_v4 / model_v6)")

    if not REQUESTS_OK:
        print("\n[WARN] Cài requests để fetch tốt hơn: pip install requests")
    if not BS4_OK:
        print("[WARN] Cài bs4 để extract HTML features: pip install beautifulsoup4")

    # ── Get URLs ───────────────────────────────────────────────
    urls = get_urls_from_input(args)
    if not urls:
        print("[ERROR] Không có URL nào để test.")
        sys.exit(1)

    print(f"\n[RUN] Đang test {len(urls)} URL...\n")

    # ── Predict ────────────────────────────────────────────────
    results = []
    for i, url in enumerate(urls, 1):
        print(f"  [{i:>2}/{len(urls)}] {url[:65]}...", end="\r", flush=True)
        try:
            res = predict_url(
                url, xgb_model, mlp_model, scaler,
                feat_cols, threshold, t_safe, t_danger,
                shap_vi, timeout=args.timeout,
            )
        except Exception as e:
            res = {
                "url": url, "final_url": url,
                "score": 0.0, "prob_xgb": 0.0, "prob_mlp": 0.0,
                "verdict": " LỖI", "has_ssl": False,
                "status_code": 0, "fetch_ms": 0,
                "top_signals": [], "fetch_error": True,
            }
        results.append(res)
        print_result(i, res, t_safe, t_danger)

    summary_table(results, t_safe, t_danger)

    # ── Save CSV ────────────────────────────────────────────────
    if args.output:
        rows = []
        for r in results:
            rows.append({
                "url":          r["url"],
                "final_url":    r["final_url"],
                "score":        r["score"],
                "prob_xgb":     r["prob_xgb"],
                "prob_mlp":     r["prob_mlp"],
                "verdict":      r["verdict"],
                "has_ssl":      r["has_ssl"],
                "status_code":  r["status_code"],
                "fetch_ms":     r["fetch_ms"],
                "fetch_error":  r["fetch_error"],
                "top_signal_1": r["top_signals"][0][0] if len(r["top_signals"]) > 0 else "",
                "top_signal_2": r["top_signals"][1][0] if len(r["top_signals"]) > 1 else "",
                "top_signal_3": r["top_signals"][2][0] if len(r["top_signals"]) > 2 else "",
            })
        pd.DataFrame(rows).to_csv(args.output, index=False, encoding="utf-8-sig")
        print(f"[SAVED] Kết quả  {args.output}")

if __name__ == "__main__":
    main()