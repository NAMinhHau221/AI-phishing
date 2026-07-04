"""
features.py — FeatureExtractor (sync-fixed v2)

Danh sách bugs đã fix so với version cũ:
  FIX-6  Thêm external_link_ratio — feature trong model_v8, trước đây = 0 mãi
  FIX-6  Thêm favicon_domain_mismatch — feature trong model_v8, trước đây = 0 mãi
  FIX-7  has_login_form: đồng bộ test.py — có input type=text|email là login form
          (cũ: has_password OR regex form str → thiếu nhiều login form thật)
  FIX-8  hidden_elements_count: đồng bộ test.py — input type=hidden
          (cũ: display:none CSS + hidden attr → khác hoàn toàn)
  FIX-9  brand_impersonation_score: đồng bộ test.py — chỉ đếm brand trong
          content MÀ KHÔNG có trong domain (cũ: chỉ check trong content, không loại domain)
"""

import re
import math
import time
import logging
import warnings
import urllib3
import threading

import requests
from bs4 import BeautifulSoup
from collections import Counter
from typing import Dict, Any
from urllib.parse import urlparse
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings()
warnings.filterwarnings("ignore")

log = logging.getLogger(__name__)

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.9",
    "Accept-Language": "en-US,en;q=0.9,vi;q=0.8",
}

# ── Keyword lists — đồng bộ test.py ─────────────────────────────────────────
SUSPICIOUS_KW = [
    "password", "credit card", "social security", "bank account", "ssn",
    "wire transfer", "western union", "bitcoin", "gift card", "mật khẩu",
    "thẻ tín dụng", "chuyển khoản", "đăng nhập ngay",
]
FINANCIAL_KW = [
    "bank", "payment", "account", "transfer", "deposit", "withdraw", "invest",
    "trading", "wallet", "crypto", "ngân hàng", "thanh toán", "tài khoản",
]
URGENCY_KW = [
    "urgent", "immediately", "verify now", "account suspended", "limited time",
    "act now", "expires", "click here", "confirm your", "unusual activity",
    "khẩn cấp", "xác minh ngay", "tài khoản bị", "hết hạn", "nhấn vào đây",
]

# FIX-9: Brand list đồng bộ test.py (known_brands nhỏ hơn, chính xác hơn)
BRAND_KW = [
    "paypal", "google", "microsoft", "apple", "amazon", "facebook",
    "instagram", "netflix", "vietcombank", "vcb", "bidv", "agribank",
    "vietinbank", "mbbank", "techcombank", "vpbank", "tpbank", "momo", "zalopay",
]

SECURITY_HEADERS = [
    "x-frame-options", "content-security-policy",
    "x-content-type-options", "strict-transport-security",
    "x-xss-protection", "referrer-policy",
]

# ── Default feature dict — tất cả features model_v8 cần ────────────────────
_DEFAULT_FEATURES: Dict[str, Any] = {
    # HTTP/TLS
    "status_code":              0,
    "response_time":            0.0,
    "has_redirect":             0,
    "redirect_count":           0,
    "content_length":           0,
    "is_html":                  0,
    "has_ssl":                  0,
    "has_server_header":        0,
    "has_x_powered_by":         0,
    "has_cache_control":        0,
    "security_headers_count":   0,
    # HTML Structure
    "has_title":                0,
    "title_length":             0,
    "meta_count":               0,
    "has_charset":              0,
    "has_meta_description":     0,
    "meta_description_length":  0,
    "form_count":               0,
    "has_login_form":           0,  # FIX-7: input type=text|email
    "has_password_field":       0,
    "has_input_fields":         0,
    "hidden_elements_count":    0,  # FIX-8: input type=hidden
    "script_count":             0,
    "link_count":               0,
    "img_count":                0,
    "iframe_count":             0,
    # Content metrics
    "text_length":              0,
    "visible_text_ratio":       0.0,
    "js_length":                0,
    "js_entropy":               0.0,
    # Keywords
    "suspicious_keywords_in_content": 0,
    "financial_keywords_count":       0,
    "urgency_keywords_count":         0,
    "brand_impersonation_score":      0,  # FIX-9: exclude brand in domain
    # Resources — FIX-6: thêm 2 features bị thiếu
    "external_resource_ratio":  0.0,
    "external_link_ratio":      0.0,    # FIX-6: WAS MISSING — model_v8 feature!
    "favicon_domain_mismatch":  0,      # FIX-6: WAS MISSING — model_v8 feature!
    # Error flag
    "fetch_error":              "",
}


def _make_session() -> requests.Session:
    session = requests.Session()
    adapter = HTTPAdapter(max_retries=Retry(total=0))
    session.mount("http://",  adapter)
    session.mount("https://", adapter)
    session.headers.update(HEADERS)
    return session


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class _Result:
    def __init__(self):
        self.value = None
        self.error = None


def _do_fetch(url: str, connect_timeout: float, read_timeout: float,
              result: _Result) -> None:
    """Chạy trong thread riêng. Tất cả features model_v8 đều được tính đây."""
    feat: Dict[str, Any] = dict(_DEFAULT_FEATURES)

    try:
        session = _make_session()
        t0 = time.time()
        resp = session.get(
            url,
            timeout=(connect_timeout, read_timeout),
            allow_redirects=True,
            verify=False,
            stream=True,
        )
        elapsed = round(time.time() - t0, 3)

        feat["status_code"]    = resp.status_code
        feat["response_time"]  = elapsed
        feat["has_redirect"]   = int(len(resp.history) > 0)
        feat["redirect_count"] = len(resp.history)
        feat["has_ssl"]        = int(resp.url.startswith("https://"))

        hl = {k.lower(): v for k, v in resp.headers.items()}
        feat["has_server_header"]    = int("server" in hl)
        feat["has_x_powered_by"]     = int("x-powered-by" in hl)
        feat["has_cache_control"]    = int("cache-control" in hl)
        feat["security_headers_count"] = sum(1 for h in SECURITY_HEADERS if h in hl)
        feat["is_html"] = int("html" in hl.get("content-type", "").lower())

        # Đọc tối đa 400KB, hard timeout 8s cho việc đọc body
        raw = b""
        read_start = time.time()
        for chunk in resp.iter_content(chunk_size=8192):
            raw += chunk
            if len(raw) >= 400_000:
                break
            if time.time() - read_start > 8.0:
                log.warning(f"Body read timeout for {url}")
                break
        resp.close()
        session.close()

        feat["content_length"] = len(raw)

        if not raw:
            result.value = feat
            return

        soup = BeautifulSoup(raw, "html.parser")
        parsed_url = urlparse(resp.url)  # dùng final_url sau redirect

        # ── Title ──────────────────────────────────────────────────────
        title = soup.find("title")
        feat["has_title"]    = int(title is not None and bool(title.string))
        feat["title_length"] = len(title.string.strip()) if (title and title.string) else 0

        # ── Meta tags ───────────────────────────────────────────────────
        metas = soup.find_all("meta")
        feat["meta_count"] = len(metas)
        feat["has_charset"] = int(
            bool(soup.find("meta", attrs={"charset": True})) or
            bool(re.search(r"charset", raw[:2000].decode("utf-8", "ignore"), re.I))
        )
        for m in metas:
            if m.get("name", "").lower() == "description":
                feat["has_meta_description"]    = 1
                feat["meta_description_length"] = len(m.get("content", ""))

        # ── Forms & inputs ──────────────────────────────────────────────
        forms  = soup.find_all("form")
        inputs = soup.find_all("input")
        feat["form_count"]       = len(forms)
        feat["has_input_fields"] = int(len(inputs) > 0)

        feat["has_password_field"] = int(bool(
            soup.find("input", attrs={"type": re.compile(r"^password$", re.I)})
        ))

        # FIX-7: has_login_form đồng bộ test.py — input type=text|email
        feat["has_login_form"] = int(bool(
            soup.find("input", attrs={"type": re.compile(r"^(text|email)$", re.I)})
        ))

        # FIX-8: hidden_elements_count đồng bộ test.py — input type=hidden
        feat["hidden_elements_count"] = len(
            soup.find_all("input", attrs={"type": "hidden"})
        )

        # ── Scripts ─────────────────────────────────────────────────────
        scripts = soup.find_all("script")
        feat["script_count"] = len(scripts)
        js_text = " ".join(s.get_text() for s in scripts if not s.get("src"))
        feat["js_length"]  = len(js_text)
        feat["js_entropy"] = round(_entropy(js_text[:5000]), 4)

        # ── iframes ─────────────────────────────────────────────────────
        feat["iframe_count"] = len(soup.find_all("iframe"))

        # ── Images ──────────────────────────────────────────────────────
        feat["img_count"] = len(soup.find_all("img"))

        # ── Links ───────────────────────────────────────────────────────
        links = soup.find_all("a", href=True)
        feat["link_count"] = len(links)

        # FIX-6: external_link_ratio — đồng bộ test.py
        ext_links = sum(
            1 for a in links
            if urlparse(a.get("href", "")).netloc and
               urlparse(a.get("href", "")).netloc != parsed_url.netloc
        )
        feat["external_link_ratio"] = round(ext_links / max(len(links), 1), 3)

        # ── External resource ratio ──────────────────────────────────────
        # Đồng bộ test.py: dùng src + href từ script/img/link/iframe
        all_src = (
            [t.get("src",  "") for t in soup.find_all(src=True)] +
            [t.get("href", "") for t in soup.find_all(href=True)]
        )
        ext_res = sum(
            1 for s in all_src
            if s and urlparse(s).netloc and urlparse(s).netloc != parsed_url.netloc
        )
        feat["external_resource_ratio"] = round(ext_res / max(len(all_src), 1), 4)

        # FIX-6: favicon_domain_mismatch — đồng bộ test.py
        fav = soup.find("link", rel=re.compile(r"icon", re.I))
        if fav and fav.get("href"):
            fav_parsed = urlparse(fav["href"])
            if fav_parsed.netloc and fav_parsed.netloc != parsed_url.netloc:
                feat["favicon_domain_mismatch"] = 1

        # ── Text content ────────────────────────────────────────────────
        for tag in soup(["script", "style", "noscript", "head"]):
            tag.decompose()
        visible_text = soup.get_text(separator=" ", strip=True)
        feat["text_length"]        = len(visible_text)
        feat["visible_text_ratio"] = round(len(visible_text) / max(len(raw), 1), 4)
        feat["is_html"]            = 1

        # ── Keywords — đồng bộ test.py (dùng visible_text) ─────────────
        tl = visible_text.lower()
        feat["suspicious_keywords_in_content"] = sum(1 for k in SUSPICIOUS_KW if k in tl)
        feat["financial_keywords_count"]        = sum(1 for k in FINANCIAL_KW  if k in tl)
        feat["urgency_keywords_count"]          = sum(1 for k in URGENCY_KW    if k in tl)

        # FIX-9: brand_impersonation_score — đồng bộ test.py
        # Chỉ đếm brand xuất hiện trong content MÀ KHÔNG xuất hiện trong domain
        domain = parsed_url.netloc.lower()
        brand_score = 0
        for brand in BRAND_KW:
            if brand in tl and brand not in domain:
                brand_score += 1
        feat["brand_impersonation_score"] = min(brand_score, 5)

    except requests.exceptions.SSLError:
        feat["fetch_error"] = "SSL_ERROR"
        feat["has_ssl"] = 0
    except requests.exceptions.Timeout:
        feat["fetch_error"] = "TIMEOUT"
    except requests.exceptions.ConnectionError:
        feat["fetch_error"] = "CONNECTION_ERROR"
    except Exception as e:
        feat["fetch_error"] = str(e)[:80]
        log.warning(f"Feature extraction error for {url}: {e}")

    result.value = feat


class FeatureExtractor:
    """Trích xuất web content features từ URL."""

    @staticmethod
    def extract_all_features(url: str, timeout: int = 10) -> Dict[str, Any]:
        """
        Crawl URL và trả về dict features.
        Dùng threading.Timer làm hard-kill timeout để không block process.
        """
        connect_timeout = 5.0
        read_timeout    = float(timeout)
        hard_timeout    = connect_timeout + read_timeout + 5.0

        result = _Result()
        t = threading.Thread(
            target=_do_fetch,
            args=(url, connect_timeout, read_timeout, result),
            daemon=True,
        )
        t.start()
        t.join(timeout=hard_timeout)

        if t.is_alive():
            log.warning(f"Hard timeout ({hard_timeout}s) triggered for {url}")
            feat = dict(_DEFAULT_FEATURES)
            feat["fetch_error"] = "HARD_TIMEOUT"
            feat["response_time"] = hard_timeout
            return feat

        if result.value is None:
            feat = dict(_DEFAULT_FEATURES)
            feat["fetch_error"] = "UNKNOWN_ERROR"
            return feat

        return result.value