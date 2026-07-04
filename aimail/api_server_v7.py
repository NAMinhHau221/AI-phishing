import re
import json
import pickle
import time
from pathlib import Path
from functools import wraps
from urllib.parse import urlparse

import numpy as np
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

MODEL_DIR = Path("models")

try:
    with open(MODEL_DIR / "best_model.pkl", "rb") as f:
        MODEL = pickle.load(f)
    with open(MODEL_DIR / "feature_names.json") as f:
        FEATURE_NAMES = json.load(f)
    with open(MODEL_DIR / "threshold.json") as f:
        thresh_data = json.load(f)
        THRESHOLD = thresh_data.get("threshold", 0.5)
    print(f"[OK] Model loaded | {len(FEATURE_NAMES)} features | threshold={THRESHOLD:.3f}")
    print(f"[OK] {thresh_data.get('model','?')} | {thresh_data.get('note','')}")
except FileNotFoundError as e:
    print(f"[ERROR] {e} — Chạy 08_train_v7.py trước!")
    MODEL = None
    FEATURE_NAMES = []
    THRESHOLD = 0.5

# CONSTANTS

TRUSTED_BRAND_DOMAINS = {
    # Google & subsidiaries
    "google.com", "googlemail.com", "gmail.com", "accounts.google.com",
    "mail.google.com", "notifications.google.com",
    "google-gemini-noreply@google.com",  # Gemini notifications
    "withgoogle.com",                     # kaggle courses via withgoogle
    "deepmind.google",
    # Microsoft
    "microsoft.com", "outlook.com", "hotmail.com", "live.com", "office.com",
    "microsoftonline.com", "office365.com",
    # Apple
    "apple.com", "icloud.com", "me.com",
    # Amazon / AWS
    "amazon.com", "amazon.co.uk", "amazon.vn", "ses.amazonaws.com",
    "amazonses.com",
    # Meta
    "facebook.com", "facebookmail.com", "meta.com", "instagram.com",
    "workplace.com",
    # Social / Productivity
    "twitter.com", "x.com", "linkedin.com", "e.linkedin.com",
    "slack.com", "zoom.us", "github.com", "github.io",
    "dropbox.com", "notion.so", "trello.com", "asana.com",
    # Payment
    "paypal.com", "paypal-communication.com", "stripe.com",
    # Streaming
    "netflix.com", "spotify.com", "youtube.com",
    # Software / Dev / AI
    "adobe.com", "atlassian.com", "jira.com", "confluence.com",
    "shopify.com", "hubspot.com", "mailchimp.com",
    "postman.com", "kaggle.com", "anthropic.com", "openai.com",
    "email.anthropic.com",              # Anthropic transactional mail (Mailgun)
    "freepik.com", "mail.freepik.com", "canva.com",
    # Email delivery services (khi gửi thay mặt brand tin cậy)
    "mailgun.org", "sendgrid.net", "amazonses.com",
    "aweber.com",                        # ESP hợp lệ dùng bởi nhiều marketer
    "constantcontact.com", "klaviyo.com",
    # Gaming
    "garena.com", "garena.vn", "steampowered.com", "steam.com",
    "epicgames.com", "riotgames.com", "blizzard.com",
    "ea.com", "ubisoft.com", "battlenet.com",
    # VN E-commerce
    "shopee.vn", "shopee.com", "lazada.vn", "tiki.vn",
    # VN Banks
    "vietcombank.com.vn", "vcb.com.vn",
    "bidv.com.vn", "techcombank.com.vn",
    "vpbank.com.vn", "acb.com.vn", "mbbank.com.vn", "tpbank.vn",
    # VN Wallets
    "momo.vn", "vnpay.vn", "zalopay.vn", "mservice.com.vn",
    # VN Telecom
    "viettel.com.vn", "vnpt.vn", "mobifone.vn",
    # Social (VN)
    "pinterest.com", "pinterest-mail.com",
    # Dev tools / Community
    "imagine.art", "imagine.com", "discord.com", "discordapp.com",
    "twitch.tv", "reddit.com",
}

SHORTENED_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "short.link", "rb.gy", "cutt.ly", "is.gd", "snip.ly", "bl.ink",
    "shorturl.at", "tiny.cc", "rebrand.ly", "clck.ru", "su.pr", "t.me",
}

SUSPICIOUS_TLDS = {
    "xyz", "tk", "ml", "ga", "cf", "gq", "click", "link", "buzz",
    "party", "win", "download", "loan", "online", "site", "website",
    "space", "top", "pw", "cc",
}

IMPERSONATED_BRANDS = {
    "google", "microsoft", "apple", "amazon", "paypal", "facebook",
    "instagram", "netflix", "twitter", "linkedin", "dropbox", "outlook",
    "gmail", "yahoo", "chase", "wellsfargo", "bankofamerica", "citibank",
    "hsbc", "dhl", "fedex", "ups", "usps", "ebay", "shopify", "stripe",
    "zoom", "slack", "github", "adobe", "spotify", "docusign", "irs",
    "vietcombank", "vcb", "bidv", "techcombank", "vpbank", "acb", "mbbank",
    "tpbank", "momo", "zalopay", "vnpay", "shopee", "lazada", "tiki",
    "binance", "coinbase", "metamask",
}

# Phishing keywords với điểm trọng số
PHISHING_KEYWORDS = {
    "verify your account": 3, "verify your identity": 3,
    "confirm your account": 3, "update your password": 3,
    "your account has been suspended": 3, "your account has been locked": 3,
    "unauthorized access": 2, "unusual activity": 2,
    "click here to verify": 3, "click here to confirm": 3,
    "action required": 2, "immediate action required": 3,
    "dear customer": 1, "dear user": 1, "dear account holder": 2,
    "expires in 24": 2, "expires in 48": 2,
    "claim your prize": 2, "you have won": 2,
    "wire transfer": 2, "western union": 2, "keep this confidential": 2,
    "lottery": 2, "inheritance": 2, "million dollars": 2,
    "seed phrase": 3, "recovery phrase": 3, "connect your wallet": 2,
    # Tiếng Việt
    "xác minh tài khoản": 3, "tài khoản bị khóa": 3,
    "đăng nhập ngay": 2, "xác thực ngay": 2,
    "trong vòng 24 giờ": 2, "hành động khẩn cấp": 3,
    "cung cấp thông tin": 2, "thông tin đăng nhập": 3,
    "mã otp": 2, "số cvv": 3, "số thẻ": 3,
    "tài khoản sẽ bị đóng": 3, "giao dịch bất thường": 2,
    "trúng thưởng": 2, "nhận thưởng": 2, "nộp phí": 2,
    "chuyển tiền vào": 3, "bảo mật tài khoản": 1,
}

CREDENTIAL_WORDS = {
    "password", "passwd", "username", "credit card", "card number", "cvv",
    "ssn", "social security", "bank account", "account number",
    "enter your", "provide your", "verify your", "confirm your",
    "mật khẩu", "số thẻ", "số tài khoản", "otp", "mã otp",
    "pin", "seed phrase", "recovery phrase", "số cvv", "cmnd", "cccd",
}

URGENCY_RE = re.compile(
    r"within \d+ hours?|within \d+ days?|expires? in \d+|immediately"
    r"|urgent|as soon as possible|asap|last chance|final notice"
    r"|your account will be|failure to|24 hours?|48 hours?"
    r"|khẩn|ngay lập tức|trong \d+ giờ|sẽ bị đóng|sẽ bị khóa"
    r"|hạn chót|không chậm trễ", re.I
)

SUBJECT_PHISH_KW = {
    "verify", "confirm", "suspended", "locked", "expired", "action required",
    "urgent", "warning", "alert", "unauthorized", "invoice", "payment",
    "wire transfer", "lottery", "winner", "congratulations", "prize",
    "khẩn", "bị khóa", "xác minh", "trúng thưởng", "cảnh báo",
}

# Safe signals
UNSUBSCRIBE_RE = re.compile(
    r"unsubscribe|hủy đăng ký|opt.out|manage.preferences|email preferences", re.I
)
LEGAL_FOOTER_RE = re.compile(
    r"privacy.polic|terms.of.service|all rights reserved|©|\u00a9"
    r"|điều khoản sử dụng|chính sách bảo mật|registered trademark", re.I
)
TRANSACTIONAL_RE = re.compile(
    r"tracking.number|mã.vận.đơn|order.#|order.id|đơn.hàng|booking.#"
    r"|confirmation.number|invoice.#|receipt.#|your.order|your.booking"
    r"|lịch.sử.giao.dịch|sao.kê", re.I
)
SAFE_SUBJECT_RE = re.compile(
    r"^re\s*:|^fwd?\s*:|^fw\s*:|họp|meeting|schedule|lịch họp"
    r"|báo cáo|report|invoice|bảng lương|payroll|order.confirmed"
    r"|xác nhận đơn|your.order|kết quả|result|transcript", re.I
)
SAFE_SIGNATURE_RE = re.compile(
    r"(best regards|sincerely|regards|trân trọng|kính chào|warm regards"
    r"|sent from my (iphone|android|ipad)|please find (attached|enclosed)"
    r"|đính kèm file|file đính kèm)", re.I
)

URL_PAT      = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
HTML_TAG_PAT = re.compile(r"<[^>]+>")
WHITESPACE   = re.compile(r"\s+")
CDN_DOMAINS  = {
    "mailchimp", "sendgrid", "amazonaws", "cloudfront",
    "googleusercontent", "gstatic", "akamaihd", "salesforce",
    "constantcontact", "mailgun", "hubspot", "klaviyo",
}
SUSPICIOUS_URL_RE = re.compile(
    r"https?://[^\s]+\.(xyz|tk|ml|ga|cf|gq|top|pw|cc|click|download)/", re.I
)

# Rate limiting
_rate_cache: dict = {}
MAX_RPM = 60

def rate_limit(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ip  = request.remote_addr or "unknown"
        now = time.time()
        _rate_cache[ip] = [t for t in _rate_cache.get(ip, []) if t > now - 60]
        if len(_rate_cache[ip]) >= MAX_RPM:
            return jsonify({"error": "Rate limit exceeded"}), 429
        _rate_cache[ip].append(now)
        return f(*args, **kwargs)
    return decorated

# HELPERS

def _get_domain(addr: str) -> str:
    try:
        m = re.search(r"@([\w.-]+)", str(addr))
        return m.group(1).lower() if m else ""
    except Exception:
        return ""

def _base_domain(domain: str) -> str:
    parts = domain.split(".")
    return parts[-2].lower() if len(parts) >= 2 else domain.lower()

def _url_domain(url: str) -> str:
    try:
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        return parsed.netloc.lower().lstrip("www.")
    except Exception:
        return ""

def _get_tld(domain: str) -> str:
    parts = domain.split(".")
    return parts[-1].lower() if parts else ""

# RULE LAYERS

def rule_auth_trusted(data: dict):
    """Layer 1: Trusted sender với SPF+DKIM rõ ràng (từ raw headers)."""
    sender_domain = _get_domain(str(data.get("from", "")))
    spf_pass  = int(data.get("spf_pass",  -1))
    dkim_pass = int(data.get("dkim_pass", -1))

    if not sender_domain:
        return None
    if sender_domain in TRUSTED_BRAND_DOMAINS:
        if spf_pass == 1 and dkim_pass == 1:
            return True
    return None

def rule_safe_signals(data: dict):
    """
    Layer 2: Nhận diện email an toàn từ content signals.
    Trả về (is_definitely_safe, safe_boost, signals_list)
    """
    subject = str(data.get("subject", ""))
    body    = str(data.get("body", ""))[:8000]
    frm     = str(data.get("from", ""))
    sender_domain = _get_domain(frm)
    combined = (subject + " " + body).lower()

    signals = []

    # Sender trong trusted list
    if sender_domain and sender_domain in TRUSTED_BRAND_DOMAINS:
        signals.append(f"domain uy tín: {sender_domain}")

    # Reply / Forward
    if re.match(r"^\s*(re|fwd?)\s*:", subject, re.I):
        signals.append("email trả lời/chuyển tiếp")

    # Subject pattern an toàn
    if SAFE_SUBJECT_RE.search(subject):
        signals.append("tiêu đề thông thường")

    # Có unsubscribe (email marketing hợp lệ)
    if UNSUBSCRIBE_RE.search(body):
        signals.append("có link hủy đăng ký")

    # Có legal footer (email doanh nghiệp thật)
    if LEGAL_FOOTER_RE.search(body):
        signals.append("có footer pháp lý")

    # Có tracking/order (email transactional thật)
    if TRANSACTIONAL_RE.search(body):
        signals.append("email giao dịch thật")

    # Chữ ký bình thường
    if SAFE_SIGNATURE_RE.search(body):
        signals.append("có chữ ký chuyên nghiệp")

    # Không có phishing keywords
    phish_score = sum(v for k, v in PHISHING_KEYWORDS.items() if k in combined)
    if phish_score == 0:
        signals.append("không có từ khóa lừa đảo")

    # Không có URL đáng ngờ
    has_suspicious_url = bool(SUSPICIOUS_URL_RE.search(body))
    if not has_suspicious_url:
        signals.append("không có URL đáng ngờ")

    # Không yêu cầu credentials
    if not any(w in combined for w in CREDENTIAL_WORDS):
        signals.append("không yêu cầu thông tin nhạy cảm")

    # Không có urgency
    if not URGENCY_RE.search(combined):
        signals.append("không tạo áp lực khẩn cấp")

    n = len(signals)

    # Trusted domain + không có keyword nguy hiểm → bypass ngay, không cần ML
    sender_is_trusted = sender_domain and sender_domain in TRUSTED_BRAND_DOMAINS
    if sender_is_trusted and not has_suspicious_url and phish_score == 0:
        return True, 0.0, signals

    # Chắc chắn safe: từ 4 tín hiệu trở lên (hạ từ 6), không URL xấu, không keyword phishing
    # Email marketing/welcome từ brand lớn thường chỉ có 4-5 tín hiệu (thiếu unsubscribe/legal)
    if n >= 4 and not has_suspicious_url and phish_score == 0:
        return True, 0.0, signals

    # Nhiều tín hiệu safe → giảm score ML
    boost = min(n * 0.04, 0.22)
    return None, boost, signals

# FEATURE EXTRACTION — PHẢI KHỚP VỚI TRAINING_FEATURES TRONG 08_train_v7.py

def extract_features(data: dict) -> list:
    subject    = str(data.get("subject", ""))[:500]
    body_raw   = str(data.get("body",    ""))[:20000]
    from_addr  = str(data.get("from",    ""))
    reply_to   = str(data.get("reply_to",""))
    to_addrs   = str(data.get("to",      ""))

    # Clean body
    body_plain = HTML_TAG_PAT.sub(" ", body_raw)
    body_plain = WHITESPACE.sub(" ", body_plain).strip()
    body_lower = body_plain.lower()
    subj_lower = subject.lower()
    combined   = subj_lower + " " + body_lower

    sender_domain = _get_domain(from_addr)

    urls = URL_PAT.findall(body_raw)[:50]
    url_doms_full = [_url_domain(u) for u in urls]
    url_doms = [d for d in url_doms_full if d]
    url_base = {_base_domain(d) for d in url_doms if d}

    num_shortened     = sum(1 for d in url_doms if d in SHORTENED_DOMAINS)
    url_ip_based      = int(any(re.match(r"\d+\.\d+\.\d+\.\d+", d) for d in url_doms))
    unique_link_doms  = min(len(url_base), 10)

    # text_to_link_ratio = links/words (khớp với dataset train: safe~0.079, phish~0.144)
    # Giá trị cao = nhiều link so với text = đáng ngờ hơn
    words = [w for w in WHITESPACE.split(body_plain) if w]
    n_words = max(len(words), 1)
    text_to_link_ratio = round(min(len(urls) / n_words, 1.0), 4)

    phishing_kw_score = min(
        sum(v for k, v in PHISHING_KEYWORDS.items() if k in combined), 20
    )
    subject_has_phish_kw = int(any(k in subj_lower for k in SUBJECT_PHISH_KW))
    asks_credentials = int(any(w in combined for w in CREDENTIAL_WORDS))
    urgency_score = min(len(URGENCY_RE.findall(combined)), 5)

    # Ưu tiên is_bulk từ extension (DOM detect chính xác hơn body text)
    _is_bulk_req = data.get("is_bulk", -1)
    if _is_bulk_req in (0, 1):
        is_bulk = int(_is_bulk_req)
    else:
        is_bulk = int(
            UNSUBSCRIBE_RE.search(body_raw + body_plain) is not None or
            any(x in (body_raw + body_plain).lower()
                for x in ["list-unsubscribe", "bulk mail", "mass mail", "newsletter"])
        )

    body_len_log = float(np.log1p(len(body_plain)))

    # avg_word_len_log — QUAN TRỌNG: phải log-transform giống lúc train
    avg_word_len     = sum(len(w) for w in words) / n_words
    avg_word_len_log = float(np.log1p(min(avg_word_len, 100)))  # clip ở 100 tránh outlier

    cap_chars   = sum(1 for c in body_plain if c.isupper())
    alpha_chars = sum(1 for c in body_plain if c.isalpha())
    capital_ratio = cap_chars / max(alpha_chars, 1)

    urgent_basic = {"urgent", "immediately", "expires", "suspended", "locked",
                    "winner", "prize", "congratulation", "khẩn", "ngay lập tức"}
    urgent_count = sum(1 for w in urgent_basic if w in combined)
    urgent_word_ratio = urgent_count / n_words

    subject_len = len(subject)

    subj_words   = set(WHITESPACE.split(subj_lower))
    body_words_s = set(WHITESPACE.split(body_lower[:500]))
    subject_body_overlap = len(subj_words & body_words_s) / max(len(subj_words), 1)

    is_reply_or_forward = int(bool(re.match(r"^\s*(re|fwd?)\s*:", subject, re.I)))

    has_unsubscribe  = int(bool(UNSUBSCRIBE_RE.search(body_raw + body_plain)))
    has_legal_footer = int(bool(LEGAL_FOOTER_RE.search(body_raw + body_plain)))
    has_tracking     = int(bool(TRANSACTIONAL_RE.search(body_raw + body_plain)))
    marketing_signals = has_unsubscribe + has_legal_footer + has_tracking

    feat_dict = {
        "num_shortened_urls":     num_shortened,
        "url_ip_based":           url_ip_based,
        "num_unique_link_domains": unique_link_doms,
        "text_to_link_ratio":     text_to_link_ratio,
        "phishing_keyword_score": phishing_kw_score,
        "subject_has_phish_kw":   subject_has_phish_kw,
        "asks_credentials":       asks_credentials,
        "urgency_threat_score":   urgency_score,
        "is_bulk":                is_bulk,
        "body_len_log":           round(body_len_log, 4),
        "avg_word_len_log":       round(avg_word_len_log, 4),
        "capital_ratio":          round(capital_ratio, 4),
        "urgent_word_ratio":      round(urgent_word_ratio, 6),
        "subject_len":            subject_len,
        "subject_body_overlap":   round(subject_body_overlap, 4),
        "is_reply_or_forward":    is_reply_or_forward,
        "marketing_signals":      marketing_signals,
        "has_unsubscribe":        has_unsubscribe,
        "has_legal_footer":       has_legal_footer,
    }

    # Trả về theo thứ tự FEATURE_NAMES (từ models/feature_names.json)
    result = [feat_dict.get(f, 0) for f in FEATURE_NAMES]

    # replace -1 → 0 (đồng bộ với lúc train)
    return [0 if v == -1 else v for v in result]

def build_reasons(data: dict, label: int, score: float, safe_signals: list) -> list:
    reasons = []
    subject = str(data.get("subject", "")).lower()
    body    = str(data.get("body",    ""))[:10000].lower()
    combined = subject + " " + body

    if label == 0:
        reasons.append(f"Score {score:.0%} — dưới ngưỡng phishing ({THRESHOLD:.0%})")
        if safe_signals:
            reasons.extend(safe_signals[:2])
        return reasons[:3]

    # Phishing reasons
    if int(data.get("spf_pass",  -1)) == 0: reasons.append("SPF: FAIL ")
    if int(data.get("dkim_pass", -1)) == 0: reasons.append("DKIM: FAIL ")

    sender = _get_domain(str(data.get("from", "")))
    reply  = _get_domain(str(data.get("reply_to", "")))
    if reply and _base_domain(reply) != _base_domain(sender):
        reasons.append(f"Reply-To ({reply}) ≠ From ({sender}) ")

    urls = URL_PAT.findall(str(data.get("body", ""))[:10000])
    url_doms = [_url_domain(u) for u in urls if _url_domain(u)]
    if any(d in SHORTENED_DOMAINS for d in url_doms):
        reasons.append("Chứa URL rút gọn ")
    if SUSPICIOUS_URL_RE.search(str(data.get("body", ""))):
        reasons.append("URL tên miền đáng ngờ (.xyz/.tk...) ")

    kws = [k for k in PHISHING_KEYWORDS if k in combined][:2]
    if kws:
        reasons.append(f"Từ khóa lừa đảo: \"{kws[0]}\" ")
    if any(w in combined for w in CREDENTIAL_WORDS):
        reasons.append("Yêu cầu thông tin đăng nhập/thẻ ")

    if sender not in TRUSTED_BRAND_DOMAINS:
        for brand in IMPERSONATED_BRANDS:
            if brand in combined and _base_domain(sender) != brand:
                reasons.append(f"Giả mạo thương hiệu: {brand} ")
                break

    urgency = URGENCY_RE.findall(combined)
    if urgency:
        reasons.append(f"Tạo áp lực khẩn cấp: \"{urgency[0][:30]}\" ")

    return (reasons or [f"Score phishing cao: {score:.0%}"])[:5]

# ROUTES

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status":        "ok",
        "model_loaded":  MODEL is not None,
        "n_features":    len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "threshold":     THRESHOLD,
        "version":       "v7",
        "model_info":    thresh_data if MODEL else {},
    })

@app.route("/predict", methods=["POST"])
@rate_limit
def predict():
    if MODEL is None:
        return jsonify({"error": "Model chưa load. Chạy 08_train_v7.py trước."}), 503

    data = request.get_json(force=True, silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400
    if not data.get("subject") and not data.get("body"):
        return jsonify({"error": "Cần subject hoặc body"}), 400

    try:
        # Layer 1: Auth rule (SPF+DKIM từ raw headers)
        if rule_auth_trusted(data):
            return jsonify({
                "label": 0, "label_vi": "An toàn", "label_en": "Safe",
                "risk_level": "low", "color": "#22c55e",
                "score": 0.02, "confidence": 98.0,
                "method": "rule_auth",
                "reasons": ["Sender xác thực: SPF+DKIM PASS, domain uy tín ✓"],
            })

        # Layer 2: Content-based safe signals
        is_safe, safe_boost, safe_signals = rule_safe_signals(data)
        if is_safe:
            return jsonify({
                "label": 0, "label_vi": "An toàn", "label_en": "Safe",
                "risk_level": "low", "color": "#22c55e",
                "score": 0.05, "confidence": 95.0,
                "method": "rule_safe_signals",
                "reasons": [f"Email hợp lệ — {', '.join(safe_signals[:3])} ✓"],
            })

        # Layer 3: ML prediction
        features = extract_features(data)
        proba    = MODEL.predict_proba([features])[0]
        score    = float(proba[1])

        # Áp dụng safe boost
        score_adj = float(max(0.0, min(1.0, score - safe_boost)))
        label     = int(score_adj >= THRESHOLD)

        reasons = build_reasons(
            data, label, score_adj,
            safe_signals if label == 0 else None
        )

        if label == 1:
            risk  = "high" if score_adj >= 0.8 else "medium"
            color = "#ef4444" if score_adj >= 0.8 else "#f97316"
        else:
            risk  = "low" if score_adj < 0.25 else "medium"
            color = "#22c55e" if score_adj < 0.25 else "#f59e0b"

        return jsonify({
            "label":      label,
            "label_vi":   "Lừa đảo" if label else "An toàn",
            "label_en":   "Phishing" if label else "Safe",
            "risk_level": risk,
            "color":      color,
            "score":      round(score_adj, 4),
            "score_raw":  round(score, 4),
            "safe_boost": round(safe_boost, 4),
            "confidence": round(score_adj * 100 if label else (1 - score_adj) * 100, 1),
            "threshold":  THRESHOLD,
            "method":     "ml_v7",
            "proba": {
                "safe":     round((1 - score_adj) * 100, 1),
                "phishing": round(score_adj * 100, 1),
            },
            "reasons": reasons,
            "safe_signals": safe_signals[:3] if safe_signals else [],
        })

    except Exception as e:
        import traceback
        return jsonify({"error": str(e), "trace": traceback.format_exc()[:500]}), 500

@app.route("/predict_batch", methods=["POST"])
@rate_limit
def predict_batch():
    if MODEL is None:
        return jsonify({"error": "Model chưa load"}), 503

    emails = request.get_json(force=True, silent=True)
    if not isinstance(emails, list):
        return jsonify({"error": "Cần list emails"}), 400
    if len(emails) > 50:
        return jsonify({"error": "Tối đa 50 emails"}), 400

    results = []
    for em in emails:
        try:
            email_id = em.get("id", "")
            if rule_auth_trusted(em):
                results.append({"id": email_id, "label": 0, "label_vi": "An toàn",
                                 "score": 0.02, "risk_level": "low", "method": "rule_auth"})
                continue
            is_safe, safe_boost, _ = rule_safe_signals(em)
            if is_safe:
                results.append({"id": email_id, "label": 0, "label_vi": "An toàn",
                                 "score": 0.05, "risk_level": "low", "method": "rule_safe"})
                continue
            features  = extract_features(em)
            score     = float(MODEL.predict_proba([features])[0][1])
            score_adj = float(max(0.0, min(1.0, score - safe_boost)))
            label     = int(score_adj >= THRESHOLD)
            results.append({
                "id": email_id, "label": label,
                "label_vi": "Lừa đảo" if label else "An toàn",
                "score": round(score_adj, 4),
                "risk_level": "high" if label and score_adj >= 0.8 else "medium" if label else "low",
                "method": "ml_v7",
            })
        except Exception as e:
            results.append({"id": em.get("id", ""), "error": str(e)})

    return jsonify(results)

@app.route("/debug_features", methods=["POST"])
def debug_features():
    """Debug endpoint — xem features extract được từ email."""
    data = request.get_json(force=True, silent=True) or {}
    features = extract_features(data)
    _, safe_boost, safe_signals = rule_safe_signals(data)
    return jsonify({
        "features": dict(zip(FEATURE_NAMES, features)),
        "safe_boost": safe_boost,
        "safe_signals": safe_signals,
        "n_features": len(features),
    })

if __name__ == "__main__":
    print("  Phishing Detection API v7 — Production                ")
    print("  localhost:5000                                         ")
    print("   Layers: Rule Auth → Rule Safe → ML                    ")

    app.run(host="127.0.0.1", port=5000, debug=False)