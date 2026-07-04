import re, json, pickle, numpy as np, time
from pathlib import Path
from flask import Flask, request, jsonify
from flask_cors import CORS
from functools import wraps

app = Flask(__name__)
CORS(app)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2MB max request

MODEL_DIR = Path("models")

try:
    with open(MODEL_DIR / "best_model.pkl", "rb") as f: MODEL = pickle.load(f)
    with open(MODEL_DIR / "feature_names.json") as f:   FEATURE_NAMES = json.load(f)
    with open(MODEL_DIR / "threshold.json") as f:
        thresh_data = json.load(f)
        THRESHOLD = thresh_data.get("threshold", 0.5)
    print(f"[OK] Model loaded | {len(FEATURE_NAMES)} features | threshold={THRESHOLD:.3f}")
except FileNotFoundError as e:
    print(f"[ERROR] {e} — Chạy 04_train_model.py trước!")
    MODEL = None; FEATURE_NAMES = []; THRESHOLD = 0.5

# FIX: Chỉ WHITELIST CỨNG các domain thực sự không thể bị spoofed từ browser perspective
# Đây là những domain mà ngay cả khi auth = -1 (unknown), sender display còn xác nhận được
ULTRA_TRUSTED = {
    "gmail.com",       # Gmail gửi thông báo nội bộ trong Gmail interface
    "google.com",
    "accounts.google.com",
}

# Trusted nhưng cần auth rõ ràng (không accept unknown=-1)
TRUSTED_BRAND_DOMAINS = {
    "google.com", "googlemail.com", "gmail.com", "accounts.google.com",
    "microsoft.com", "outlook.com", "hotmail.com", "live.com", "office.com",
    "apple.com", "icloud.com",
    "amazon.com", "amazon.co.uk", "ses.amazonaws.com",
    "paypal.com", "paypal-communication.com",
    "facebook.com", "facebookmail.com", "meta.com",
    "instagram.com", "netflix.com",
    "linkedin.com", "e.linkedin.com", "em.linkedin.com",
    "dropbox.com", "github.com", "github.io",
    "stripe.com", "zoom.us", "slack.com",
    "adobe.com", "e.adobe.com",
    "spotify.com",
    "freepik.com", "mail.freepik.com", "em.freepik.com",
    "shopify.com", "twitter.com", "x.com",
}

SHORTENED_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "short.link", "rb.gy", "cutt.ly", "is.gd", "snip.ly", "bl.ink",
    "shorturl.at", "tiny.cc", "rebrand.ly", "clck.ru", "su.pr", "t.me",
}

IMPERSONATED_BRANDS = {
    "google", "microsoft", "apple", "amazon", "paypal", "facebook", "instagram",
    "netflix", "twitter", "linkedin", "dropbox", "outlook", "gmail", "yahoo",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "dhl", "fedex",
    "ups", "usps", "ebay", "shopify", "stripe", "zoom", "slack", "github",
    "adobe", "spotify", "docusign", "irs",
}

PHISHING_KEYWORDS = {
    "verify your account": 3, "verify your identity": 3,
    "confirm your account": 3, "confirm your identity": 3,
    "update your password": 3, "reset your password": 2,
    "your account has been suspended": 3, "your account has been locked": 3,
    "unauthorized access": 2, "unusual activity": 2,
    "click here to verify": 3, "click here to confirm": 3,
    "login to your account": 2, "sign in to your account": 2,
    "account will be terminated": 3, "action required": 2,
    "dear customer": 1, "dear user": 1, "dear account holder": 2,
    "immediate action required": 3, "expires in 24": 2, "expires in 48": 2,
    "claim your prize": 2, "you have won": 2,
    "wire transfer": 2, "western union": 2, "keep this confidential": 2,
    "lottery": 2, "inheritance": 2, "million dollars": 2,
}

CREDENTIAL_WORDS = {
    "password", "passwd", "username", "credit card", "card number", "cvv",
    "ssn", "social security", "bank account", "account number",
    "enter your", "provide your", "submit your", "verify your", "confirm your",
}

URGENCY_RE = re.compile(
    r"within \d+ hours?|within \d+ days?|expires? in \d+|immediately"
    r"|urgent|as soon as possible|asap|last chance|final notice"
    r"|your account will be|failure to|24 hours?|48 hours?", re.I
)

SUBJECT_PHISH_KEYWORDS = {
    "verify", "confirm", "suspended", "locked", "expired",
    "action required", "urgent", "warning", "alert",
    "account", "password", "login", "unauthorized",
    "invoice", "payment", "wire transfer", "lottery", "winner",
    "congratulations", "prize", "million",
}

URL_PAT      = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
HTML_TAG_PAT = re.compile(r"<[^>]+>")
WHITESPACE   = re.compile(r"\s+")
CDN_DOMAINS  = {
    "mailchimp", "sendgrid", "amazonaws", "cloudfront",
    "googleusercontent", "gstatic", "akamaihd", "salesforce",
    "constantcontact", "mailgun",
}

_rate_cache = {}
MAX_REQUESTS_PER_MIN = 60

def rate_limit(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ip = request.remote_addr or "unknown"
        now = time.time()
        window_start = now - 60
        _rate_cache[ip] = [t for t in _rate_cache.get(ip, []) if t > window_start]
        if len(_rate_cache[ip]) >= MAX_REQUESTS_PER_MIN:
            return jsonify({"error": "Rate limit exceeded"}), 429
        _rate_cache[ip].append(now)
        return f(*args, **kwargs)
    return decorated

def _get_domain(addr: str) -> str:
    try:
        m = re.search(r"@([\w.-]+)", str(addr))
        return m.group(1).lower() if m else ""
    except:
        return ""

def _base_domain(domain: str) -> str:
    parts = domain.split(".")
    return parts[-2].lower() if len(parts) >= 2 else domain.lower()

def _url_domain(url: str) -> str:
    try:
        from urllib.parse import urlparse
        return urlparse(url).netloc.lower().lstrip("www.")
    except:
        return ""

def rule_trusted_sender(data: dict):
    """
    FIX v4: Không accept auth=-1 (unknown) như pass nữa.

    Logic mới:
    - spf=1 AND dkim=1 AND domain trong TRUSTED_BRAND_DOMAINS → SAFE
    - Domain trong ULTRA_TRUSTED + context là internal → SAFE (cẩn thận)
    - Còn lại → None (để ML quyết định)

    Lý do: Chrome Extension không thể đọc raw email headers qua Gmail API
    nên auth thường = -1. Nếu accept -1 như trusted, attacker chỉ cần
    dùng @gmail.com lookalike là qua rule layer.
    """
    sender_domain = _get_domain(str(data.get("from", "")))
    spf_pass  = int(data.get("spf_pass", -1))
    dkim_pass = int(data.get("dkim_pass", -1))

    if not sender_domain:
        return None

    if sender_domain in TRUSTED_BRAND_DOMAINS:
        # Cả hai phải PASS rõ ràng (không accept unknown=-1)
        if spf_pass == 1 and dkim_pass == 1:
            return True
        # Fail rõ ràng → nghi ngờ, để ML
        if spf_pass == 0 or dkim_pass == 0:
            return None
        # Cả hai đều unknown (-1): không thể xác nhận → để ML quyết
        # (Đây là FIX chính: trước đây return True ở đây → security hole)
        return None

    return None

def extract_features(data: dict) -> list:
    """
    Đồng bộ với 02_extract_features.py v5.
    Input từ Chrome Extension.
    """
    subject   = str(data.get("subject", ""))[:2000]   # input validation
    body      = str(data.get("body", ""))[:50000]      # max 50KB body
    from_addr = str(data.get("from", ""))[:500]
    reply_to  = str(data.get("reply_to", ""))[:500]

    body_html  = body if HTML_TAG_PAT.search(body) else ""
    body_plain = HTML_TAG_PAT.sub(" ", body) if body_html else body
    html_only  = int(bool(body_html) and len(body_plain.strip()) < 50)
    combined   = (subject + " " + body_plain).lower()
    all_text   = combined + " " + body_html.lower()

    words     = [w for w in WHITESPACE.split(body_plain.strip()) if w]
    total_w   = max(len(words), 1)
    avg_word  = sum(len(w) for w in words) / total_w
    cap_chars = sum(1 for c in body_plain if c.isupper())
    alpha_ch  = sum(1 for c in body_plain if c.isalpha())
    cap_ratio = cap_chars / alpha_ch if alpha_ch else 0

    subj_words = set(WHITESPACE.split(subject.lower()))
    body_words = set(WHITESPACE.split(body_plain.lower()[:500]))
    overlap    = len(subj_words & body_words) / max(len(subj_words), 1)

    # AUTH (từ Extension, nếu có)
    spf_pass   = int(data.get("spf_pass",  -1))
    dkim_pass  = int(data.get("dkim_pass", -1))
    dmarc_pass = int(data.get("dmarc_pass", -1))

    # DOMAIN
    sender_dom  = _get_domain(from_addr)
    reply_dom   = _get_domain(reply_to)
    sender_base = _base_domain(sender_dom) if sender_dom else ""
    reply_base  = _base_domain(reply_dom)  if reply_dom  else ""

    reply_to_differs      = int(bool(reply_dom) and reply_base != sender_base) if sender_dom else 0
    sender_in_known_brands   = int(sender_base in IMPERSONATED_BRANDS)
    sender_in_trusted_domain = int(sender_dom  in TRUSTED_BRAND_DOMAINS)

    # URL
    all_urls    = []
    for u in URL_PAT.findall(all_text):
        if not u.startswith("http"): u = "http://" + u
        all_urls.append(u)
    url_domains = [_url_domain(u) for u in all_urls if _url_domain(u)]
    url_bases   = {_base_domain(d) for d in url_domains if d}

    num_shortened = sum(1 for d in url_domains if d in SHORTENED_DOMAINS)
    url_ip_based  = int(any(re.match(r"\d+\.\d+\.\d+\.\d+", d) for d in url_domains))
    foreign       = url_bases - {sender_base, ""} - CDN_DOMAINS
    from_link_mismatch   = min(len(foreign), 5)
    num_unique_link_doms = min(len(url_bases), 10)

    # CONTENT INTENT
    phishing_kw = min(sum(v for k, v in PHISHING_KEYWORDS.items() if k in combined), 15)
    subj_lower  = subject.lower()
    subject_has_phish_kw = int(any(kw in subj_lower for kw in SUBJECT_PHISH_KEYWORDS))
    asks_creds  = int(any(w in combined for w in CREDENTIAL_WORDS))
    asks_click  = int(
        ("click" in combined or "tap here" in combined) and
        any(w in combined for w in ["verify", "confirm", "update", "login",
                                     "account", "password", "secure", "claim"])
    )
    impersonates = 0
    if not sender_in_trusted_domain:
        for brand in IMPERSONATED_BRANDS:
            if brand in combined and sender_base != brand:
                impersonates = 1; break
    urgency_score = min(len(URGENCY_RE.findall(combined)), 5)

    # LINGUISTIC
    urgent_basic = {"urgent", "immediately", "expires", "suspended",
                    "locked", "winner", "prize", "congratulation"}
    # FIX: urgent_count bug (đồng bộ với 02_extract_features v5)
    urgent_r = sum(1 for w in urgent_basic if w in combined) / total_w  # ← FIXED

    # HEADER
    is_reply   = int(subj_lower.startswith(("re:", "fwd:", "fw:")))
    received_h = min(int(data.get("received_hops", 3)), 15)
    has_mime   = int(data.get("has_mime", 1))
    date_valid = int(data.get("header_date_valid", 1))
    num_to     = min(int(data.get("num_to_addresses", 1)), 20)
    is_bulk    = int(data.get("is_bulk", 0))

    feat_dict = {
        # DOMAIN
        "reply_to_differs":          reply_to_differs,
        "sender_in_known_brands":    sender_in_known_brands,
        "sender_in_trusted_domain":  sender_in_trusted_domain,
        # URL
        "num_shortened_urls":        num_shortened,
        "url_ip_based":              url_ip_based,
        "from_link_domain_mismatch": from_link_mismatch,
        "num_unique_link_domains":   num_unique_link_doms,
        # CONTENT INTENT
        "phishing_keyword_score":    phishing_kw,
        "subject_has_phish_kw":      subject_has_phish_kw,
        "asks_credentials":          asks_creds,
        "asks_click_link":           asks_click,
        "impersonates_brand":        impersonates,
        "urgency_threat_score":      urgency_score,
        # LINGUISTIC
        "capital_ratio":             round(cap_ratio, 4),
        "urgent_word_ratio":         round(urgent_r, 6),
        "avg_word_len":              round(avg_word, 3),
        "body_len_log":              float(np.log1p(len(body_plain))),
        "subject_len":               len(subject),
        "subject_body_overlap":      round(overlap, 4),
        "is_reply_or_forward":       is_reply,
        # HEADER
        "received_hops":             received_h,
        "has_mime":                  has_mime,
        "html_only_body":            html_only,
        "header_date_valid":         date_valid,
        "num_to_addresses":          num_to,
        "is_bulk":                   is_bulk,
        # AUTH (chỉ dùng ở rule layer, không train)
        "spf_pass":                  spf_pass,
        "dkim_pass":                 dkim_pass,
        "dmarc_pass":                dmarc_pass,
    }
    return [feat_dict.get(f, 0) for f in FEATURE_NAMES]

def get_reasons(data: dict, label: int, score: float) -> list:
    reasons = []
    subject  = str(data.get("subject", "")).lower()
    body     = str(data.get("body", ""))[:10000].lower()
    combined = subject + " " + body

    if label == 0:
        reasons.append(f"Score: {score:.1%} — dưới ngưỡng phishing")
        if int(data.get("spf_pass", -1)) == 1: reasons.append("SPF: PASS ✓")
        if int(data.get("dkim_pass", -1)) == 1: reasons.append("DKIM: PASS ✓")
        if int(data.get("is_bulk", 0)) == 1: reasons.append("Email marketing hợp lệ ✓")
        return reasons[:3]

    # Phishing reasons
    if int(data.get("spf_pass",  -1)) == 0: reasons.append("SPF: FAIL ")
    if int(data.get("dkim_pass", -1)) == 0: reasons.append("DKIM: FAIL ")
    if int(data.get("dmarc_pass",-1)) == 0: reasons.append("DMARC: FAIL ")

    sender_dom = _get_domain(str(data.get("from", "")))
    reply_dom  = _get_domain(str(data.get("reply_to", "")))
    if reply_dom and _base_domain(reply_dom) != _base_domain(sender_dom):
        reasons.append(f"Reply-To ({reply_dom}) ≠ From ({sender_dom}) ")

    urls = URL_PAT.findall(str(data.get("body", ""))[:10000])
    url_doms = [_url_domain(u) for u in urls if _url_domain(u)]
    if any(d in SHORTENED_DOMAINS for d in url_doms):
        reasons.append("Chứa URL rút gọn ")
    if any(re.match(r"\d+\.\d+\.\d+\.\d+", d) for d in url_doms):
        reasons.append("URL dùng địa chỉ IP trực tiếp ")

    kw_found = [k for k in PHISHING_KEYWORDS if k in combined][:2]
    if kw_found:
        reasons.append(f"Từ khóa lừa đảo: \"{kw_found[0]}\"")
    if any(w in combined for w in CREDENTIAL_WORDS):
        reasons.append("Yêu cầu thông tin đăng nhập / tài khoản ")

    if not _get_domain(str(data.get("from", ""))) in TRUSTED_BRAND_DOMAINS:
        for brand in IMPERSONATED_BRANDS:
            sender_base = _base_domain(sender_dom) if sender_dom else ""
            if brand in combined and sender_base != brand:
                reasons.append(f"Giả mạo thương hiệu: {brand} ")
                break

    urgency = URGENCY_RE.findall(combined)
    if urgency:
        reasons.append(f"Tạo áp lực khẩn cấp: \"{urgency[0]}\" ")

    return reasons[:5] if reasons else [f"Score phishing cao: {score:.1%}"]

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "model_loaded": MODEL is not None,
        "features": len(FEATURE_NAMES),
        "threshold": THRESHOLD,
        "feature_names": FEATURE_NAMES,
        "version": "v4",
    })

@app.route("/predict", methods=["POST"])
@rate_limit
def predict():
    if MODEL is None:
        return jsonify({"error": "Model chưa load. Chạy 04_train_model.py trước."}), 503

    data = request.get_json(force=True, silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body"}), 400

    # Input validation
    if not data.get("subject") and not data.get("body"):
        return jsonify({"error": "Cần ít nhất subject hoặc body"}), 400

    try:
        # Layer 1: Rule-based (FIXED: không accept auth unknown=-1)
        trusted = rule_trusted_sender(data)
        if trusted:
            return jsonify({
                "label": 0, "label_en": "Safe", "label_vi": "An toàn",
                "risk_level": "low", "color": "#22c55e",
                "score": 0.02, "confidence": 98.0,
                "method": "rule",
                "reasons": ["Sender xác thực: SPF+DKIM PASS, domain uy tín"],
            })

        # Layer 2: ML
        features = extract_features(data)
        proba    = MODEL.predict_proba([features])[0]
        score    = float(proba[1])
        label    = int(score >= THRESHOLD)
        reasons  = get_reasons(data, label, score)

        # Risk level granular
        if label == 1:
            risk = "high" if score >= 0.8 else "medium"
            color = "#ef4444" if score >= 0.8 else "#f97316"
        else:
            risk  = "low" if score < 0.2 else "medium"
            color = "#22c55e" if score < 0.2 else "#f59e0b"

        return jsonify({
            "label":      label,
            "label_en":   "Phishing" if label else "Safe",
            "label_vi":   "Lừa đảo"  if label else "An toàn",
            "risk_level": risk,
            "color":      color,
            "score":      round(score, 4),
            "confidence": round(score * 100 if label else (1 - score) * 100, 1),
            "threshold":  THRESHOLD,
            "method":     "ml",
            "proba":      {"safe": round(proba[0]*100, 1), "phishing": round(score*100, 1)},
            "reasons":    reasons,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/predict_batch", methods=["POST"])
@rate_limit
def predict_batch():
    if MODEL is None:
        return jsonify({"error": "Model chưa load"}), 503

    emails = request.get_json(force=True, silent=True)
    if not isinstance(emails, list):
        return jsonify({"error": "Cần list emails"}), 400
    if len(emails) > 50:
        return jsonify({"error": "Tối đa 50 emails mỗi request"}), 400

    results = []
    for em in emails:
        try:
            trusted = rule_trusted_sender(em)
            if trusted:
                results.append({
                    "id": em.get("id", ""), "label": 0,
                    "label_vi": "An toàn", "score": 0.02,
                    "risk_level": "low", "method": "rule"
                })
                continue
            features = extract_features(em)
            proba    = MODEL.predict_proba([features])[0]
            score    = float(proba[1])
            label    = int(score >= THRESHOLD)
            results.append({
                "id":        em.get("id", ""),
                "label":     label,
                "label_vi":  "Lừa đảo" if label else "An toàn",
                "score":     round(score, 4),
                "risk_level":"high" if label and score >= 0.8 else ("medium" if label else "low"),
                "method":    "ml",
            })
        except Exception as e:
            results.append({"id": em.get("id", ""), "error": str(e)})

    return jsonify(results)

if __name__ == "__main__":
    print("  Phishing Detection API v4 — FIXED                      ")
    print("  localhost:5000 | Rule (spf+dkim=PASS) → ML             ")
    app.run(host="127.0.0.1", port=5000, debug=False)