import re, email, mailbox, hashlib, warnings, unicodedata
from pathlib import Path
from email import policy
from email.utils import parseaddr, getaddresses
from urllib.parse import urlparse

import numpy as np
import pandas as pd
from tqdm import tqdm

warnings.filterwarnings("ignore")

BASE_DIR   = Path("raw_data")
SPAM_DIR   = BASE_DIR / "spamassassin"
FIG_DIR    = BASE_DIR / "figshare"
NAZ_DIR    = BASE_DIR / "nazario"
ENRON_DIR  = BASE_DIR / "enron"
LING_DIR   = BASE_DIR / "ling_spam"
OUTPUT_DIR = Path("dataset")
OUTPUT_DIR.mkdir(exist_ok=True)

URL_PATTERN  = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
HTML_TAG_PAT = re.compile(r"<[^>]+>")
WHITESPACE   = re.compile(r"\s+")

IMPERSONATED_BRANDS = {
    "google", "microsoft", "apple", "amazon", "paypal", "facebook",
    "instagram", "netflix", "twitter", "linkedin", "dropbox", "outlook",
    "gmail", "yahoo", "chase", "wellsfargo", "bankofamerica", "citibank",
    "hsbc", "dhl", "fedex", "ups", "usps", "ebay", "shopify", "stripe",
    "zoom", "slack", "github", "adobe", "spotify", "docusign", "irs",
    "vietcombank", "bidv", "vpbank", "techcombank", "acb", "tpbank",
    "mbbank", "sacombank", "agribank", "momo", "zalopay", "vnpay",
    "shopeepay", "shopee", "lazada", "tiki", "sendo", "vnpt", "viettel",
}

TRUSTED_SENDER_DOMAINS = {
    "google.com", "googlemail.com", "gmail.com", "accounts.google.com",
    "microsoft.com", "outlook.com", "hotmail.com", "live.com", "office.com",
    "apple.com", "icloud.com",
    "amazon.com", "amazon.co.uk", "ses.amazonaws.com", "amazonses.com",
    "paypal.com", "paypal-communication.com",
    "facebook.com", "facebookmail.com", "meta.com",
    "instagram.com", "netflix.com",
    "linkedin.com", "e.linkedin.com", "em.linkedin.com",
    "dropbox.com", "github.com", "github.io",
    "stripe.com", "zoom.us", "slack.com", "adobe.com",
    "spotify.com", "shopify.com", "twitter.com", "x.com",
    "steampowered.com", "steam-powered.com",
    "pubgmobile.com", "mail.pubgmobile.com",
    "garena.com", "security.garena.com",
    "epicgames.com", "riotgames.com", "blizzard.com",
    "ea.com", "ubisoft.com", "nintendo.com",
    "sendgrid.net", "mailchimp.com", "mailgun.org",
    "constantcontact.com", "klaviyo.com",
    "mail-messaging.com",
    "vietcombank.com.vn", "bidv.com.vn", "vpbank.com.vn",
    "techcombank.com.vn", "acb.com.vn", "tpbank.vn", "mbbank.com.vn",
    "momo.vn", "zalopay.vn", "vnpay.vn",
    "shopee.vn", "lazada.vn", "tiki.vn",
    "vnpt.vn", "vinaphone.com.vn", "viettel.com.vn",
}

CDN_AND_TRACKING = {
    "mailchimp", "sendgrid", "amazonaws", "cloudfront",
    "googleusercontent", "gstatic", "akamaihd",
    "salesforce", "constantcontact", "mailgun",
    "klaviyo", "hubspot", "marketo",
    "steamstatic", "steampowered", "akamaized",
    "pubgmobile", "garena",
}

SHORTENED_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "short.link", "rb.gy", "cutt.ly", "is.gd", "snip.ly", "bl.ink",
    "shorturl.at", "tiny.cc", "rebrand.ly", "clck.ru", "t.me",
}

STRONG_PHISHING_PHRASES = {
    "verify your account": 3,
    "confirm your account": 3,
    "verify your identity": 3,
    "update your password": 3,
    "your account has been suspended": 4,
    "your account has been locked": 4,
    "account will be terminated": 4,
    "account will be closed": 4,
    "unauthorized access detected": 3,
    "unusual sign-in activity": 3,
    "click here to verify": 3,
    "click here to confirm": 3,
    "dear customer": 1,
    "dear valued customer": 2,
    "dear account holder": 2,
    "dear user": 1,
    "nigerian": 2,
    "wire transfer": 2,
    "western union": 2,
    "keep this confidential": 3,
    "lottery": 2,
    "inheritance": 2,
    "million dollars": 2,
    "billion dollars": 2,
    "you have won": 2,
    "claim your prize": 2,
    "you have been selected": 2,
    "immediate action required": 3,
    "account will expire": 2,
    "expires in 24 hours": 3,
    "expires in 48 hours": 2,
    "tài khoản bị khóa": 3,
    "xác minh tài khoản": 2,
    "cung cấp otp": 3,
    "nhập mã otp": 3,
    "tài khoản sẽ bị": 3,
    "chuyển tiền khẩn": 3,
    "trúng thưởng": 2,
    "nhận thưởng ngay": 2,
}

CREDENTIAL_REQUEST_PATTERNS = [
    r"enter your (password|pin|cvv|ssn|social security)",
    r"provide your (credit card|bank account|account number)",
    r"submit your (password|login|credentials)",
    r"type your (password|pin|otp)",
    r"input your (password|pin|otp)",
    r"nhập (mật khẩu|otp|số thẻ|mã pin)",
    r"cung cấp (số thẻ|otp|mật khẩu)",
]
CREDENTIAL_RE = re.compile("|".join(CREDENTIAL_REQUEST_PATTERNS), re.I)

URGENCY_PATTERNS = [
    r"within \d+ hours?",
    r"within \d+ days?",
    r"expires? in \d+",
    r"immediate(?:ly)?\s+(?:action|response|attention)",
    r"last chance",
    r"final (?:notice|warning|reminder)",
    r"your account will be (?:suspended|closed|terminated|deleted)",
    r"failure to (?:comply|respond|verify)",
    r"trong vòng \d+ giờ",
    r"hết hạn sau \d+",
    r"khẩn cấp",
]
URGENCY_RE = re.compile("|".join(URGENCY_PATTERNS), re.I)

MARKETING_SAFE_SIGNALS = [
    r"unsubscribe",
    r"opt.?out",
    r"manage (your )?preferences",
    r"view (this email|in browser)",
    r"you(?:'re| are) receiving this (?:email|newsletter|message)",
    r"sent to .+@",
    r"privacy policy",
    r"terms of service",
    r"©\s*20\d\d",
    r"all rights reserved",
    r"hủy đăng ký",
    r"quản lý tùy chọn",
]
MARKETING_RE = re.compile("|".join(MARKETING_SAFE_SIGNALS), re.I)

SUBJECT_PHISH_PHRASES = {
    "account suspended", "account locked", "account verification",
    "action required", "urgent action", "security alert",
    "unauthorized access", "suspicious activity", "verify now",
    "account will be", "confirm your", "update your account",
    "password expired", "login attempt", "unusual activity",
    "tài khoản bị", "xác minh ngay", "khẩn cấp", "trúng thưởng",
    "nhận tiền ngay", "cảnh báo bảo mật",
}


def safe_str(val, max_len=100000) -> str:
    if val is None: return ""
    try:
        return unicodedata.normalize("NFKD", str(val))[:max_len]
    except Exception:
        return ""

def decode_header_field(field_val) -> str:
    if not field_val: return ""
    try:
        from email.header import decode_header as _dh
        parts = _dh(str(field_val))
        result = []
        for raw, enc in parts:
            if isinstance(raw, bytes):
                result.append(raw.decode(enc or "utf-8", errors="replace"))
            else:
                result.append(str(raw))
        return " ".join(result)
    except Exception:
        return safe_str(field_val)

def get_body(msg) -> tuple:
    plain_parts, html_parts = [], []
    try:
        if msg.is_multipart():
            for part in msg.walk():
                ct = part.get_content_type()
                cd = str(part.get("Content-Disposition", ""))
                if "attachment" in cd: continue
                payload = part.get_payload(decode=True)
                if not payload: continue
                charset = part.get_content_charset() or "utf-8"
                text = payload.decode(charset, errors="replace")
                if ct == "text/plain":
                    plain_parts.append(text)
                elif ct == "text/html":
                    html_parts.append(text)
        else:
            ct = msg.get_content_type()
            payload = msg.get_payload(decode=True)
            if payload:
                charset = msg.get_content_charset() or "utf-8"
                text = payload.decode(charset, errors="replace")
                if ct == "text/html":
                    html_parts.append(text)
                else:
                    plain_parts.append(text)
    except Exception:
        pass
    plain = " ".join(plain_parts)
    html  = " ".join(html_parts)
    if not plain and html:
        plain = HTML_TAG_PAT.sub(" ", html)
    html_only = int(not " ".join(plain_parts).strip() and bool(html))
    return plain, html, html_only

def extract_domain(addr: str) -> str:
    try:
        _, email_addr = parseaddr(addr)
        if "@" in email_addr:
            return email_addr.split("@")[1].lower().strip()
    except Exception:
        pass
    return ""

def get_base_domain(domain: str) -> str:
    parts = domain.split(".")
    if len(parts) >= 2:
        return parts[-2].lower()
    return domain.lower()

def parse_urls(text: str) -> list:
    urls = URL_PATTERN.findall(text)
    result = []
    for url in urls:
        if not url.startswith("http"):
            url = "http://" + url
        result.append(url)
    return result

def get_url_domain(url: str) -> str:
    try:
        return urlparse(url).netloc.lower().lstrip("www.")
    except Exception:
        return ""

def parse_auth_results(msg) -> dict:
    result = {"spf_pass": -1, "dkim_pass": -1, "dmarc_pass": -1}
    auth_headers = msg.get_all("Authentication-Results") or []
    auth_headers += msg.get_all("ARC-Authentication-Results") or []
    combined = " ".join(safe_str(h).lower() for h in auth_headers)
    if not combined:
        spf_h = msg.get_all("Received-SPF") or []
        combined += " ".join(safe_str(h).lower() for h in spf_h)
    if combined:
        if "spf=pass" in combined:        result["spf_pass"] = 1
        elif "spf=fail" in combined or "spf=softfail" in combined: result["spf_pass"] = 0
        elif "spf=" in combined:          result["spf_pass"] = 0
        if "dkim=pass" in combined:       result["dkim_pass"] = 1
        elif "dkim=fail" in combined:     result["dkim_pass"] = 0
        elif "dkim=" in combined:         result["dkim_pass"] = 0
        if "dmarc=pass" in combined:      result["dmarc_pass"] = 1
        elif "dmarc=fail" in combined:    result["dmarc_pass"] = 0
        elif "dmarc=" in combined:        result["dmarc_pass"] = 0
    return result


def extract_features(subject: str, body_plain: str, body_html: str,
                     msg=None, source: str = "", label: int = 0,
                     html_only: int = 0) -> dict:
    try:
        combined  = (subject + " " + body_plain).lower()
        all_text  = combined + " " + body_html.lower()
        words     = [w for w in WHITESPACE.split(body_plain.strip()) if w]
        total_w   = max(len(words), 1)
        subj_lower = subject.lower()

        auth = {"spf_pass": -1, "dkim_pass": -1, "dmarc_pass": -1}
        from_raw = reply_to = to_raw = date_raw = mime_ver = ""
        received_hops = -1
        has_list_unsub = 0

        if msg is not None:
            auth = parse_auth_results(msg)
            from_raw  = safe_str(msg.get("From", ""))
            reply_to  = safe_str(msg.get("Reply-To", ""))
            to_raw    = safe_str(msg.get("To", ""))
            date_raw  = safe_str(msg.get("Date", ""))
            mime_ver  = safe_str(msg.get("MIME-Version", ""))
            received_hops = min(len(msg.get_all("Received") or []), 15)
            has_list_unsub = int(bool(msg.get("List-Unsubscribe")))

        sender_domain = extract_domain(from_raw) if from_raw else ""
        reply_domain  = extract_domain(reply_to) if reply_to else ""
        sender_base   = get_base_domain(sender_domain) if sender_domain else ""
        reply_base    = get_base_domain(reply_domain) if reply_domain else ""

        sender_in_trusted = int(sender_domain in TRUSTED_SENDER_DOMAINS)
        sender_base_is_brand = int(sender_base in IMPERSONATED_BRANDS)

        reply_to_differs = int(
            bool(reply_domain) and reply_base != sender_base
        ) if sender_domain else 0

        trust_score = 0
        if auth["spf_pass"] == 1:   trust_score += 2
        if auth["dkim_pass"] == 1:  trust_score += 2
        if auth["dmarc_pass"] == 1: trust_score += 1
        if sender_in_trusted:       trust_score += 3
        if auth["spf_pass"] == 0:   trust_score -= 2
        if auth["dkim_pass"] == 0:  trust_score -= 2
        if reply_to_differs:        trust_score -= 1
        trust_score = max(-5, min(8, trust_score))

        all_urls     = parse_urls(all_text)
        url_domains  = [get_url_domain(u) for u in all_urls if get_url_domain(u)]
        url_base_set = {get_base_domain(d) for d in url_domains if d}

        num_shortened = sum(1 for d in url_domains if d in SHORTENED_DOMAINS)
        url_ip_based  = int(any(
            re.match(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", d)
            for d in url_domains
        ))

        if sender_base and url_base_set:
            cdn_bases = CDN_AND_TRACKING | {sender_base}
            real_foreign = {d for d in url_base_set
                           if d and not any(cdn in d for cdn in CDN_AND_TRACKING)}
            real_foreign -= {sender_base}
            from_link_mismatch = min(len(real_foreign), 5)
        else:
            from_link_mismatch = 0

        num_unique_link_domains = min(len(url_base_set), 10)

        phishing_kw_score = min(
            sum(score for phrase, score in STRONG_PHISHING_PHRASES.items()
                if phrase in combined), 15
        )

        subject_has_phish = int(
            any(phrase in subj_lower for phrase in SUBJECT_PHISH_PHRASES)
        )

        asks_credentials = int(bool(CREDENTIAL_RE.search(combined)))

        urgency_matches = URGENCY_RE.findall(combined)
        urgency_score   = min(len(urgency_matches), 5)

        impersonates_brand = 0
        if not sender_in_trusted and sender_domain:
            for brand in IMPERSONATED_BRANDS:
                if brand in combined and sender_base != brand:
                    impersonates_brand = 1
                    break

        marketing_signals = len(MARKETING_RE.findall(combined))
        has_unsubscribe   = int("unsubscribe" in combined or
                                "hủy đăng ký" in combined or
                                has_list_unsub == 1)

        has_legal_footer = int(bool(
            re.search(r"©\s*20\d\d|all rights reserved|privacy policy|"
                      r"terms of service|điều khoản|chính sách bảo mật", combined, re.I)
        ))

        cap_chars   = sum(1 for c in body_plain if c.isupper())
        alpha_chars = sum(1 for c in body_plain if c.isalpha())
        cap_ratio   = cap_chars / alpha_chars if alpha_chars else 0

        avg_word_len    = sum(len(w) for w in words) / total_w
        body_len_log    = float(np.log1p(len(body_plain)))
        subject_len     = len(subject)
        is_reply_or_fwd = int(subj_lower.startswith(("re:", "fwd:", "fw:")))

        subj_words = set(WHITESPACE.split(subj_lower))
        body_words = set(WHITESPACE.split(body_plain.lower()[:500]))
        subj_overlap = len(subj_words & body_words) / max(len(subj_words), 1)

        urgent_basic = {"urgent", "immediately", "expires", "suspended",
                        "locked", "winner", "prize", "congratulation",
                        "khẩn cấp", "trúng thưởng"}
        urgent_count = sum(1 for w in urgent_basic if w in combined)
        urgent_ratio = urgent_count / total_w

        url_to_text_ratio = min(len(all_urls) / max(total_w / 10, 1), 5)

        is_bulk = int(has_list_unsub == 1 or marketing_signals >= 2)

        hops_clean = received_hops if received_hops >= 0 else 0

        has_mime = int(bool(mime_ver)) if mime_ver else -1

        date_valid = 0
        if date_raw:
            try:
                from email.utils import parsedate_to_datetime
                parsedate_to_datetime(date_raw)
                date_valid = 1
            except Exception:
                pass

        to_addrs = getaddresses([to_raw]) if to_raw else []
        num_to   = min(len(to_addrs), 20)

        content_hash = hashlib.md5(
            (subject + body_plain[:200]).encode("utf-8", errors="replace")
        ).hexdigest()

        return {
            "spf_pass":               auth["spf_pass"],
            "dkim_pass":              auth["dkim_pass"],
            "dmarc_pass":             auth["dmarc_pass"],
            "trust_score":            trust_score,
            "sender_in_trusted":      sender_in_trusted,
            "reply_to_differs":       reply_to_differs,
            "num_shortened_urls":     num_shortened,
            "url_ip_based":           url_ip_based,
            "from_link_mismatch":     from_link_mismatch,
            "num_unique_link_domains":num_unique_link_domains,
            "url_to_text_ratio":      round(url_to_text_ratio, 3),
            "phishing_kw_score":      phishing_kw_score,
            "subject_has_phish":      subject_has_phish,
            "asks_credentials":       asks_credentials,
            "urgency_score":          urgency_score,
            "impersonates_brand":     impersonates_brand,
            "marketing_signals":      min(marketing_signals, 5),
            "has_unsubscribe":        has_unsubscribe,
            "has_legal_footer":       has_legal_footer,
            "is_bulk":                is_bulk,
            "capital_ratio":          round(cap_ratio, 4),
            "urgent_word_ratio":      round(urgent_ratio, 6),
            "avg_word_len":           round(avg_word_len, 3),
            "body_len_log":           round(body_len_log, 4),
            "subject_len":            subject_len,
            "subject_body_overlap":   round(subj_overlap, 4),
            "is_reply_or_forward":    is_reply_or_fwd,
            "html_only_body":         html_only,
            "received_hops":          hops_clean,
            "has_mime":               has_mime,
            "header_date_valid":      date_valid,
            "num_to_addresses":       num_to,
            "sender_domain":          sender_domain[:100],
            "subject":                subject[:500],
            "body":                   body_plain[:5000],
            "source_dataset":         source,
            "label":                  label,
            "content_hash":           content_hash,
        }
    except Exception as e:
        return None


def build_csv_record(subject: str, body: str, lbl: int, source: str) -> dict:
    try:
        body_html  = body if HTML_TAG_PAT.search(body) else ""
        body_plain = HTML_TAG_PAT.sub(" ", body) if body_html else body
        html_only  = int(bool(body_html) and not body_plain.strip())
        return extract_features(subject, body_plain, body_html,
                                msg=None, source=source, label=lbl,
                                html_only=html_only)
    except Exception:
        return None


def parse_figshare_csv() -> list:
    records = []
    PHISHING_SOURCES = {"Nazario.csv", "Nigerian_Fraud.csv"}

    for fname in ["Nazario.csv", "CEAS_08.csv", "Nigerian_Fraud.csv",
                  "TREC_07.csv", "Enron.csv", "Ling.csv", "SpamAssassin.csv"]:
        fpath = FIG_DIR / fname
        if not fpath.exists(): continue
        try:
            df = pd.read_csv(fpath, low_memory=False)
            col_map = {c.lower(): c for c in df.columns}
            subj_col  = col_map.get("subject") or ""
            body_col  = col_map.get("body") or col_map.get("text") or col_map.get("content") or ""
            label_col = col_map.get("label") or col_map.get("class") or ""

            if not body_col or not label_col:
                print(f"  [SKIP] {fname}: không tìm được body/label column")
                continue

            is_phishing_source = fname in PHISHING_SOURCES

            for _, row in df.iterrows():
                try:
                    lbl = 1 if is_phishing_source else 0
                    subj = str(row[subj_col]) if subj_col else ""
                    body = str(row[body_col])
                    rec  = build_csv_record(subj, body, lbl,
                                            f"figshare_{fname.replace('.csv','')}")
                    if rec: records.append(rec)
                except Exception:
                    pass
            print(f"  figshare/{fname}: {len(df)} rows → label={'phishing' if is_phishing_source else 'safe'}")
        except Exception as e:
            print(f"  [ERROR] {fname}: {e}")
    return records


def parse_spamassassin() -> list:
    records = []
    label_map = {
        "easy_ham": 0, "easy_ham_2": 0, "hard_ham": 0, "hard_ham_2": 0,
        "spam": 0, "spam_2": 0,
    }
    folders = list(SPAM_DIR.glob("*"))
    if not folders:
        print("  [WARN] SpamAssassin chưa download.")
        return records
    for folder in sorted(folders):
        if not folder.is_dir(): continue
        label = label_map.get(folder.name)
        if label is None: continue
        files = list(folder.glob("*"))
        for fpath in tqdm(files, desc=f"  SA/{folder.name}", ncols=80, leave=False):
            try:
                raw = fpath.read_bytes()
                msg = email.message_from_bytes(raw, policy=policy.default)
                subj = decode_header_field(msg.get("Subject", ""))
                plain, html, html_only = get_body(msg)
                rec = extract_features(subj, plain, html, msg=msg,
                                       source="spamassassin", label=label,
                                       html_only=html_only)
                if rec: records.append(rec)
            except Exception:
                pass
    print(f"  SpamAssassin: {len(records)} records (all safe=0)")
    return records


def parse_nazario_mbox() -> list:
    records = []
    mbox_files = list(NAZ_DIR.glob("*.mbox")) + list(NAZ_DIR.glob("phishing*.mbox"))
    if not mbox_files:
        print("  [WARN] Nazario mbox không tìm thấy.")
        return records
    for mbox_path in mbox_files:
        try:
            mbox = mailbox.mbox(str(mbox_path))
            for msg in tqdm(mbox, desc=f"  Nazario/{mbox_path.name}", ncols=80, leave=False):
                try:
                    subj = decode_header_field(msg.get("Subject", ""))
                    plain, html, html_only = get_body(msg)
                    rec = extract_features(subj, plain, html, msg=msg,
                                           source="nazario", label=1,
                                           html_only=html_only)
                    if rec: records.append(rec)
                except Exception:
                    pass
        except Exception as e:
            print(f"  [ERROR] {mbox_path}: {e}")
    print(f"  Nazario mbox: {len(records)} records")
    return records


def parse_enron_csv() -> list:
    records = []
    csv_path = ENRON_DIR / "emails.csv"
    if not csv_path.exists():
        print("  [WARN] Enron emails.csv không tìm thấy.")
        return records
    try:
        df = pd.read_csv(csv_path, usecols=["message"], nrows=20000)
        for _, row in tqdm(df.iterrows(), total=len(df), desc="  Enron", ncols=80):
            try:
                msg  = email.message_from_string(str(row["message"]), policy=policy.default)
                subj = decode_header_field(msg.get("Subject", ""))
                plain, html, html_only = get_body(msg)
                rec  = extract_features(subj, plain, html, msg=msg,
                                        source="enron", label=0,
                                        html_only=html_only)
                if rec: records.append(rec)
            except Exception:
                pass
    except Exception as e:
        print(f"  [ERROR] Enron: {e}")
    print(f"  Enron: {len(records)} records")
    return records


def parse_ling_spam() -> list:
    records = []
    ling_csv = LING_DIR / "lingspam.csv"
    if not ling_csv.exists():
        print("  [WARN] Ling-Spam không tìm thấy.")
        return records
    try:
        df = pd.read_csv(ling_csv, low_memory=False)
        col_map   = {c.lower(): c for c in df.columns}
        label_col = col_map.get("label") or col_map.get("class") or ""
        body_col  = col_map.get("body") or col_map.get("text") or col_map.get("content") or ""
        subj_col  = col_map.get("subject") or ""
        if not body_col or not label_col:
            print("  [SKIP] Ling-Spam: không tìm được columns")
            return records
        for _, row in df.iterrows():
            try:
                subj = str(row[subj_col]) if subj_col else ""
                body = str(row[body_col])
                rec  = build_csv_record(subj, body, 0, "ling_spam")
                if rec: records.append(rec)
            except Exception:
                pass
    except Exception as e:
        print(f"  [ERROR] Ling-Spam: {e}")
    print(f"  Ling-Spam: {len(records)} records")
    return records


def parse_existing_csv() -> list:
    csv_path = OUTPUT_DIR / "phishing_dataset_clean.csv"
    if not csv_path.exists():
        print("  [WARN] phishing_dataset_clean.csv chưa có.")
        return []

    print("  Đọc dataset hiện tại và tính lại features...")
    df = pd.read_csv(csv_path, low_memory=False)
    records = []

    for _, row in tqdm(df.iterrows(), total=len(df), desc="  Recalc features", ncols=80):
        try:
            subj  = str(row.get("subject", "") or "")
            body  = str(row.get("body", "") or "")
            lbl   = int(row.get("label", 0))
            src   = str(row.get("source_dataset", "existing"))

            body_html  = body if HTML_TAG_PAT.search(body) else ""
            body_plain = HTML_TAG_PAT.sub(" ", body) if body_html else body
            html_only  = int(bool(body_html) and not body_plain.strip())

            rec = extract_features(subj, body_plain, body_html,
                                   msg=None, source=src, label=lbl,
                                   html_only=html_only)
            if rec: records.append(rec)
        except Exception:
            pass

    print(f"  Recalculated: {len(records)} records")
    return records


if __name__ == "__main__":
    print("  EMAIL PHISHING — FEATURE EXTRACTION                    ")

    all_records = []

    existing_csv = OUTPUT_DIR / "phishing_dataset_clean.csv"
    if existing_csv.exists():
        print("\n[MODE] Tính lại features từ dataset hiện tại...")
        all_records = parse_existing_csv()
    else:
        print("\n[MODE] Parse từ raw data...")
        print("\n[1] SpamAssassin..."); all_records += parse_spamassassin()
        print("\n[2] Figshare CSVs..."); all_records += parse_figshare_csv()
        print("\n[3] Nazario mbox..."); all_records += parse_nazario_mbox()
        print("\n[4] Enron...");         all_records += parse_enron_csv()
        print("\n[5] Ling-Spam...");     all_records += parse_ling_spam()

    if not all_records:
        print("[ERROR] Không có data!")
        exit(1)

    df = pd.DataFrame(all_records)

    before = len(df)
    df = df.drop_duplicates(subset=["content_hash"])
    df = df[df["body"].str.len() > 10]
    print(f"\nDedup: {before} → {len(df)}")
    print(f"Labels: {df['label'].value_counts().to_dict()}")

    full_path = OUTPUT_DIR / "phishing_dataset_clean_v6.csv"
    df.to_csv(full_path, index=False)
    print(f"\n✓ Full dataset: {full_path}")

    META_COLS = ["sender_domain", "subject", "body", "source_dataset", "content_hash",
                 "spf_pass", "dkim_pass", "dmarc_pass"]
    feat_df = df.drop(columns=[c for c in META_COLS if c in df.columns])
    feat_path = OUTPUT_DIR / "phishing_dataset_features_v6.csv"
    feat_df.to_csv(feat_path, index=False)
    print(f"✓ Features-only: {feat_path}")
    print(f"\nFeatures: {[c for c in feat_df.columns if c != 'label']}")
    print("\nChạy tiếp: python 04_train_model.py")