import re
import hashlib
import warnings
import unicodedata
from pathlib import Path
from urllib.parse import urlparse

import numpy as np
import pandas as pd
from tqdm import tqdm

warnings.filterwarnings("ignore")

OUTPUT_DIR = Path("dataset")
OUTPUT_DIR.mkdir(exist_ok=True)

# Mỗi nguồn: (hf_path, config_or_split, label_col, text_col, phishing_values)
HF_SOURCES = [
    {
        "name":         "seven_phishing",
        "hf_path":      "puyang2025/seven-phishing-email-datasets",
        "split":        "train",
        "config":       None,
        "text_col":     "text",          # cột body email
        "label_col":    "label",         # 1=phishing/spam, 0=benign
        # label=1 trong dataset này là spam+phishing gộp chung
        # Ta map: label=1 → phishing (1), label=0 → safe (0)
        # NHƯNG dataset này gộp spam vào label=1, nên cần cẩn thận
        # → dùng như nguồn "safe vs phishing_or_spam" rồi lọc sau
        "phishing_vals":  [1],
        "safe_vals":      [0],
        "max_rows":       80000,   # lấy tối đa để cân bằng
        "note": "SpamAssassin+CEAS08+Enron+Ling+TREC — 203k emails",
    },
    {
        "name":         "zefang_phishing",
        "hf_path":      "zefang-liu/phishing-email-dataset",
        "split":        "train",
        "config":       None,
        "text_col":     "text",
        "label_col":    "label",
        "phishing_vals":  [1, "Phishing Email"],
        "safe_vals":      [0, "Safe Email"],
        "max_rows":       None,   # lấy tất cả (~18k)
        "note": "~18k email thực, labeled rõ ràng Safe/Phishing",
    },
    {
        "name":         "darkknight_phishing",
        "hf_path":      "darkknight25/phishing_benign_email_dataset",
        "split":        "train",
        "config":       None,
        "text_col":     None,   # sẽ tự detect
        "label_col":    None,   # sẽ tự detect
        "phishing_vals":  [1, "phishing", "Phishing"],
        "safe_vals":      [0, "benign", "Benign", "ham", "Ham"],
        "max_rows":       None,
        "note": "Phishing + benign, balanced",
    },
]

URL_PATTERN  = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
HTML_TAG_PAT = re.compile(r"<[^>]+>")
WHITESPACE   = re.compile(r"\s+")

SHORTENED_DOMAINS = {
    "bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","buff.ly","short.link",
    "rb.gy","cutt.ly","is.gd","snip.ly","shorturl.at","tiny.cc","rebrand.ly",
}
SUSPICIOUS_TLDS = {
    "xyz","tk","ml","ga","cf","gq","click","link","buzz","party","win",
    "download","loan","online","site","website","space","top",
}
IMPERSONATED_BRANDS = {
    "google","microsoft","apple","amazon","paypal","facebook","instagram",
    "netflix","twitter","linkedin","dropbox","outlook","gmail","yahoo",
    "chase","wellsfargo","bankofamerica","citibank","hsbc","dhl","fedex",
    "ups","usps","ebay","shopify","stripe","zoom","slack","github",
    "adobe","spotify","docusign","irs","gov","binance","coinbase","metamask",
}
TRUSTED_BRAND_DOMAINS = {
    "google.com","googlemail.com","gmail.com","microsoft.com","outlook.com",
    "hotmail.com","live.com","apple.com","icloud.com","amazon.com",
    "paypal.com","facebook.com","facebookmail.com","instagram.com",
    "netflix.com","linkedin.com","e.linkedin.com","dropbox.com","github.com",
    "stripe.com","zoom.us","slack.com","adobe.com","spotify.com","shopify.com",
}
PHISHING_KEYWORDS = {
    "verify your account":3,"verify your identity":3,"confirm your account":3,
    "update your password":3,"reset your password":2,
    "your account has been suspended":3,"your account has been locked":3,
    "unauthorized access":2,"unusual activity":2,"suspicious activity":2,
    "click here to verify":3,"click here to confirm":3,
    "login to your account":2,"action required":2,"immediate action required":3,
    "dear customer":1,"dear user":1,"dear account holder":2,
    "expires in 24":2,"will expire":1,"claim your prize":2,"you have won":2,
    "wire transfer":2,"western union":2,"keep this confidential":2,
    "seed phrase":3,"recovery phrase":3,"connect your wallet":2,
}
CREDENTIAL_WORDS = {
    "password","passwd","username","credit card","card number","cvv",
    "ssn","social security","bank account","account number",
    "enter your","provide your","verify your","confirm your","pin number",
}
URGENCY_RE = re.compile(
    r"within \d+ hours?|within \d+ days?|expires? in \d+|immediately"
    r"|urgent|as soon as possible|final notice|your account will be"
    r"|failure to|respond within|limited time", re.I
)
SUBJECT_URGENCY = {
    "urgent","action required","important","security alert","verify",
    "suspended","locked","warning","notice","confirm","immediate",
    "critical","alert","deadline","expiring","last chance","final notice",
}

def safe_str(val, max_len=50000):
    if val is None: return ""
    try:
        return unicodedata.normalize("NFKD", str(val))[:max_len]
    except Exception:
        return ""

def get_url_domain(url):
    try:
        return urlparse(url).netloc.lower().lstrip("www.")
    except Exception:
        return ""

def get_base_domain(domain):
    parts = domain.split(".")
    return parts[-2].lower() if len(parts) >= 2 else domain.lower()

def get_tld(domain):
    parts = domain.split(".")
    return parts[-1].lower() if parts else ""

def extract_features_from_text(subject, body, source, label):
    """
    Trích xuất features từ subject + body text thuần (không có email headers).
    Đồng bộ với 02_extract_features.py v5 nhưng không có auth/header features.
    """
    body_plain = HTML_TAG_PAT.sub(" ", body) if HTML_TAG_PAT.search(body) else body
    body_html  = body if HTML_TAG_PAT.search(body) else ""
    combined   = (subject + " " + body_plain).lower()
    all_text   = combined + " " + body_html.lower()

    words   = [w for w in WHITESPACE.split(body_plain.strip()) if w]
    total_w = max(len(words), 1)

    raw_urls     = URL_PATTERN.findall(all_text)
    all_urls     = [u if u.startswith("http") else "http://"+u for u in raw_urls]
    url_doms     = [get_url_domain(u) for u in all_urls if get_url_domain(u)]
    url_base_doms = {get_base_domain(d) for d in url_doms if d}

    num_shortened     = sum(1 for d in url_doms if d in SHORTENED_DOMAINS)
    url_ip_based      = int(any(
        re.match(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", d) for d in url_doms
    ))
    num_suspicious_tld = sum(1 for d in url_doms if get_tld(d) in SUSPICIOUS_TLDS)
    num_unique_link_doms = min(len(url_base_doms), 10)
    text_to_link_ratio  = min(total_w / max(len(all_urls), 1), 500)

    # from_link_domain_mismatch: không có sender → 0 (không biết)
    from_link_mismatch = 0

    phishing_kw = min(sum(
        s for p, s in PHISHING_KEYWORDS.items() if p in combined
    ), 20)

    asks_credentials = int(any(w in combined for w in CREDENTIAL_WORDS))
    asks_click = int(
        ("click" in combined or "tap here" in combined or "click below" in combined) and
        any(w in combined for w in ["verify","confirm","update","login",
                                    "account","password","secure","access"])
    )

    # impersonates_brand: không có sender domain → chỉ check body mentions brand
    impersonates_brand = int(any(b in combined for b in IMPERSONATED_BRANDS))

    urgency_score       = min(len(URGENCY_RE.findall(combined)), 5)
    subject_has_urgency = int(any(w in subject.lower() for w in SUBJECT_URGENCY))
    subject_has_phish_kw = int(any(k in subject.lower() for k in PHISHING_KEYWORDS))

    cap_chars   = sum(1 for c in body_plain if c.isupper())
    alpha_chars = sum(1 for c in body_plain if c.isalpha())
    cap_ratio   = cap_chars / alpha_chars if alpha_chars else 0

    urgent_basic = {"urgent","immediately","expires","suspended",
                    "locked","winner","prize","congratulation"}
    urgent_count = sum(1 for w in urgent_basic if w in combined)
    urgent_ratio = urgent_count / total_w

    avg_word_len  = sum(len(w) for w in words) / total_w
    body_len_log  = float(np.log1p(len(body_plain)))

    subj_words   = set(WHITESPACE.split(subject.lower()))
    body_words_s = set(WHITESPACE.split(body_plain.lower()[:500]))
    subj_overlap = len(subj_words & body_words_s) / max(len(subj_words), 1)

    is_reply     = int(subject.lower().startswith(("re:","fwd:","fw:")))
    html_only    = int(bool(body_html) and not body_plain.strip())

    # Không đặt 0 hay 1 cứng — dùng -1 (unknown) như auth headers
    # để model không học sai từ missing data
    received_hops     = -1   # unknown
    has_mime          = -1   # unknown
    header_date_valid = -1   # unknown
    num_to_addresses  = -1   # unknown
    is_bulk           = -1   # unknown

    # reply_to_differs, sender_in_known_brands, sender_in_trusted_domain
    # đều unknown vì không có header → -1
    reply_to_differs         = -1
    sender_in_known_brands   = -1
    sender_in_trusted_domain = -1

    content_hash = hashlib.md5(
        (subject + body_plain[:200]).encode("utf-8", errors="replace")
    ).hexdigest()

    return {
        # AUTH — all unknown từ text-only
        "spf_pass":  -1, "dkim_pass": -1, "dmarc_pass": -1,
        # DOMAIN — unknown
        "reply_to_differs":          reply_to_differs,
        "sender_in_known_brands":    sender_in_known_brands,
        "sender_in_trusted_domain":  sender_in_trusted_domain,
        # URL
        "num_shortened_urls":        num_shortened,
        "url_ip_based":              url_ip_based,
        "num_suspicious_tld":        num_suspicious_tld,
        "from_link_domain_mismatch": from_link_mismatch,
        "num_unique_link_domains":   num_unique_link_doms,
        "text_to_link_ratio":        round(text_to_link_ratio, 2),
        # CONTENT INTENT
        "phishing_keyword_score":    phishing_kw,
        "subject_has_phish_kw":      subject_has_phish_kw,
        "subject_has_urgency":       subject_has_urgency,
        "asks_credentials":          asks_credentials,
        "asks_click_link":           asks_click,
        "impersonates_brand":        impersonates_brand,
        "urgency_threat_score":      urgency_score,
        # LINGUISTIC
        "capital_ratio":             round(cap_ratio, 4),
        "urgent_word_ratio":         round(urgent_ratio, 6),
        "avg_word_len":              round(avg_word_len, 3),
        "body_len_log":              round(body_len_log, 4),
        "subject_len":               len(subject),
        "subject_body_overlap":      round(subj_overlap, 4),
        "is_reply_or_forward":       is_reply,
        # HEADER — unknown
        "received_hops":             received_hops,
        "has_mime":                  has_mime,
        "html_only_body":            html_only,
        "header_date_valid":         header_date_valid,
        "num_to_addresses":          num_to_addresses,
        "is_bulk":                   is_bulk,
        # META
        "subject":                   subject[:500],
        "body":                      body_plain[:5000],
        "source_dataset":            source,
        "label":                     label,
        "content_hash":              content_hash,
    }

def _map_label(raw, phishing_vals, safe_vals):
    """Map raw label value → 0 (safe) hoặc 1 (phishing). None = bỏ qua."""
    if raw in phishing_vals or str(raw).lower() in [str(v).lower() for v in phishing_vals]:
        return 1
    if raw in safe_vals or str(raw).lower() in [str(v).lower() for v in safe_vals]:
        return 0
    # thử ép số
    try:
        v = int(float(str(raw)))
        if v in phishing_vals: return 1
        if v in safe_vals:     return 0
    except Exception:
        pass
    return None

def _detect_columns(df, cfg):
    """Tự detect text_col và label_col nếu chưa biết."""
    cols = [c.lower() for c in df.columns]
    col_map = {c.lower(): c for c in df.columns}

    # text col
    text_col = cfg["text_col"]
    if text_col is None or text_col not in df.columns:
        for candidate in ["text","body","email","email_body","content","message","email_text"]:
            if candidate in cols:
                text_col = col_map[candidate]; break
    if text_col is None and len(df.columns) >= 1:
        # chọn cột string dài nhất
        str_cols = [c for c in df.columns if df[c].dtype == object]
        if str_cols:
            text_col = max(str_cols, key=lambda c: df[c].str.len().mean() if hasattr(df[c].str,'len') else 0)

    # label col
    label_col = cfg["label_col"]
    if label_col is None or label_col not in df.columns:
        for candidate in ["label","class","type","spam","is_phishing","is_spam","category","target"]:
            if candidate in cols:
                label_col = col_map[candidate]; break

    # subject col
    subject_col = None
    for candidate in ["subject","email_subject","subj","title"]:
        if candidate in cols:
            subject_col = col_map[candidate]; break

    return text_col, label_col, subject_col

def load_hf_source(cfg):
    """Load 1 HuggingFace dataset và trích xuất features."""
    try:
        from datasets import load_dataset
    except ImportError:
        print("  [ERROR] pip install datasets")
        return []

    print(f"\n  Đang tải: {cfg['hf_path']} ({cfg['note']})")
    try:
        ds = load_dataset(
            cfg["hf_path"],
            cfg.get("config"),
            split=cfg.get("split", "train"),
            trust_remote_code=True,
        )
        df = ds.to_pandas()
        print(f"  Downloaded: {len(df):,} rows | cols: {list(df.columns)}")
    except Exception as e:
        print(f"  [ERROR] Load {cfg['hf_path']}: {e}")
        return []

    # Giới hạn rows
    max_r = cfg.get("max_rows")
    if max_r and len(df) > max_r:
        # lấy balanced sample
        n_each = max_r // 2
        label_col_raw = cfg["label_col"]
        if label_col_raw and label_col_raw in df.columns:
            safe_df    = df[df[label_col_raw].isin(cfg["safe_vals"])].sample(min(n_each, (df[label_col_raw].isin(cfg["safe_vals"])).sum()), random_state=42)
            phish_df   = df[df[label_col_raw].isin(cfg["phishing_vals"])].sample(min(n_each, (df[label_col_raw].isin(cfg["phishing_vals"])).sum()), random_state=42)
            df = pd.concat([safe_df, phish_df]).sample(frac=1, random_state=42).reset_index(drop=True)
        else:
            df = df.sample(max_r, random_state=42).reset_index(drop=True)
        print(f"  Sampled: {len(df):,} rows")

    text_col, label_col, subject_col = _detect_columns(df, cfg)
    print(f"  text_col={text_col} | label_col={label_col} | subject_col={subject_col}")

    if text_col is None or label_col is None:
        print(f"  [WARN] Không detect được columns, skip")
        return []

    records = []
    skipped = 0
    for _, row in tqdm(df.iterrows(), total=len(df),
                       desc=f"  {cfg['name']}", ncols=80, leave=False):
        body    = safe_str(row.get(text_col, ""))
        subject = safe_str(row.get(subject_col, "") if subject_col else "")
        raw_lbl = row.get(label_col)

        if not body or len(body) < 20:
            skipped += 1; continue

        label = _map_label(raw_lbl, cfg["phishing_vals"], cfg["safe_vals"])
        if label is None:
            skipped += 1; continue

        rec = extract_features_from_text(subject, body, cfg["name"], label)
        if rec:
            records.append(rec)

    print(f"  → {len(records):,} records | skipped: {skipped:,}")
    return records

def merge_with_existing(new_df):
    """Gộp với dataset cũ nếu có."""
    old_path = OUTPUT_DIR / "phishing_dataset_clean.csv"
    if not old_path.exists():
        print("  Không có dataset cũ, dùng data mới hoàn toàn")
        return new_df

    print(f"  Đọc dataset cũ: {old_path}")
    try:
        old_df = pd.read_csv(old_path, low_memory=False)
        # Chỉ lấy columns chung
        common_cols = list(set(old_df.columns) & set(new_df.columns))
        old_sub = old_df[common_cols].copy()
        new_sub = new_df[common_cols].copy()
        merged = pd.concat([old_sub, new_sub], ignore_index=True)
        print(f"  Cũ: {len(old_df):,} | Mới: {len(new_df):,} | Gộp: {len(merged):,}")
        return merged
    except Exception as e:
        print(f"  [WARN] Không gộp được: {e}, dùng data mới")
        return new_df

def clean_and_save(df):
    print(f"\n── Clean & Save ({'─'*40})")
    print(f"  Trước dedup: {len(df):,}")

    if "content_hash" in df.columns:
        df = df.drop_duplicates(subset="content_hash")
        print(f"  Sau dedup:   {len(df):,}")

    # Lọc body ngắn
    if "body" in df.columns:
        df = df[df["body"].fillna("").str.len() >= 20]

    # Fillna thông minh: -1 cho unknown, 0 cho numeric
    unknown_cols = [
        "spf_pass","dkim_pass","dmarc_pass",
        "reply_to_differs","sender_in_known_brands","sender_in_trusted_domain",
        "received_hops","has_mime","header_date_valid","num_to_addresses","is_bulk",
    ]
    zero_cols = [
        "num_shortened_urls","url_ip_based","num_suspicious_tld",
        "from_link_domain_mismatch","num_unique_link_domains",
        "phishing_keyword_score","asks_credentials","asks_click_link",
        "impersonates_brand","urgency_threat_score","subject_has_urgency",
        "subject_has_phish_kw","html_only_body","urgent_word_ratio",
        "capital_ratio","is_reply_or_forward",
    ]
    for col in unknown_cols:
        if col in df.columns:
            df[col] = df[col].fillna(-1).astype(int)
    for col in zero_cols:
        if col in df.columns:
            df[col] = df[col].fillna(0)

    total = len(df)
    print(f"\n  Label distribution:")
    for lbl, name in {0:"Safe", 1:"Phishing"}.items():
        cnt = (df["label"] == lbl).sum()
        print(f"    {name}: {cnt:,} ({cnt/total*100:.1f}%)")

    print(f"\n  Nguồn:")
    if "source_dataset" in df.columns:
        for src, cnt in df["source_dataset"].value_counts().items():
            print(f"    {src}: {cnt:,}")

    # Save full
    out_full = OUTPUT_DIR / "phishing_dataset_clean.csv"
    df.to_csv(out_full, index=False)
    print(f"\n   Full: {out_full} ({len(df):,} rows)")

    # Save features only (đồng bộ với 04_train_model.py)
    TRAINING_FEATURES = [
        "reply_to_differs","sender_in_known_brands","sender_in_trusted_domain",
        "num_shortened_urls","url_ip_based","num_suspicious_tld",
        "from_link_domain_mismatch","num_unique_link_domains","text_to_link_ratio",
        "phishing_keyword_score","subject_has_phish_kw","subject_has_urgency",
        "asks_credentials","asks_click_link","impersonates_brand","urgency_threat_score",
        "capital_ratio","urgent_word_ratio","avg_word_len",
        "body_len_log","subject_len","subject_body_overlap","is_reply_or_forward",
        "received_hops","has_mime","html_only_body","header_date_valid",
        "num_to_addresses","is_bulk",
        "label",
    ]
    avail = [c for c in TRAINING_FEATURES if c in df.columns]
    out_feat = OUTPUT_DIR / "phishing_dataset_features_only.csv"
    df[avail].to_csv(out_feat, index=False)
    print(f"   Features: {out_feat} ({len(avail)-1} features)")

    return df

if __name__ == "__main__":
    print("   DOWNLOAD & PROCESS — HuggingFace Phishing Datasets    ")

    print("\nKiểm tra thư viện...")

    try:
        import datasets
        print(f"   datasets {datasets.__version__}")
    except ImportError:
        print("   Cài: pip install datasets")
        exit(1)

    all_records = []

    for cfg in HF_SOURCES:
        recs = load_hf_source(cfg)
        all_records.extend(recs)
        print(f"  Tổng tích lũy: {len(all_records):,}")

    if not all_records:
        print("\n[ERROR] Không tải được dataset nào!")
        exit(1)

    new_df = pd.DataFrame(all_records)

    # Gộp với dataset cũ
    merged_df = merge_with_existing(new_df)

    # Clean và lưu
    final_df = clean_and_save(merged_df)

    print("\n" + "═"*60)
    print(f"DONE! Tổng: {len(final_df):,} emails")
    print("Chạy tiếp: python 04_train_model.py")
    print("═"*60)