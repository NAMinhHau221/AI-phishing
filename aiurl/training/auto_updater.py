import os
import sys
import json
import logging
import argparse
import time
import shutil
import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

import pandas as pd
import numpy as np
import requests
import urllib3
urllib3.disable_warnings()

# ── Config ────────────────────────────────────────────────────
BASE_DIR        = Path(__file__).parent.parent
DATA_DIR        = BASE_DIR / "data"
MODEL_DIR       = BASE_DIR / "models" / "ensemble_model"
MODEL_BACKUP    = BASE_DIR / "models" / "ensemble_model_backup"
LOG_DIR         = BASE_DIR / "logs"
UPDATER_LOG     = LOG_DIR / "auto_updater.log"
UPDATE_HISTORY  = DATA_DIR / "update_history.json"

RAW_DATA        = DATA_DIR / "web_features" / "web_features_raw.csv"
CLEAN_DATA      = DATA_DIR / "web_features" / "web_features_clean.csv"   # ← file train_v4 dùng
NEW_PHISHING    = DATA_DIR / "raw" / "new_phishing_urls.csv"
NEW_LEGIT       = DATA_DIR / "raw" / "new_legit_urls.csv"
TEMP_NEW_FEATS  = DATA_DIR / "processed" / "new_features_temp.csv"

# Ngưỡng: chỉ deploy model mới nếu F1 cải thiện ≥ này
MIN_IMPROVEMENT = 0.002   # 0.2% F1

# Số URL tối đa lấy mỗi nguồn
MAX_PHISHING_PER_SOURCE = 500
MAX_LEGIT_PER_SOURCE    = 500

# ── Logging ───────────────────────────────────────────────────
LOG_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(UPDATER_LOG, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("auto_updater")


# ─────────────────────────────────────────────────────────────────
# 1. URL SOURCES
# ─────────────────────────────────────────────────────────────────

class URLSource:
    """Base class cho URL sources."""
    name = "base"

    def fetch_phishing_urls(self, limit: int) -> list[str]:
        return []

    def fetch_legit_urls(self, limit: int) -> list[str]:
        return []


class OpenPhishSource(URLSource):
    """OpenPhish — free phishing URL feed."""
    name = "openphish"
    URL  = "https://openphish.com/feed.txt"

    def fetch_phishing_urls(self, limit: int) -> list[str]:
        try:
            log.info(f"  [OpenPhish] Fetching...")
            r = requests.get(self.URL, timeout=30)
            urls = [u.strip() for u in r.text.splitlines() if u.strip().startswith("http")]
            log.info(f"  [OpenPhish] Got {len(urls)} URLs")
            return urls[:limit]
        except Exception as e:
            log.warning(f"  [OpenPhish] Failed: {e}")
            return []


class TrancoSource(URLSource):
    """Tranco top-1M — clean legit URLs."""
    name = "tranco"
    URL  = "https://tranco-list.eu/top-1m.csv.zip"

    def fetch_legit_urls(self, limit: int) -> list[str]:
        try:
            log.info(f"  [Tranco] Fetching top domains...")
            import io, zipfile
            r = requests.get(self.URL, timeout=60)
            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                with z.open(z.namelist()[0]) as f:
                    df = pd.read_csv(f, header=None, names=["rank", "domain"])
            # Lấy random từ top 10k để đa dạng
            sample = df[df["rank"] <= 10000].sample(min(limit, len(df)), random_state=42)
            urls = ["https://" + d for d in sample["domain"]]
            log.info(f"  [Tranco] Got {len(urls)} URLs")
            return urls
        except Exception as e:
            log.warning(f"  [Tranco] Failed: {e}")
            return []


class PhishTankSource(URLSource):
    """PhishTank — verified phishing URLs."""
    name = "phishtank"
    URL  = "http://data.phishtank.com/data/online-valid.csv"

    def fetch_phishing_urls(self, limit: int) -> list[str]:
        try:
            log.info(f"  [PhishTank] Fetching...")
            df = pd.read_csv(self.URL, usecols=["url"], nrows=limit * 2)
            urls = df["url"].dropna().tolist()[:limit]
            log.info(f"  [PhishTank] Got {len(urls)} URLs")
            return urls
        except Exception as e:
            log.warning(f"  [PhishTank] Failed: {e}")
            return []


class LocalFileSource(URLSource):
    """Load URLs từ file local (fallback/manual)."""
    name = "local"

    def __init__(self, phishing_file=None, legit_file=None):
        self.phishing_file = phishing_file
        self.legit_file    = legit_file

    def fetch_phishing_urls(self, limit: int) -> list[str]:
        if not self.phishing_file or not os.path.exists(self.phishing_file):
            return []
        df = pd.read_csv(self.phishing_file)
        col = "url" if "url" in df.columns else df.columns[0]
        return df[col].dropna().tolist()[:limit]

    def fetch_legit_urls(self, limit: int) -> list[str]:
        if not self.legit_file or not os.path.exists(self.legit_file):
            return []
        df = pd.read_csv(self.legit_file)
        col = "url" if "url" in df.columns else df.columns[0]
        return df[col].dropna().tolist()[:limit]


# ─────────────────────────────────────────────────────────────────
# 2. DEDUPLICATION
# ─────────────────────────────────────────────────────────────────

def get_existing_urls() -> set:
    """Lấy set URL đã có trong dataset để tránh duplicate."""
    existing = set()
    if RAW_DATA.exists():
        try:
            df = pd.read_csv(RAW_DATA, usecols=["url"])
            existing = set(df["url"].dropna().tolist())
            log.info(f"  Existing URLs: {len(existing):,}")
        except Exception as e:
            log.warning(f"  Cannot read existing URLs: {e}")
    return existing


def url_fingerprint(url: str) -> str:
    """Hash URL để so sánh nhanh."""
    return hashlib.md5(url.lower().strip("/").encode()).hexdigest()


# ─────────────────────────────────────────────────────────────────
# 3. WEB FEATURE EXTRACTION (inline, minimal version)
# ─────────────────────────────────────────────────────────────────

def crawl_and_extract(urls: list[str], label: int,
                      workers: int = 8, timeout: int = 10) -> pd.DataFrame:
    """Crawl URLs và extract features. Chỉ giữ status=200."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    import math
    from bs4 import BeautifulSoup
    from collections import Counter

    SUSPICIOUS_KW = ["login", "signin", "verify", "account", "update",
                      "secure", "banking", "password", "credential"]
    FINANCIAL_KW  = ["paypal", "bank", "credit", "payment", "invoice", "transfer"]
    URGENCY_KW    = ["urgent", "immediately", "expire", "warning", "action required"]
    BRAND_KW      = ["paypal", "google", "facebook", "amazon", "apple", "microsoft"]
    SEC_HEADERS   = ["x-frame-options", "content-security-policy",
                     "x-content-type-options", "strict-transport-security"]

    HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0"}

    def _entropy(text):
        if not text: return 0.0
        c = Counter(text); n = len(text)
        return -sum((v/n)*math.log2(v/n) for v in c.values())

    def _extract(url):
        feat = {"url": url, "label": label, "status_code": 0,
                "response_time": 0, "has_redirect": 0, "redirect_count": 0,
                "content_length": 0, "is_html": 0, "has_ssl": 0,
                "has_server_header": 0, "has_x_powered_by": 0,
                "has_cache_control": 0, "security_headers_count": 0,
                "has_title": 0, "title_length": 0, "meta_count": 0,
                "has_charset": 0, "has_meta_description": 0,
                "meta_description_length": 0, "form_count": 0,
                "has_login_form": 0, "has_password_field": 0,
                "has_input_fields": 0, "script_count": 0, "link_count": 0,
                "img_count": 0, "iframe_count": 0, "text_length": 0,
                "visible_text_ratio": 0.0, "js_length": 0, "js_entropy": 0.0,
                "suspicious_keywords_in_content": 0, "financial_keywords_count": 0,
                "urgency_keywords_count": 0, "brand_impersonation_score": 0,
                "hidden_elements_count": 0, "external_resource_ratio": 0.0,
                "fetch_error": ""}
        try:
            t0 = time.time()
            r = requests.get(url, headers=HEADERS, timeout=timeout,
                             allow_redirects=True, verify=False)
            elapsed = time.time() - t0
            if r.status_code != 200:
                feat["status_code"] = r.status_code
                return feat

            feat["status_code"]    = r.status_code
            feat["response_time"]  = round(elapsed, 3)
            feat["has_redirect"]   = int(len(r.history) > 0)
            feat["redirect_count"] = len(r.history)
            feat["has_ssl"]        = int(r.url.startswith("https://"))
            hl = {k.lower(): v for k, v in r.headers.items()}
            feat["has_server_header"]      = int("server" in hl)
            feat["has_x_powered_by"]       = int("x-powered-by" in hl)
            feat["has_cache_control"]      = int("cache-control" in hl)
            feat["security_headers_count"] = sum(1 for h in SEC_HEADERS if h in hl)
            feat["is_html"]        = int("html" in hl.get("content-type", "").lower())
            raw = r.content[:300_000]
            feat["content_length"] = len(raw)
            if not raw: return feat
            soup = BeautifulSoup(raw, "html.parser")
            title = soup.find("title")
            feat["has_title"]    = int(title is not None)
            feat["title_length"] = len(title.get_text()) if title else 0
            metas = soup.find_all("meta")
            feat["meta_count"] = len(metas)
            for m in metas:
                if m.get("charset"): feat["has_charset"] = 1
                if m.get("name","").lower() == "description":
                    feat["has_meta_description"] = 1
                    feat["meta_description_length"] = len(m.get("content",""))
            forms  = soup.find_all("form")
            inputs = soup.find_all("input")
            feat["form_count"]        = len(forms)
            feat["has_input_fields"]  = int(len(inputs) > 0)
            feat["has_password_field"] = int(any(i.get("type","").lower()=="password" for i in inputs))
            feat["has_login_form"]    = int(feat["has_password_field"] or
                any("login" in str(f).lower() or "signin" in str(f).lower() for f in forms))
            scripts = soup.find_all("script")
            feat["script_count"] = len(scripts)
            js = " ".join(s.get_text() for s in scripts if not s.get("src"))
            feat["js_length"]  = len(js)
            feat["js_entropy"] = round(_entropy(js[:3000]), 4)
            feat["link_count"]   = len(soup.find_all("a"))
            feat["img_count"]    = len(soup.find_all("img"))
            feat["iframe_count"] = len(soup.find_all("iframe"))
            all_res = soup.find_all(["script","img","link","iframe"])
            ext = sum(1 for t in all_res for a in ["src","href"] if t.get(a,"").startswith("http"))
            feat["external_resource_ratio"] = round(ext/max(len(all_res),1), 4)
            feat["hidden_elements_count"] = len(soup.find_all(style=__import__("re").compile(r"display\s*:\s*none",__import__("re").I)))
            for tag in soup(["script","style","head"]): tag.decompose()
            text = soup.get_text(" ", strip=True)
            feat["text_length"]        = len(text)
            feat["visible_text_ratio"] = round(len(text)/max(len(raw),1), 4)
            tl = text.lower()
            feat["suspicious_keywords_in_content"] = sum(1 for k in SUSPICIOUS_KW if k in tl)
            feat["financial_keywords_count"]        = sum(1 for k in FINANCIAL_KW  if k in tl)
            feat["urgency_keywords_count"]          = sum(1 for k in URGENCY_KW   if k in tl)
            feat["brand_impersonation_score"]       = sum(1 for k in BRAND_KW     if k in tl)
        except requests.exceptions.Timeout:
            feat["fetch_error"] = "TIMEOUT"
        except Exception as e:
            feat["fetch_error"] = str(e)[:60]
        return feat

    results = []
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(_extract, u): u for u in urls}
        for fut in as_completed(futures):
            r = fut.result()
            results.append(r)
            done += 1
            if done % 50 == 0:
                log.info(f"    Crawled {done}/{len(urls)}")

    df = pd.DataFrame(results)
    alive = df[df["status_code"] == 200]
    log.info(f"  Crawled: {len(df)} total, {len(alive)} alive (status=200)")
    return alive


# ─────────────────────────────────────────────────────────────────
# 4. RETRAIN LOGIC
# ─────────────────────────────────────────────────────────────────

def get_current_metrics() -> dict:
    """Lấy metrics của model hiện tại."""
    meta_path = MODEL_DIR / "model_metadata.json"
    if meta_path.exists():
        with open(meta_path) as f:
            return json.load(f)
    return {"f1": 0.0, "roc_auc": 0.0}


def filter_and_clean(df_raw: pd.DataFrame) -> pd.DataFrame:
    """
    Áp dụng cùng bộ filter như load_and_clean() trong train_v4.py,
    đảm bảo data mới có chất lượng nhất quán với data train gốc.
    """
    before = len(df_raw)
    if "status_code" in df_raw.columns:
        df_raw = df_raw[df_raw["status_code"] == 200].copy()
    if "crawl_error" in df_raw.columns:
        df_raw = df_raw[df_raw["crawl_error"].fillna("") == ""].copy()
    if "fetch_error" in df_raw.columns:
        df_raw = df_raw[df_raw["fetch_error"].fillna("") == ""].copy()
    if "is_html" in df_raw.columns:
        df_raw = df_raw[df_raw["is_html"] == 1].copy()
    if "text_length" in df_raw.columns:
        df_raw["text_length"] = pd.to_numeric(df_raw["text_length"], errors="coerce").fillna(0)
        df_raw = df_raw[df_raw["text_length"] >= 100].copy()
    log.info(f"  filter_and_clean: {before:,} → {len(df_raw):,} rows")
    return df_raw


def retrain(data_path: str, output_dir: str) -> dict:
    """Chạy training pipeline và trả về metrics."""
    sys.path.insert(0, str(BASE_DIR / "training"))
    from aiurl.train_v4 import main as train_main
    _, metrics = train_main(data_path, output_dir)
    return metrics


def should_deploy(new_metrics: dict, old_metrics: dict) -> bool:
    """Quyết định có deploy model mới không."""
    new_f1  = new_metrics.get("f1", 0)
    old_f1  = old_metrics.get("f1", 0)
    new_auc = new_metrics.get("roc_auc", 0)
    old_auc = old_metrics.get("roc_auc", 0)

    improvement = new_f1 - old_f1
    log.info(f"  F1:  old={old_f1:.4f}  new={new_f1:.4f}  delta={improvement:+.4f}")
    log.info(f"  AUC: old={old_auc:.4f}  new={new_auc:.4f}")

    if improvement >= MIN_IMPROVEMENT:
        log.info(f"  → DEPLOY: cải thiện {improvement:+.4f} ≥ {MIN_IMPROVEMENT}")
        return True
    elif new_f1 >= old_f1 and new_auc >= old_auc - 0.002:
        log.info(f"  → DEPLOY: không giảm hiệu suất, có thêm data mới")
        return True
    else:
        log.info(f"  → KHÔNG DEPLOY: model mới không tốt hơn")
        return False


def backup_model():
    """Backup model hiện tại trước khi deploy mới."""
    if MODEL_DIR.exists():
        if MODEL_BACKUP.exists():
            shutil.rmtree(MODEL_BACKUP)
        shutil.copytree(MODEL_DIR, MODEL_BACKUP)
        log.info(f"  Backup → {MODEL_BACKUP}")


def deploy_model(temp_dir: str):
    """Deploy model mới."""
    backup_model()
    if MODEL_DIR.exists():
        shutil.rmtree(MODEL_DIR)
    shutil.copytree(temp_dir, MODEL_DIR)
    log.info(f"  Deployed {temp_dir} → {MODEL_DIR}")


def save_update_history(entry: dict):
    """Lưu lịch sử cập nhật."""
    history = []
    if UPDATE_HISTORY.exists():
        with open(UPDATE_HISTORY) as f:
            history = json.load(f)
    history.append(entry)
    history = history[-50:]  # giữ 50 entries gần nhất
    with open(UPDATE_HISTORY, "w") as f:
        json.dump(history, f, indent=2)


# ─────────────────────────────────────────────────────────────────
# 5. MAIN UPDATE PIPELINE
# ─────────────────────────────────────────────────────────────────

def run_update(sources: list = None, workers: int = 8, force_retrain: bool = False):
    """Pipeline cập nhật đầy đủ."""
    start_time = datetime.now()
    log.info("=" * 60)
    log.info(f"AUTO UPDATE bắt đầu: {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    log.info("=" * 60)

    entry = {
        "timestamp": start_time.isoformat(),
        "status": "started",
        "new_phishing": 0,
        "new_legit": 0,
        "deployed": False,
        "old_metrics": {},
        "new_metrics": {},
    }

    try:
        # ── Step 1: Lấy URL mới ──────────────────────────────
        log.info("\n[STEP 1] Thu thập URL mới...")
        existing_urls = get_existing_urls()

        if sources is None:
            sources = [OpenPhishSource(), TrancoSource()]

        new_phishing, new_legit = [], []
        for src in sources:
            ph = [u for u in src.fetch_phishing_urls(MAX_PHISHING_PER_SOURCE)
                  if u not in existing_urls]
            lg = [u for u in src.fetch_legit_urls(MAX_LEGIT_PER_SOURCE)
                  if u not in existing_urls]
            new_phishing.extend(ph)
            new_legit.extend(lg)
            log.info(f"  {src.name}: +{len(ph)} phishing, +{len(lg)} legit")

        # Dedup
        new_phishing = list(dict.fromkeys(new_phishing))[:MAX_PHISHING_PER_SOURCE]
        new_legit    = list(dict.fromkeys(new_legit))[:MAX_LEGIT_PER_SOURCE]

        total_new = len(new_phishing) + len(new_legit)
        log.info(f"\n  Tổng URL mới: {total_new} ({len(new_phishing)} phishing, {len(new_legit)} legit)")

        if total_new == 0 and not force_retrain:
            log.info("  Không có URL mới. Bỏ qua cập nhật.")
            entry["status"] = "skipped_no_new_data"
            save_update_history(entry)
            return

        # ── Step 2: Crawl features ───────────────────────────
        log.info("\n[STEP 2] Crawl web features...")
        new_dfs = []

        if new_phishing:
            log.info(f"  Crawling {len(new_phishing)} phishing URLs...")
            df_ph = crawl_and_extract(new_phishing, label=1, workers=workers)
            new_dfs.append(df_ph)
            entry["new_phishing"] = len(df_ph)

        if new_legit:
            log.info(f"  Crawling {len(new_legit)} legit URLs...")
            df_lg = crawl_and_extract(new_legit, label=0, workers=workers)
            new_dfs.append(df_lg)
            entry["new_legit"] = len(df_lg)

        if not new_dfs:
            log.warning("  Không crawl được URL nào thành công.")
            entry["status"] = "failed_crawl"
            save_update_history(entry)
            return

        df_new = pd.concat(new_dfs, ignore_index=True)
        log.info(f"  Crawl thành công: {len(df_new)} rows")

        # ── Step 3: Merge với data cũ ────────────────────────
        log.info("\n[STEP 3] Merge data...")
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        (DATA_DIR / "web_features").mkdir(parents=True, exist_ok=True)

        # Lưu raw (chưa filter) để backup/debug
        if RAW_DATA.exists():
            df_raw_old = pd.read_csv(RAW_DATA)
            df_raw_merged = pd.concat([df_raw_old, df_new], ignore_index=True)
            df_raw_merged = df_raw_merged.drop_duplicates(subset=["url"])
        else:
            df_raw_merged = df_new
        if RAW_DATA.exists():
            shutil.copy(RAW_DATA, str(RAW_DATA) + ".bak")
        df_raw_merged.to_csv(RAW_DATA, index=False)
        log.info(f"  Raw data saved: {len(df_raw_merged):,} rows → {RAW_DATA}")

        # BUG FIX: Áp dụng quality filter trước khi merge vào CLEAN_DATA
        # (file mà train_v4.py thực sự đọc theo --input default)
        # Nếu không làm bước này, retrain chỉ dùng CLEAN_DATA cũ, bỏ qua data mới
        log.info("  Applying quality filter to new data...")
        df_new_clean = filter_and_clean(df_new.copy())
        log.info(f"  New data after filter: {len(df_new_clean):,} rows "
                 f"({len(df_new) - len(df_new_clean):,} dropped)")

        if CLEAN_DATA.exists():
            df_clean_old = pd.read_csv(CLEAN_DATA)
            df_clean_merged = pd.concat([df_clean_old, df_new_clean], ignore_index=True)
            df_clean_merged = df_clean_merged.drop_duplicates(subset=["url"])
            log.info(f"  Clean merged: {len(df_clean_old):,} old + "
                     f"{len(df_new_clean):,} new = {len(df_clean_merged):,}")
        else:
            df_clean_merged = df_new_clean
            log.info(f"  Clean dataset (new): {len(df_clean_merged):,} rows")

        if CLEAN_DATA.exists():
            shutil.copy(CLEAN_DATA, str(CLEAN_DATA) + ".bak")
        df_clean_merged.to_csv(CLEAN_DATA, index=False)
        log.info(f"  Clean data saved: {CLEAN_DATA}")

        # ── Step 4: Retrain ──────────────────────────────────
        log.info("\n[STEP 4] Retrain ensemble model...")
        old_metrics = get_current_metrics()
        entry["old_metrics"] = old_metrics

        # BUG FIX: train_v4.py đọc CLEAN_DATA (web_features_clean.csv) theo --input default,
        # không phải RAW_DATA. Phải pass đúng path để retrain trên toàn bộ dataset đã merge.
        n_clean = len(df_clean_merged)
        if n_clean < 400:
            log.warning(f"  Clean data chỉ có {n_clean} rows (< 400). Bỏ qua retrain.")
            entry["status"] = "skipped_insufficient_data"
            save_update_history(entry)
            return
        log.info(f"  Training trên {n_clean:,} rows từ {CLEAN_DATA}")

        temp_model_dir = str(BASE_DIR / "models" / "ensemble_model_temp")
        new_metrics = retrain(str(CLEAN_DATA), temp_model_dir)
        entry["new_metrics"] = new_metrics

        # ── Step 5: Evaluate & Deploy ────────────────────────
        log.info("\n[STEP 5] Evaluate & Deploy...")
        if force_retrain or should_deploy(new_metrics, old_metrics):
            deploy_model(temp_model_dir)
            entry["deployed"] = True
            log.info("  ✓ Model mới đã được deploy!")
        else:
            log.info("  Model cũ được giữ nguyên.")
            if os.path.exists(temp_model_dir):
                shutil.rmtree(temp_model_dir)

        entry["status"] = "completed"

    except Exception as e:
        log.error(f"UPDATE FAILED: {e}", exc_info=True)
        entry["status"] = f"error: {str(e)[:100]}"

    finally:
        elapsed = (datetime.now() - start_time).total_seconds()
        entry["duration_seconds"] = round(elapsed, 1)
        save_update_history(entry)

        log.info(f"\n{'='*60}")
        log.info(f"AUTO UPDATE kết thúc | Thời gian: {elapsed:.0f}s")
        log.info(f"Status: {entry['status']}")
        log.info(f"{'='*60}\n")


# ─────────────────────────────────────────────────────────────────
# 6. SCHEDULER
# ─────────────────────────────────────────────────────────────────

def run_scheduler(schedule: str, workers: int):
    """Chạy scheduler theo lịch."""
    log.info(f"Scheduler bắt đầu: {schedule}")

    if schedule == "daily":
        interval_hours = 24
        run_hour = 2   # 2:00 AM
    elif schedule == "weekly":
        interval_hours = 24 * 7
        run_hour = 3   # 3:00 AM Chủ nhật
    elif schedule == "hourly":
        interval_hours = 1
        run_hour = None
    else:
        log.error(f"Unknown schedule: {schedule}")
        return

    log.info(f"Sẽ chạy mỗi {interval_hours}h, lần tiếp theo: ~{run_hour}:00")

    while True:
        now = datetime.now()
        if run_hour is not None:
            # Tính thời gian đến lần chạy tiếp theo
            next_run = now.replace(hour=run_hour, minute=0, second=0, microsecond=0)
            if next_run <= now:
                next_run += timedelta(hours=interval_hours)
            wait_secs = (next_run - now).total_seconds()
        else:
            wait_secs = interval_hours * 3600

        log.info(f"Sẽ chạy lại sau {wait_secs/3600:.1f}h ({datetime.now() + timedelta(seconds=wait_secs):%H:%M})")
        time.sleep(wait_secs)
        run_update(workers=workers)


# ─────────────────────────────────────────────────────────────────
# 7. CLI
# ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Auto update phishing detector")
    parser.add_argument("--schedule",      default=None,
                        choices=["daily", "weekly", "hourly"],
                        help="Chạy theo lịch (None = chạy 1 lần)")
    parser.add_argument("--workers",       default=8, type=int,
                        help="Số worker cho crawling")
    parser.add_argument("--force-retrain", action="store_true",
                        help="Force retrain dù không có data mới")
    parser.add_argument("--local-phishing", default=None,
                        help="File CSV chứa phishing URLs (cột 'url')")
    parser.add_argument("--local-legit",   default=None,
                        help="File CSV chứa legit URLs (cột 'url')")
    args = parser.parse_args()

    # Build sources
    sources = [OpenPhishSource()]
    try:
        sources.append(TrancoSource())
    except Exception:
        pass
    if args.local_phishing or args.local_legit:
        sources.append(LocalFileSource(args.local_phishing, args.local_legit))

    if args.schedule:
        run_scheduler(args.schedule, args.workers)
    else:
        run_update(sources=sources, workers=args.workers,
                   force_retrain=args.force_retrain)