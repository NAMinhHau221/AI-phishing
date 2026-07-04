import os, io, sys, csv, re, json, time, math, random, zipfile, hashlib
import argparse, warnings, signal, threading
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import Counter
from typing import Optional, List, Dict, Tuple
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore")

import requests
import pandas as pd
import numpy as np
from bs4 import BeautifulSoup

TARGET_PER_CLASS  = 3_000   # Số URL mỗi class muốn crawl thành công
MIN_TEXT_LEN      = 300     # URL phải có >300 ký tự text mới được dùng
MAX_CONTENT_MB    = 2.0     # Bỏ trang > 2MB (quá lớn, bias legit)
MIN_CONTENT_BYTES = 1_000   # Bỏ trang < 1KB (trang rỗng/lỗi)
MAX_LINK_COUNT    = 500     # Cap link_count để tránh legit megasite bias

CONNECT_TIMEOUT   = 3       # giây để kết nối (phishing chết = từ chối ngay)
READ_TIMEOUT      = 4       # giây đọc headers (alive check chỉ cần headers)
WHOIS_TIMEOUT     = 20      # giây cho mỗi WHOIS query
FUTURE_TIMEOUT    = 10      # giây timeout per-future

WORKERS_ALIVE     = 80      # nhiều workers vì hầu hết URL chết nhanh
WORKERS_CRAWL     = 15
WORKERS_WHOIS     = 3       # WHOIS chậm, ít worker
BATCH_SIZE        = 500     # batch lớn hơn  throughput cao hơn

DATA_DIR    = Path("data_collection")
RAW_DIR     = DATA_DIR / "raw_lists"
ALIVE_DIR   = DATA_DIR / "alive_urls"
CRAWL_DIR   = DATA_DIR / "crawled"
WHOIS_CACHE = DATA_DIR / "whois_cache"
OUTPUT_DIR  = Path("data") / "web_features"
CKPT_DIR    = DATA_DIR / "checkpoints"

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "close",
}

# Keywords — giữ list ngắn & chính xác để không bias
SUSP_KW  = ["login","signin","verify","account","update","secure","banking",
             "password","credential","confirm","suspend","validate","reactivate",
             "đăng nhập","xác minh","mật khẩu"]
FIN_KW   = ["paypal","bank","credit","payment","invoice","transfer",
             "wallet","bitcoin","wire","ngân hàng","thanh toán","chuyển khoản"]
URG_KW   = ["urgent","immediately","expire","warning","suspended",
             "action required","24 hours","khẩn cấp","hết hạn"]
BRAND_KW = ["paypal","google","facebook","amazon","apple","microsoft","netflix",
             "instagram","dropbox","chase","wellsfargo","citibank","dhl","fedex",
             "vietcombank","bidv","agribank","vietinbank","mbbank","techcombank",
             "tpbank","vpbank","momo","zalopay"]

SEC_HDR_SET = {"x-frame-options","content-security-policy","x-content-type-options",
               "strict-transport-security","x-xss-protection","referrer-policy",
               "permissions-policy"}

HIGH_RISK_TLDS = {
    "cc","tk","ml","ga","cf","gq","pw","icu","xyz","top","club","online",
    "site","website","live","work","click","link","cyou","quest","cfd",
    "monster","bond","beauty","hair","shop","store","vip","fun",
}
FREE_PLATFORMS = {
    "weebly.com","wixsite.com","blogspot.com","wordpress.com","blogger.com",
    "tumblr.com","000webhostapp.com","pages.dev","netlify.app","vercel.app",
    "github.io","glitch.me","replit.app","web.app","firebaseapp.com",
    "infinityfreeapp.com","epizy.com","atwebpages.com","ucoz.com",
}
CHEAP_REGISTRARS = [
    "namecheap","namesilo","porkbun","dynadot","reg.ru","epik","hostinger",
    "internet.bs","nicenic","west.cn",
]
HIGH_RISK_CC = {
    "CN","RU","UA","NG","PK","BD","KH","MM","IR","KP","BY","MD","AM",
}

def log(msg: str, level: str = "INFO"):
    ts = datetime.now().strftime("%H:%M:%S")
    prefix = {"INFO": "  ", "OK": " ", "WARN": " ", "ERR": " ", "HEAD": "══"}.get(level, "  ")
    print(f"[{ts}] {prefix} {msg}", flush=True)

def entropy(text: str) -> float:
    if not text or len(text) < 2:
        return 0.0
    c = Counter(text)
    n = len(text)
    return round(-sum((v/n) * math.log2(v/n) for v in c.values()), 4)

def get_domain(url: str) -> str:
    try:
        return urlparse(url).netloc.lower().lstrip("www.")
    except Exception:
        return ""

def get_root_domain(url: str) -> str:
    netloc = urlparse(url).netloc.lower().lstrip("www.")
    parts  = netloc.split(".")
    if len(parts) >= 3 and parts[-2] in ("com","co","net","org","gov","edu","ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else netloc

def get_tld(url: str) -> str:
    parts = get_domain(url).split(".")
    return parts[-1] if parts else ""

def is_free_platform(url: str) -> bool:
    domain = get_domain(url)
    return any(fp in domain for fp in FREE_PLATFORMS)

def normalize_url(raw: str) -> Optional[str]:
    """Chuẩn hóa 1 dòng thành URL, trả None nếu không hợp lệ."""
    if not raw:
        return None
    raw = raw.strip()
    if len(raw) < 5 or raw[0] in ("#", "!", ";") or raw.startswith("//"):
        return None
    # hosts file format
    if raw.startswith(("0.0.0.0 ", "127.0.0.1 ", "::1 ")):
        parts = raw.split()
        domain = parts[1] if len(parts) > 1 else ""
        return f"http://{domain}" if domain and "." in domain else None
    # adblock ||domain^ format
    if raw.startswith("||"):
        m = re.match(r'\|\|([^\^/\$\*\s]+)', raw)
        if m:
            d = m.group(1).strip()
            return f"http://{d}" if "." in d and "*" not in d else None
        return None
    if raw.startswith(("http://", "https://")):
        return raw if len(raw) > 8 else None
    if "." in raw and " " not in raw and len(raw) > 4:
        return f"http://{raw}"
    return None

def save_checkpoint(name: str, rows: list):
    CKPT_DIR.mkdir(parents=True, exist_ok=True)
    path = CKPT_DIR / f"{name}.jsonl"
    with open(path, "a", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

def load_checkpoint(name: str) -> list:
    path = CKPT_DIR / f"{name}.jsonl"
    if not path.exists():
        return []
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                rows.append(json.loads(line.strip()))
            except Exception:
                pass
    return rows

def clear_checkpoint(name: str):
    path = CKPT_DIR / f"{name}.jsonl"
    if path.exists():
        path.unlink()

def download_with_timeout(url: str, timeout: int = 30) -> Optional[str]:
    """Download text, trả None nếu lỗi."""
    try:
        r = requests.get(
            url,
            timeout=(5, timeout),
            headers={"User-Agent": "Mozilla/5.0"},
            verify=False,
            stream=False,
        )
        r.raise_for_status()
        return r.content.decode("utf-8", errors="ignore")
    except Exception as e:
        log(f"  Download fail: {url[:60]} — {type(e).__name__}", "WARN")
        return None

def download_phishing_lists(raw_dir: Path) -> Tuple[Path, Path]:
    """
    Tải danh sách phishing từ nhiều nguồn đáng tin cậy (2026).
    Trả về (normal_out, pro_out) — 2 file .txt
    """
    raw_dir.mkdir(parents=True, exist_ok=True)
    log("STEP 1: Download phishing URL lists", "HEAD")

    SOURCES = [
        # (tên, url, loại: normal|pro, timeout)
        # ── Hagezi TIF (Threat Intelligence Feed) ──
        ("Hagezi TIF hosts",
         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/tif.txt",
         "normal", 60),
        ("Hagezi TIF domains",
         "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt",
         "normal", 60),
        # ── Phishing.Database (updated daily) ──
        ("Phishing.Database ACTIVE",
         "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE-NOW.txt",
         "normal", 45),
        ("Phishing.Database TODAY",
         "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt",
         "normal", 30),
        # ── Phishing Army ──
        ("Phishing Army extended",
         "https://phishing.army/download/phishing_army_blocklist_extended.txt",
         "pro", 60),
        ("Phishing Army basic",
         "https://phishing.army/download/phishing_army_blocklist.txt",
         "normal", 45),
        # ── malware-filter phishing-filter ──
        ("malware-filter phishing",
         "https://malware-filter.gitlab.io/malware-filter/phishing-filter.txt",
         "normal", 45),
        # ── OpenPhish ──
        ("OpenPhish",
         "https://openphish.com/feed.txt",
         "pro", 20),
        # ── URLhaus text ──
        ("URLhaus",
         "https://urlhaus.abuse.ch/downloads/text/",
         "pro", 30),
        # ── Cert.PL ──
        ("CertPL",
         "https://hole.cert.pl/domains/domains.txt",
         "normal", 30),
        # ── Scam Blocklist ──
        ("Scam Blocklist",
         "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt",
         "normal", 20),
        # ── DigitalSide OSINT ──
        ("DigitalSide OSINT",
         "https://osint.digitalside.it/Threat-Intel/lists/latestdomains.txt",
         "normal", 20),
        # ── ShadowWhisperer ──
        ("ShadowWhisperer Phishing",
         "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Phishing",
         "pro", 20),
        # ── Joewein ──
        ("Joewein",
         "https://www.joewein.net/dl/bl/dom-bl.txt",
         "normal", 20),
    ]

    normal_urls: List[str] = []
    pro_urls:    List[str] = []

    for name, src_url, kind, tmo in SOURCES:
        print(f"  [{kind:6}] {name:<35}", end=" ", flush=True)
        text = download_with_timeout(src_url, timeout=tmo)
        if text is None:
            print(" skip")
            continue
        before = len(normal_urls) + len(pro_urls)
        for line in text.splitlines():
            u = normalize_url(line)
            if not u:
                continue
            if kind == "pro":
                pro_urls.append(u)
            else:
                normal_urls.append(u)
        after = len(normal_urls) + len(pro_urls)
        print(f"+{after - before:,}")

    # PhishTank CSV bz2
    print(f"  [pro   ] {'PhishTank bz2':<35}", end=" ", flush=True)
    for pt_url in [
        "https://data.phishtank.com/data/online-valid.csv.bz2",
        "http://data.phishtank.com/data/online-valid.csv.bz2",
    ]:
        try:
            import bz2
            r = requests.get(pt_url, timeout=(5, 60), verify=False)
            r.raise_for_status()
            content = bz2.decompress(r.content).decode("utf-8", errors="ignore")
            before = len(pro_urls)
            for row in csv.DictReader(io.StringIO(content)):
                u = row.get("url", "").strip()
                if u.startswith("http"):
                    pro_urls.append(u)
            print(f"+{len(pro_urls) - before:,}")
            break
        except Exception as e:
            if pt_url.startswith("http://"):
                print(f" {type(e).__name__}")

    # URLhaus CSV (phishing tags)
    print(f"  [pro   ] {'URLhaus CSV tags':<35}", end=" ", flush=True)
    try:
        r = requests.get("https://urlhaus.abuse.ch/downloads/csv_recent/", timeout=(5, 30), verify=False)
        before = len(pro_urls)
        for line in r.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            parts = [p.strip().strip('"') for p in line.split(",")]
            if len(parts) < 6:
                continue
            url_str = parts[2]
            tags = parts[5].lower()
            if url_str.startswith("http") and any(t in tags for t in ["phishing","scam","fake"]):
                pro_urls.append(url_str)
        print(f"+{len(pro_urls) - before:,}")
    except Exception as e:
        print(f" {type(e).__name__}")

    # Dedup & shuffle
    normal_clean = list({u for u in normal_urls if u and len(u) > 8})
    pro_clean    = list({u for u in pro_urls    if u and len(u) > 8})
    random.shuffle(normal_clean)
    random.shuffle(pro_clean)

    normal_out = raw_dir / "phishing_normal_raw.txt"
    pro_out    = raw_dir / "phishing_pro_raw.txt"
    normal_out.write_text("\n".join(normal_clean), encoding="utf-8")
    pro_out.write_text("\n".join(pro_clean),       encoding="utf-8")

    total = len(normal_clean) + len(pro_clean)
    log(f"Phishing download: normal={len(normal_clean):,}  pro={len(pro_clean):,}  total={total:,}", "OK")
    if total < TARGET_PER_CLASS * 3:
        log(f"Chỉ có {total:,} URLs phishing — có thể không đủ sau alive check", "WARN")
    return normal_out, pro_out

def download_legit_lists(raw_dir: Path) -> Path:
    """Tải danh sách legit từ Tranco/Majestic."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    log("Download legit domain lists", "HEAD")
    domains: List[str] = []

    LEGIT_SOURCES = [
        ("Tranco top-1M",
         "https://tranco-list.eu/top-1m.csv.zip",
         "zip", 300_000),
        ("Majestic Million",
         "https://downloads.majestic.com/majestic_million.csv",
         "csv", 200_000),
    ]

    for name, url, fmt, limit in LEGIT_SOURCES:
        print(f"  {name:<35}", end=" ", flush=True)
        try:
            r = requests.get(url, timeout=(5, 120), verify=False, stream=True)
            r.raise_for_status()
            before = len(domains)
            if fmt == "zip":
                with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                    with zf.open(zf.namelist()[0]) as f:
                        for i, line in enumerate(f.read().decode().splitlines()):
                            if i >= limit:
                                break
                            parts = line.strip().split(",")
                            if len(parts) >= 2 and parts[1].strip():
                                domains.append(f"https://{parts[1].strip()}")
            elif fmt == "csv":
                for i, row in enumerate(csv.DictReader(r.iter_lines(decode_unicode=True))):
                    if i >= limit:
                        break
                    d = (row.get("Domain") or list(row.values())[1] if len(row) > 1 else "").strip()
                    if d:
                        domains.append(f"https://{d}")
            print(f"+{len(domains) - before:,}")
        except Exception as e:
            print(f" {type(e).__name__}")

    # Cisco Umbrella fallback
    print(f"  {'Cisco Umbrella':<35}", end=" ", flush=True)
    for u in ["https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
              "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"]:
        try:
            r = requests.get(u, timeout=(5, 90), verify=False, stream=True)
            r.raise_for_status()
            before = len(domains)
            with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                with zf.open(zf.namelist()[0]) as f:
                    for i, line in enumerate(f.read().decode().splitlines()):
                        if i >= 200_000:
                            break
                        parts = line.strip().split(",")
                        if len(parts) >= 2:
                            domains.append(f"https://{parts[1].strip()}")
            print(f"+{len(domains) - before:,}")
            break
        except Exception as e:
            if "amazonaws" not in u or u.startswith("http://"):
                print(f" {type(e).__name__}")

    clean = list({d for d in domains if d and len(d) > 10})
    random.shuffle(clean)
    out = raw_dir / "legit_domains_raw.txt"
    out.write_text("\n".join(clean), encoding="utf-8")
    log(f"Legit download: {len(clean):,} domains  {out}", "OK")
    return out

def check_alive_one(url: str) -> Dict:
    """
    Kiểm tra 1 URL bằng HEAD request (nhanh hơn GET ~3-5x).
    Fallback sang GET nếu server không hỗ trợ HEAD (405/501).
    KHÔNG bao giờ raise exception ra ngoài.
    """
    result = {
        "url": url,
        "ok": False,
        "status": 0,
        "has_ssl": url.startswith("https"),
        "final_url": url,
        "response_time": 0.0,
        "content_type": "",
        "error": "",
    }

    def _try_request(target_url: str, method: str = "HEAD") -> bool:
        """Thử 1 request, trả True nếu ok=200+html."""
        nonlocal result
        try:
            t0  = time.time()
            req = requests.request(
                method,
                target_url,
                headers=HEADERS,
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                allow_redirects=True,
                verify=False,
                stream=(method == "GET"),
            )
            result["response_time"] = round(time.time() - t0, 3)
            result["status"]        = req.status_code
            result["final_url"]     = req.url
            result["has_ssl"]       = req.url.startswith("https")
            result["content_type"]  = req.headers.get("content-type", "").lower()
            if method == "GET":
                req.close()

            if req.status_code == 200 and "text/html" in result["content_type"]:
                result["ok"] = True
                return True
            if req.status_code in (405, 501) and method == "HEAD":
                return None  # Sentinel: thử lại bằng GET
            result["error"] = f"status={req.status_code}"
            return False
        except requests.exceptions.SSLError:
            result["error"] = "ssl_error"
            return "ssl"   # Sentinel: thử HTTP
        except requests.exceptions.ConnectionError:
            result["error"] = "connection_error"
            return False
        except requests.exceptions.Timeout:
            result["error"] = "timeout"
            return False
        except Exception as e:
            result["error"] = f"{type(e).__name__}: {str(e)[:60]}"
            return False

    if not url.startswith("http"):
        url = "http://" + url

    ret = _try_request(url, "HEAD")

    if ret is None:
        # Server không support HEAD  thử GET
        ret = _try_request(url, "GET")

    if ret == "ssl":
        # SSL error  thử HTTP fallback
        http_url = url.replace("https://", "http://", 1)
        _try_request(http_url, "HEAD")

    return result

def run_alive_check(
    url_file: Path,
    label: int,
    target: int,
    out_file: Path,
    workers: int,
    pro_file: Optional[Path] = None,
    resume: bool = False,
) -> pd.DataFrame:
    """
    Alive check với:
    - Batch submit (không submit hết 1 lúc  không treo)
    - Future timeout (2 lớp bảo vệ)
    - Checkpoint sau mỗi batch
    - Dừng ngay khi đủ target
    """
    tag = "phishing" if label == 1 else "legit"
    ckpt_name = f"alive_{tag}"

    # Load URLs
    urls = [u.strip() for u in url_file.read_text(encoding="utf-8", errors="ignore").splitlines() if u.strip()]

    # Pro URLs lên đầu
    pro_set: set = set()
    if pro_file and pro_file.exists():
        pro_raw = [u.strip() for u in pro_file.read_text(encoding="utf-8", errors="ignore").splitlines() if u.strip()]
        pro_set = set(pro_raw)
        urls    = pro_raw + [u for u in urls if u not in pro_set]

    # Resume từ checkpoint
    done_rows = load_checkpoint(ckpt_name) if resume else []
    if done_rows:
        log(f"Resume: {len(done_rows):,} rows đã có từ checkpoint", "WARN")
    if resume and done_rows:
        done_urls = {r["url"] for r in done_rows}
        urls = [u for u in urls if u not in done_urls]

    alive_rows = list(done_rows)
    seen:     set = {r["url"] for r in alive_rows}
    total_checked = 0
    pro_count     = sum(1 for r in alive_rows if r.get("is_pro"))

    log(f"[{tag.upper()}] alive check | target={target:,} | URLs={len(urls):,} | workers={workers}", "HEAD")

    url_iter = iter(urls)
    batch_num = 0

    while len(alive_rows) < target:
        # Lấy batch tiếp theo
        batch: List[str] = []
        for u in url_iter:
            if u not in seen:
                seen.add(u)
                batch.append(u)
            if len(batch) >= BATCH_SIZE:
                break

        if not batch:
            log(f"Hết URLs. Alive={len(alive_rows):,}/{target:,}.", "WARN")
            break

        batch_num += 1
        new_rows: list = []

        with ThreadPoolExecutor(max_workers=min(workers, len(batch))) as ex:
            futs = {ex.submit(check_alive_one, u): u for u in batch}
            # Per-future deadline thay vì timeout toàn bộ as_completed
            #  không bao giờ treo dù batch cuối chỉ còn vài URL
            pending = set(futs.keys())
            deadline = time.time() + FUTURE_TIMEOUT * 2 + len(batch) * 0.5

            while pending and time.time() < deadline:
                done_futs = set()
                for fut in list(pending):
                    if fut.done():
                        done_futs.add(fut)
                        try:
                            res = fut.result(timeout=1)
                        except Exception:
                            total_checked += 1
                            continue

                        total_checked += 1
                        if not res["ok"]:
                            continue

                        is_pro = (label == 1) and (res["url"] in pro_set or is_free_platform(res["url"]))
                        row = {
                            "url":           res["url"],
                            "label":         label,
                            "is_pro":        bool(is_pro),
                            "final_url":     res["final_url"],
                            "has_ssl":       int(res["has_ssl"]),
                            "status":        res["status"],
                            "response_time": res["response_time"],
                        }
                        alive_rows.append(row)
                        new_rows.append(row)
                        if is_pro:
                            pro_count += 1

                        if len(alive_rows) >= target:
                            break

                pending -= done_futs
                if len(alive_rows) >= target:
                    break
                if not done_futs:
                    time.sleep(0.1)  # tránh busy-wait

            # Cancel futures còn lại (không block)
            for fut in pending:
                fut.cancel()

        # Checkpoint
        if new_rows:
            save_checkpoint(ckpt_name, new_rows)

        pct = min(len(alive_rows) / target * 100, 100)
        bar = "█" * int(pct / 4) + "░" * (25 - int(pct / 4))
        print(f"\r  [{bar}] {len(alive_rows):,}/{target:,} ({pct:.0f}%)  "
              f"pro={pro_count:,}  checked={total_checked:,}  batch={batch_num}", end="", flush=True)

    print()
    log(f"[{tag.upper()}] Kết quả: alive={len(alive_rows):,}  pro={pro_count:,}  checked={total_checked:,}", "OK")

    df = pd.DataFrame(alive_rows[:target])
    out_file.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out_file, index=False)
    return df

def _empty_features(url: str, label: int, is_pro: bool, error: str) -> Dict:
    """Template features khi crawl thất bại."""
    return {
        "url": url, "label": label, "is_pro": is_pro,
        "status_code": 0, "response_time": 0.0,
        "has_ssl": int(url.startswith("https")),
        "has_redirect": 0, "redirect_count": 0,
        "cross_domain_redirect": 0, "final_url": url,
        "content_length": 0, "is_html": 0,
        "has_server_header": 0, "has_x_powered_by": 0,
        "has_cache_control": 0, "security_headers_count": 0,
        # HTML
        "has_title": 0, "title_length": 0,
        "meta_count": 0, "has_charset": 0,
        "has_meta_description": 0, "meta_description_length": 0,
        "form_count": 0, "has_login_form": 0,
        "has_password_field": 0, "has_input_fields": 0,
        "hidden_elements_count": 0, "iframe_count": 0,
        # Resources
        "script_count": 0, "link_count": 0, "img_count": 0,
        "external_link_ratio": 0.0, "external_resource_ratio": 0.0,
        # Content
        "text_length": 0, "visible_text_ratio": 0.0,
        "js_length": 0, "js_entropy": 0.0,
        "suspicious_keywords_in_content": 0,
        "financial_keywords_count": 0,
        "urgency_keywords_count": 0,
        "brand_impersonation_score": 0,
        # Domain risk
        "favicon_domain_mismatch": 0,
        "domain_mismatch_score": 0.0,
        # WHOIS (filled later)
        "domain_age_days": -1,
        "whois_expiry_short": 0,
        "whois_privacy_protected": 0,
        "whois_registrar_cheap": 0,
        "whois_country_risk": 0,
        # URL-based features (không gây content bias)
        "url_length": len(url),
        "has_ip_in_url": int(bool(re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", url))),
        "has_at_in_url": int("@" in url),
        "subdomain_depth": len(urlparse(url).netloc.split(".")) - 2,
        "path_depth": len([p for p in urlparse(url).path.split("/") if p]),
        "has_port": int(bool(urlparse(url).port)),
        "tld_risk": int(get_tld(url) in HIGH_RISK_TLDS),
        "is_free_platform": int(is_free_platform(url)),
        # Meta
        "crawl_error": error,
    }

def crawl_one(url: str, label: int, is_pro: bool) -> Dict:
    """
    Crawl 1 URL và extract đầy đủ features.
    Anti-hang: hard timeout 2 lớp, stream=True, content size limit.
    """
    feats = _empty_features(url, label, is_pro, "")

    try:
        t0   = time.time()
        resp = requests.get(
            url,
            headers=HEADERS,
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            allow_redirects=True,
            verify=False,
            stream=True,
        )

        # Đọc tối đa MAX_CONTENT_MB để tránh treo với trang khổng lồ
        chunks = []
        total_bytes = 0
        max_bytes = int(MAX_CONTENT_MB * 1024 * 1024)
        for chunk in resp.iter_content(chunk_size=16384):
            chunks.append(chunk)
            total_bytes += len(chunk)
            if total_bytes >= max_bytes:
                break
        resp.close()

        raw_bytes = b"".join(chunks)
        feats["response_time"] = round(time.time() - t0, 3)
        feats["status_code"]   = resp.status_code
        feats["final_url"]     = resp.url
        feats["content_length"] = total_bytes

        if resp.history:
            feats["has_redirect"]   = 1
            feats["redirect_count"] = len(resp.history)
            if get_root_domain(url) != get_root_domain(resp.url):
                feats["cross_domain_redirect"] = 1

        ct = resp.headers.get("content-type", "").lower()
        if resp.status_code != 200 or "text/html" not in ct:
            feats["crawl_error"] = f"status={resp.status_code} ct={ct[:30]}"
            return feats

        feats["is_html"]  = 1
        feats["has_ssl"]  = int(resp.url.startswith("https"))

        # HTTP headers
        h = {k.lower(): v for k, v in resp.headers.items()}
        feats["has_server_header"]      = int("server" in h)
        feats["has_x_powered_by"]       = int("x-powered-by" in h)
        feats["has_cache_control"]      = int("cache-control" in h)
        feats["security_headers_count"] = sum(1 for sh in SEC_HDR_SET if sh in h)

        # Parse HTML
        html_text = raw_bytes.decode("utf-8", errors="ignore")
        soup = BeautifulSoup(html_text, "html.parser")
        pd_domain = get_root_domain(url)

        # Title
        title_tag = soup.find("title")
        if title_tag and title_tag.string:
            feats["has_title"]    = 1
            feats["title_length"] = len(title_tag.string.strip())

        # Meta
        metas = soup.find_all("meta")
        feats["meta_count"] = len(metas)
        for m in metas:
            if m.get("charset") or "charset" in m.get("http-equiv", "").lower():
                feats["has_charset"] = 1
            if m.get("name", "").lower() == "description":
                feats["has_meta_description"]    = 1
                feats["meta_description_length"] = len(m.get("content", ""))

        # Forms
        forms = soup.find_all("form")
        feats["form_count"] = len(forms)
        for form in forms:
            ft = form.get_text(" ").lower() + str(form).lower()
            if any(w in ft for w in ["login","sign in","password","username","email","đăng nhập"]):
                feats["has_login_form"] = 1
            action = form.get("action", "")
            if action.startswith("http") and get_root_domain(action) not in ("", pd_domain):
                feats["domain_mismatch_score"] = min(
                    feats["domain_mismatch_score"] + 1.0 / max(len(forms), 1), 1.0)

        # Inputs
        inputs = soup.find_all("input")
        feats["has_input_fields"] = int(bool(inputs))
        for inp in inputs:
            tp = inp.get("type", "").lower()
            if tp == "password":
                feats["has_password_field"]    = 1
            if tp == "hidden":
                feats["hidden_elements_count"] += 1

        feats["iframe_count"] = len(soup.find_all("iframe"))

        # Scripts
        scripts = soup.find_all("script")
        feats["script_count"] = len(scripts)
        js_inline = " ".join(s.get_text() for s in scripts if not s.get("src"))
        feats["js_length"]  = len(js_inline)
        feats["js_entropy"] = entropy(js_inline[:5000])

        # Links — CAP để tránh legit megasite bias
        all_links = soup.find_all("a", href=True)
        feats["link_count"] = min(len(all_links), MAX_LINK_COUNT)
        ext_l = sum(1 for a in all_links
                    if a["href"].startswith("http") and
                    get_root_domain(a["href"]) not in ("", pd_domain))
        feats["external_link_ratio"] = round(ext_l / max(len(all_links), 1), 4)

        feats["img_count"] = len(soup.find_all("img"))

        # External resources
        all_src = (
            [s.get("src", "") for s in scripts if s.get("src")] +
            [lk.get("href", "") for lk in soup.find_all("link") if lk.get("href")] +
            [img.get("src", "") for img in soup.find_all("img") if img.get("src")]
        )
        ext_r = sum(1 for sr in all_src
                    if sr.startswith("http") and get_root_domain(sr) not in ("", pd_domain))
        feats["external_resource_ratio"] = round(ext_r / max(len(all_src), 1), 4)

        # Visible text — strip script/style
        for tag in soup(["script", "style", "noscript", "head"]):
            tag.decompose()
        vis = soup.get_text(separator=" ", strip=True)
        feats["text_length"]        = len(vis)
        feats["visible_text_ratio"] = round(len(vis) / max(total_bytes, 1), 4)

        # Keywords
        tl = vis.lower()
        feats["suspicious_keywords_in_content"] = sum(1 for k in SUSP_KW if k in tl)
        feats["financial_keywords_count"]        = sum(1 for k in FIN_KW if k in tl)
        feats["urgency_keywords_count"]          = sum(1 for k in URG_KW if k in tl)

        # Brand impersonation
        domain_str = get_domain(url).lower()
        score = sum(1 for b in BRAND_KW if b in tl and b not in domain_str)
        feats["brand_impersonation_score"] = min(score, 5)

        # Favicon mismatch
        fav_tags = soup.find_all("link", rel=lambda r: r and "icon" in " ".join(r).lower())
        if fav_tags:
            fh = fav_tags[0].get("href", "")
            if fh.startswith("http") and get_root_domain(fh) not in ("", pd_domain):
                feats["favicon_domain_mismatch"] = 1

    except requests.exceptions.SSLError:
        feats["crawl_error"] = "ssl_error"
        feats["has_ssl"] = 0
    except requests.exceptions.Timeout:
        feats["crawl_error"] = "timeout"
    except requests.exceptions.ConnectionError:
        feats["crawl_error"] = "connection_error"
    except MemoryError:
        feats["crawl_error"] = "memory_error"
    except Exception as e:
        feats["crawl_error"] = f"{type(e).__name__}: {str(e)[:80]}"

    return feats

def run_crawl(
    alive_csv: Path,
    out_file: Path,
    workers: int,
    resume: bool = False,
) -> pd.DataFrame:
    """
    Crawl tất cả URL trong alive_csv.
    - Batch submit + future timeout (không treo)
    - Checkpoint sau mỗi batch
    - QC filter: bỏ crawl fail, bỏ text quá ngắn
    """
    df_urls = pd.read_csv(alive_csv)
    total   = len(df_urls)
    ckpt_name = f"crawl_{alive_csv.stem}"

    # Resume
    done_rows = load_checkpoint(ckpt_name) if resume else []
    if done_rows:
        log(f"Resume crawl: {len(done_rows):,} rows từ checkpoint", "WARN")
    done_urls = {r["url"] for r in done_rows}
    remaining = df_urls[~df_urls["url"].isin(done_urls)]

    log(f"Crawl {len(remaining):,}/{total:,} URLs | workers={workers} | batch={BATCH_SIZE}", "HEAD")
    out_file.parent.mkdir(parents=True, exist_ok=True)

    all_rows  = list(done_rows)
    ok_count  = sum(1 for r in done_rows if not r.get("crawl_error"))
    batch_num = 0
    header_written = out_file.exists() and resume and done_rows

    url_iter = remaining.iterrows()
    done_count = len(done_rows)

    while True:
        batch = []
        for _, row in url_iter:
            batch.append(row)
            if len(batch) >= BATCH_SIZE:
                break
        if not batch:
            break

        batch_num += 1
        new_rows: list = []

        with ThreadPoolExecutor(max_workers=min(workers, len(batch))) as ex:
            futs = {
                ex.submit(crawl_one, r["url"], int(r["label"]), bool(r.get("is_pro", False))): r
                for r in batch
            }
            # Poll loop thay cho as_completed(timeout=...)  không bao giờ treo
            pending  = set(futs.keys())
            deadline = time.time() + FUTURE_TIMEOUT * 2 + len(batch) * 0.8

            while pending and time.time() < deadline:
                done_futs = set()
                for fut in list(pending):
                    if not fut.done():
                        continue
                    done_futs.add(fut)
                    orig = futs[fut]
                    try:
                        feats = fut.result(timeout=1)
                    except Exception as e:
                        feats = _empty_features(
                            orig["url"], int(orig["label"]),
                            bool(orig.get("is_pro", False)), str(e)[:60])
                    new_rows.append(feats)
                    done_count += 1
                    if not feats.get("crawl_error"):
                        ok_count += 1
                pending -= done_futs
                if not done_futs:
                    time.sleep(0.1)

            # Futures chưa xong sau deadline  empty features
            for fut in pending:
                fut.cancel()
                orig = futs[fut]
                feats = _empty_features(
                    orig["url"], int(orig["label"]),
                    bool(orig.get("is_pro", False)), "deadline_timeout")
                new_rows.append(feats)
                done_count += 1

        all_rows.extend(new_rows)
        save_checkpoint(ckpt_name, new_rows)

        # Append to CSV (incremental write)
        chunk_df = pd.DataFrame(new_rows)
        chunk_df.to_csv(
            out_file,
            mode="a" if header_written else "w",
            index=False,
            header=not header_written,
        )
        header_written = True

        pct = done_count / total * 100
        bar = "█" * int(pct / 4) + "░" * (25 - int(pct / 4))
        print(f"\r  [{bar}] {done_count:,}/{total:,} ({pct:.0f}%)  "
              f"OK={ok_count:,}  batch={batch_num}", end="", flush=True)

    print()
    log(f"Crawl xong: {ok_count:,}/{done_count:,} thành công  {out_file}", "OK")
    return pd.read_csv(out_file)

def _whois_empty() -> Dict:
    return {
        "domain_age_days":      -1,
        "whois_expiry_short":    0,
        "whois_privacy_protected": 0,
        "whois_registrar_cheap": 0,
        "whois_country_risk":    0,
    }

def get_whois_one(domain: str) -> Dict:
    """
    WHOIS với threading timeout (tránh treo vô hạn).
    Cache kết quả vào file JSON.
    """
    if not domain or len(domain) < 4 or "." not in domain:
        return _whois_empty()

    # Cache
    WHOIS_CACHE.mkdir(parents=True, exist_ok=True)
    cf = WHOIS_CACHE / f"{hashlib.md5(domain.encode()).hexdigest()}.json"
    if cf.exists():
        try:
            cached = json.loads(cf.read_text())
            # Validate cached data có đủ keys
            if all(k in cached for k in _whois_empty()):
                return cached
        except Exception:
            pass

    result: Dict = {}
    done_event = threading.Event()

    def _do_whois():
        nonlocal result
        try:
            import whois as pw
            w = pw.whois(domain)
            now = datetime.now(timezone.utc)

            # Domain age
            created = w.creation_date
            if isinstance(created, list):
                created = created[0]
            age = -1
            if created:
                if hasattr(created, "tzinfo") and created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                age_val = (now - created).days
                age = age_val if 0 <= age_val <= 36500 else -1  # Lọc giá trị bất thường

            # Expiry
            expiry = w.expiration_date
            if isinstance(expiry, list):
                expiry = expiry[0]
            exp_short = 0
            if expiry:
                if hasattr(expiry, "tzinfo") and expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                days_left = (expiry - now).days
                exp_short = 1 if 0 < days_left < 365 else 0

            # Privacy
            org = str(w.org or "").lower()
            priv = int(any(k in org for k in
                           ["privacy", "redacted", "whoisguard", "withheld", "protected",
                            "anonymize", "proxy"]))

            # Registrar
            registrar = str(w.registrar or "").lower()
            cheap = int(any(r in registrar for r in CHEAP_REGISTRARS))

            # Country
            country = str(w.country or "").upper().strip()
            risk_cc = int(country in HIGH_RISK_CC)

            result = {
                "domain_age_days":       age,
                "whois_expiry_short":    exp_short,
                "whois_privacy_protected": priv,
                "whois_registrar_cheap": cheap,
                "whois_country_risk":    risk_cc,
            }
        except Exception:
            result = _whois_empty()
        finally:
            done_event.set()

    t = threading.Thread(target=_do_whois, daemon=True)
    t.start()
    completed = done_event.wait(timeout=WHOIS_TIMEOUT)

    if not completed or not result:
        result = _whois_empty()

    try:
        cf.write_text(json.dumps(result), encoding="utf-8")
    except Exception:
        pass

    return result

def run_whois(crawl_csv: Path, out_file: Path, workers: int, resume: bool = False):
    """Bổ sung WHOIS features vào crawled CSV."""
    log("STEP 4: WHOIS lookup", "HEAD")
    df = pd.read_csv(crawl_csv)
    domains = df["url"].apply(get_domain).tolist()
    unique_domains = list({d for d in domains if d})

    log(f"WHOIS lookup: {len(unique_domains):,} unique domains | workers={workers}", "INFO")

    whois_map: Dict[str, Dict] = {}
    done = 0

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(get_whois_one, d): d for d in unique_domains}
        for fut in as_completed(futs, timeout=WHOIS_TIMEOUT * 2 * len(unique_domains)):
            d = futs[fut]
            try:
                res = fut.result(timeout=WHOIS_TIMEOUT + 2)
            except Exception:
                res = _whois_empty()
            whois_map[d] = res
            done += 1
            if done % 50 == 0 or done == len(unique_domains):
                print(f"\r  WHOIS: {done:,}/{len(unique_domains):,}", end="", flush=True)

    print()

    # Merge vào DataFrame
    for col in _whois_empty():
        default = -1 if col == "domain_age_days" else 0
        df[col] = df["url"].apply(
            lambda u: whois_map.get(get_domain(u), _whois_empty()).get(col, default)
        )

    df.to_csv(out_file, index=False)
    log(f"WHOIS merged  {out_file}", "OK")

    # Stats
    known_age = df[df["domain_age_days"] >= 0]["domain_age_days"]
    priv_sum  = df["whois_privacy_protected"].sum()
    log(f"  domain_age known: {len(known_age):,}  median={known_age.median():.0f}d  "
        f"  privacy_protected: {priv_sum:,}", "INFO")

def run_finalize(crawl_dir: Path, out_file: Path):
    """
    Gộp tất cả crawled CSVs, lọc, cân bằng, export CSV cuối.
    """
    log("STEP 5: Finalize & quality control", "HEAD")

    # Gộp tất cả CSV trong crawl_dir
    csvs = list(crawl_dir.glob("*.csv"))
    if not csvs:
        log(f"Không tìm thấy CSV trong {crawl_dir}", "ERR")
        return

    log(f"Gộp {len(csvs)} CSVs từ {crawl_dir}", "INFO")
    df = pd.concat([pd.read_csv(c, low_memory=False) for c in csvs], ignore_index=True)
    log(f"  Raw total: {len(df):,}", "INFO")

    # ── QC Filter 1: Chỉ giữ crawl thành công ─────────────────────────────
    df_ok = df[
        (df["status_code"] == 200) &
        (df["is_html"] == 1) &
        (df["crawl_error"].fillna("") == "")
    ].copy()
    log(f"  Sau filter status=200+html+no_error: {len(df_ok):,}", "INFO")

    # ── QC Filter 2: Bỏ trang quá ít text (trang rỗng/lỗi) ───────────────
    df_ok = df_ok[df_ok["text_length"] >= MIN_TEXT_LEN].copy()
    log(f"  Sau filter text_length>={MIN_TEXT_LEN}: {len(df_ok):,}", "INFO")

    # ── QC Filter 3: Bỏ trang quá lớn (legit megasite bias) ───────────────
    max_bytes = int(MAX_CONTENT_MB * 1024 * 1024)
    df_ok = df_ok[df_ok["content_length"] <= max_bytes].copy()
    log(f"  Sau filter content<={MAX_CONTENT_MB}MB: {len(df_ok):,}", "INFO")

    # ── Fix has_title: đảm bảo là binary 0/1 ──────────────────────────────
    if df_ok["has_title"].max() > 1:
        log("  Fix: has_title convert to binary", "WARN")
        df_ok["has_title"] = (df_ok["has_title"] > 0).astype(int)

    # ── Cap link_count để tránh megasite dominance ─────────────────────────
    df_ok["link_count"] = df_ok["link_count"].clip(upper=MAX_LINK_COUNT)

    # ── Thêm URL-based risk features (không thể bị fetch-fail ảnh hưởng) ──
    if "tld_risk" not in df_ok.columns:
        df_ok["tld_risk"]        = df_ok["url"].apply(lambda u: int(get_tld(u) in HIGH_RISK_TLDS))
        df_ok["is_free_platform"]= df_ok["url"].apply(lambda u: int(is_free_platform(u)))
        df_ok["url_length"]      = df_ok["url"].apply(len)
        df_ok["subdomain_depth"] = df_ok["url"].apply(
            lambda u: max(len(urlparse(u).netloc.split(".")) - 2, 0))
        df_ok["has_ip_in_url"]   = df_ok["url"].apply(
            lambda u: int(bool(re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", u))))
        df_ok["path_depth"]      = df_ok["url"].apply(
            lambda u: len([p for p in urlparse(u).path.split("/") if p]))

    # ── Dedup by domain (giữ 1 URL mỗi domain để giảm bias) ──────────────
    df_ok["_root_domain"] = df_ok["url"].apply(get_root_domain)
    df_ok = df_ok.drop_duplicates(subset=["_root_domain", "label"]).drop(columns=["_root_domain"])
    log(f"  Sau dedup by domain: {len(df_ok):,}", "INFO")

    # ── Thống kê trước cân bằng ────────────────────────────────────────────
    n_ph = int((df_ok["label"] == 1).sum())
    n_lg = int((df_ok["label"] == 0).sum())
    log(f"  Trước balance: phishing={n_ph:,}  legit={n_lg:,}", "INFO")

    # ── Cân bằng strict 1:1 ───────────────────────────────────────────────
    n_min = min(n_ph, n_lg)
    if n_min < 500:
        log(f"Quá ít data ({n_min:,}/class). Cần thu thập thêm!", "WARN")

    df_ph = df_ok[df_ok["label"] == 1].sample(n=n_min, random_state=42)
    df_lg = df_ok[df_ok["label"] == 0].sample(n=n_min, random_state=42)
    df_final = pd.concat([df_ph, df_lg]).sample(frac=1, random_state=42).reset_index(drop=True)

    # ── Drop helper columns không dùng để train ───────────────────────────
    drop_cols = ["crawl_error", "_root_domain"]
    df_final = df_final.drop(columns=[c for c in drop_cols if c in df_final.columns])

    # ── Export ─────────────────────────────────────────────────────────────
    out_file.parent.mkdir(parents=True, exist_ok=True)
    df_final.to_csv(out_file, index=False)

    log(f"Finalize xong!", "OK")
    log(f"  Final: {len(df_final):,} rows ({n_min:,}/class)", "OK")
    log(f"  Columns: {len(df_final.columns)}", "INFO")
    log(f"   {out_file}", "OK")

    # ── Feature sanity check ───────────────────────────────────────────────
    log("Feature sanity check (phish vs legit mean):", "INFO")
    check_feats = [
        "has_ssl", "has_title", "has_login_form", "has_password_field",
        "hidden_elements_count", "form_count", "security_headers_count",
        "suspicious_keywords_in_content", "financial_keywords_count",
        "urgency_keywords_count", "brand_impersonation_score",
        "tld_risk", "is_free_platform", "domain_age_days",
        "whois_privacy_protected", "js_entropy",
        "link_count", "script_count", "img_count",
        "text_length", "visible_text_ratio",
    ]
    print(f"\n  {'Feature':<40} {'Phish':>8} {'Legit':>8} {'Diff%':>8}  Signal?")
    print(f"  {'─'*72}")
    for c in check_feats:
        if c not in df_final.columns:
            continue
        v1 = df_final[df_final["label"] == 1][c].mean()
        v0 = df_final[df_final["label"] == 0][c].mean()
        denom = max(abs(v0), abs(v1), 1e-8)
        diff  = (v1 - v0) / denom * 100
        ok = "" if abs(diff) > 10 else "─"
        direction = "phish>" if v1 > v0 else "legit>"
        print(f"  {ok} {c:<38} {v1:>8.3f} {v0:>8.3f} {diff:>+8.1f}%  {direction}")

    print()
    return df_final

def show_stats():
    files = {
        "Phishing normal raw": RAW_DIR / "phishing_normal_raw.txt",
        "Phishing pro raw":    RAW_DIR / "phishing_pro_raw.txt",
        "Legit raw":           RAW_DIR / "legit_domains_raw.txt",
        "Phishing alive":      ALIVE_DIR / "phishing_alive.csv",
        "Legit alive":         ALIVE_DIR / "legit_alive.csv",
        "Phishing crawled":    CRAWL_DIR / "phishing_crawled.csv",
        "Legit crawled":       CRAWL_DIR / "legit_crawled.csv",
        "Final dataset":       OUTPUT_DIR / "web_features_clean.csv",
    }
    print("\n══ STATS ══════════════════════════════════════════════")
    for name, path in files.items():
        if path.exists():
            if path.suffix == ".txt":
                n = sum(1 for ln in open(path, encoding="utf-8", errors="ignore") if ln.strip())
                print(f"   {name:<28} {n:>10,} URLs")
            else:
                try:
                    df = pd.read_csv(path, nrows=5)
                    n  = sum(1 for _ in open(path, encoding="utf-8", errors="ignore")) - 1
                    lbl = ""
                    if "label" in df.columns:
                        df2 = pd.read_csv(path)
                        lbl = f"  {df2['label'].value_counts().to_dict()}"
                    print(f"   {name:<28} {n:>10,} rows{lbl}")
                except Exception:
                    print(f"   {name:<28} (exists, unreadable)")
        else:
            print(f"   {name:<28} (missing)")
    # Checkpoint status
    ckpts = list(CKPT_DIR.glob("*.jsonl")) if CKPT_DIR.exists() else []
    if ckpts:
        print(f"\n  Checkpoints ({len(ckpts)}):")
        for ck in ckpts:
            n = sum(1 for _ in open(ck, encoding="utf-8", errors="ignore"))
            print(f"    • {ck.name:<35} {n:,} rows")
    print("═" * 55)

def step_download(args):
    download_phishing_lists(RAW_DIR)
    download_legit_lists(RAW_DIR)

def step_alive(args):
    ph_normal = RAW_DIR / "phishing_normal_raw.txt"
    ph_pro    = RAW_DIR / "phishing_pro_raw.txt"
    lg_raw    = RAW_DIR / "legit_domains_raw.txt"

    if not ph_normal.exists() or not lg_raw.exists():
        log("Chưa download! Chạy --step download trước.", "ERR")
        sys.exit(1)

    # Auto-adjust target nếu phishing ít
    ph_n = sum(1 for ln in open(ph_normal, encoding="utf-8", errors="ignore") if ln.strip())
    ph_p = sum(1 for ln in open(ph_pro, encoding="utf-8", errors="ignore") if ln.strip()) if ph_pro.exists() else 0
    total_ph = ph_n + ph_p
    eff_target = args.target
    if total_ph < args.target * 4:
        eff_target = max(300, min(int(total_ph * 0.4), args.target))
        log(f"Auto-adjust: phishing raw={total_ph:,}  target={eff_target:,}", "WARN")

    ALIVE_DIR.mkdir(parents=True, exist_ok=True)

    run_alive_check(
        ph_normal, label=1, target=eff_target,
        out_file=ALIVE_DIR / "phishing_alive.csv",
        workers=args.workers,
        pro_file=ph_pro if ph_pro.exists() else None,
        resume=args.resume,
    )
    run_alive_check(
        lg_raw, label=0, target=eff_target,
        out_file=ALIVE_DIR / "legit_alive.csv",
        workers=args.workers,
        resume=args.resume,
    )

def step_crawl(args):
    ph_alive = ALIVE_DIR / "phishing_alive.csv"
    lg_alive = ALIVE_DIR / "legit_alive.csv"

    if not ph_alive.exists() or not lg_alive.exists():
        log("Chưa alive check! Chạy --step alive trước.", "ERR")
        sys.exit(1)

    CRAWL_DIR.mkdir(parents=True, exist_ok=True)

    log("Crawl phishing URLs...", "HEAD")
    run_crawl(ph_alive, CRAWL_DIR / "phishing_crawled.csv", workers=args.workers, resume=args.resume)

    log("Crawl legit URLs...", "HEAD")
    run_crawl(lg_alive, CRAWL_DIR / "legit_crawled.csv", workers=args.workers, resume=args.resume)

def step_whois(args):
    ph_crawled = CRAWL_DIR / "phishing_crawled.csv"
    lg_crawled = CRAWL_DIR / "legit_crawled.csv"

    if not ph_crawled.exists() or not lg_crawled.exists():
        log("Chưa crawl! Chạy --step crawl trước.", "ERR")
        sys.exit(1)

    w = max(args.workers // 6, WORKERS_WHOIS)
    run_whois(ph_crawled, CRAWL_DIR / "phishing_crawled_whois.csv", workers=w, resume=args.resume)
    run_whois(lg_crawled, CRAWL_DIR / "legit_crawled_whois.csv",    workers=w, resume=args.resume)

def step_finalize(args):
    # Dùng whois version nếu có, không thì dùng crawled
    ph_src = CRAWL_DIR / "phishing_crawled_whois.csv"
    lg_src = CRAWL_DIR / "legit_crawled_whois.csv"
    if not ph_src.exists():
        ph_src = CRAWL_DIR / "phishing_crawled.csv"
    if not lg_src.exists():
        lg_src = CRAWL_DIR / "legit_crawled.csv"

    if not ph_src.exists() or not lg_src.exists():
        log("Chưa có crawled data! Chạy --step crawl trước.", "ERR")
        sys.exit(1)

    # Gộp tạm vào 1 dir
    import shutil
    tmp_dir = CRAWL_DIR / "_finalize_tmp"
    tmp_dir.mkdir(exist_ok=True)
    shutil.copy(ph_src, tmp_dir / "phishing.csv")
    shutil.copy(lg_src, tmp_dir / "legit.csv")

    run_finalize(tmp_dir, OUTPUT_DIR / "web_features_clean.csv")

def main():
    global TARGET_PER_CLASS
    parser = argparse.ArgumentParser(
        description="BachPhu Phishing Dataset Collector v2 — Anti-hang, quality-first",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ví dụ:
  python collect_final.py --step all --target 3000 --workers 30
  python collect_final.py --step download
  python collect_final.py --step alive  --workers 40
  python collect_final.py --step crawl  --workers 15
  python collect_final.py --step whois  --workers 5
  python collect_final.py --step finalize
  python collect_final.py --step alive  --resume   # tiếp tục từ checkpoint
        """
    )
    parser.add_argument(
        "--step",
        choices=["download", "alive", "crawl", "whois", "finalize", "all", "stats"],
        default="stats",
        help="Bước cần chạy (default: stats)",
    )
    parser.add_argument("--target",  type=int, default=TARGET_PER_CLASS,
                        help=f"URL mỗi class (default: {TARGET_PER_CLASS})")
    parser.add_argument("--workers", type=int, default=30,
                        help="Số worker threads (default: 30)")
    parser.add_argument("--resume",  action="store_true",
                        help="Tiếp tục từ checkpoint (alive/crawl)")
    parser.add_argument("--skip-whois", action="store_true",
                        help="Bỏ qua WHOIS lookup trong pipeline all")
    args = parser.parse_args()

    # Adjust global target
    TARGET_PER_CLASS = args.target

    print()
    print("BachPhu Phishing Dataset Collector v2")
    print("Anti-hang | Quality-first | Resume support")
    print(f"  Step: {args.step} | Target: {args.target:,}/class | Workers: {args.workers}")
    print(f"  Timeout: connect={CONNECT_TIMEOUT}s read={READ_TIMEOUT}s future={FUTURE_TIMEOUT}s")
    print()

    if args.step == "download":
        step_download(args)
    elif args.step == "alive":
        step_alive(args)
    elif args.step == "crawl":
        step_crawl(args)
    elif args.step == "whois":
        step_whois(args)
    elif args.step == "finalize":
        step_finalize(args)
    elif args.step == "all":
        step_download(args)
        step_alive(args)
        step_crawl(args)
        if not args.skip_whois:
            step_whois(args)
        step_finalize(args)
        show_stats()
    else:
        show_stats()

    print()
    log("Done.", "OK")

if __name__ == "__main__":
    main()