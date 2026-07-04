import json
import logging
import random
import time
from datetime import datetime, date, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional
from functools import partial
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

log = logging.getLogger(__name__)

DAILY_DIR        = Path("data/daily_feed")
TRANCO_CACHE     = Path("data/filters/tranco_domains.txt")  # 1M domains, 1 per line
TRANCO_URL       = "https://tranco-list.eu/top-1m.csv.zip"
PHISHING_PER_DAY  = 50
LEGIT_PER_DAY     = 20
LEGIT_REFRESH_DAYS = 3   # Refresh legit URLs mỗi 3 ngày

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "Accept":     "text/plain,application/json,*/*",
}


class DailyPublicFeed:
    def __init__(self):
        DAILY_DIR.mkdir(parents=True, exist_ok=True)
        self._today_data: Optional[Dict] = None
        self._today_date: Optional[date]  = None
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="daily_feed")

    # ── HELPERS ────────────────────────────────────────────────

    def _today_file(self, d: date = None) -> Path:
        d = d or date.today()
        return DAILY_DIR / f"{d.isoformat()}.json"

    def _load_today(self) -> Optional[Dict]:
        f = self._today_file()
        if f.exists():
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                log.info(f"Daily feed loaded from cache: {f.name}")
                return data
            except Exception as e:
                log.error(f"Daily feed load error: {e}")
        return None

    def _save_today(self, data: Dict):
        f = self._today_file()
        try:
            f.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            log.info(f"Daily feed saved: {f.name}")
        except Exception as e:
            log.error(f"Daily feed save error: {e}")

    # ── PHISHING SOURCE FETCHERS ────────────────────────────────

    def _fetch_openphish_raw(self) -> List[str]:
        try:
            r = requests.get(
                "https://openphish.com/feed.txt",
                headers=HEADERS, timeout=20, verify=False,
            )
            r.raise_for_status()
            urls = [u.strip() for u in r.text.splitlines()
                    if u.strip().startswith("http")]
            log.info(f"OpenPhish raw: {len(urls)} URLs")
            return urls
        except Exception as e:
            log.warning(f"OpenPhish fetch failed: {e}")
            return []

    def _fetch_phishtank_raw(self) -> List[str]:
        """PhishTank online-valid.json — cần API key nếu bị 403"""
        try:
            r = requests.get(
                "http://data.phishtank.com/data/online-valid.json",
                headers=HEADERS, timeout=30, verify=False,
            )
            if r.status_code == 403:
                log.warning("PhishTank 403 — cần API key")
                return []
            items = r.json()
            urls  = [i["url"] for i in items if i.get("online") and i.get("url")]
            log.info(f"PhishTank raw: {len(urls)} URLs")
            return urls[:500]
        except Exception as e:
            log.warning(f"PhishTank fetch failed: {e}")
            return []

    # ── MODEL VERIFICATION ──────────────────────────────────────

    def _verify_with_model(self, urls: List[str], target: int) -> List[Dict]:
        """
        Dùng ensemble model verify từng URL — chỉ giữ lại những URL
        model cho là PHISHING với probability >= 0.6.

        Trả về list dict tối đa `target` phần tử.
        """
        try:
            from .model import ensemble_model
        except Exception:
            log.error("Model not available for daily feed verification")
            return []

        if not ensemble_model.is_loaded:
            log.warning("Model not loaded — skipping verification, using raw feed")
            # fallback: lấy raw không verify
            return [
                {
                    "url": u, "probability": None,
                    "verified_by_model": False, "source": "raw",
                }
                for u in urls[:target]
            ]

        verified: List[Dict] = []
        random.shuffle(urls)  # xáo trộn để không lấy cùng nguồn mỗi ngày

        # Chạy song song tối đa 8 URL cùng lúc
        futures = {}
        for url in urls:
            if len(verified) >= target * 3:
                break  # đã có đủ candidate, dừng submit
            f = self._executor.submit(ensemble_model.predict_url, url)
            futures[f] = url

        for future in as_completed(futures, timeout=120):
            if len(verified) >= target:
                break
            url = futures[future]
            try:
                ok, result = future.result()
                if ok and result.get("is_phishing") and result.get("probability", 0) >= 0.6:
                    verified.append({
                        "url":               url,
                        "probability":       round(result["probability"], 4),
                        "confidence":        result.get("confidence", ""),
                        "source":            result.get("source", "ensemble_ai"),
                        "verified_by_model": True,
                    })
            except Exception as e:
                log.debug(f"Verify error for {url}: {e}")

        log.info(f"Model verified: {len(verified)}/{len(urls)} phishing confirmed")
        return verified[:target]

    # ── LEGIT URLs ──────────────────────────────────────────────

    def _fetch_legit_majestic(self) -> List[str]:
        """Majestic Million — top 1M sites, public, cập nhật hàng ngày."""
        try:
            r = requests.get(
                "https://downloads.majestic.com/majestic_million.csv",
                headers=HEADERS, timeout=30, verify=False, stream=True,
            )
            r.raise_for_status()
            domains = []
            for i, line in enumerate(r.iter_lines()):
                if i == 0: continue  # header
                if i > 2000: break   # chỉ lấy top 2000
                parts = line.decode("utf-8", errors="ignore").split(",")
                if len(parts) >= 3:
                    domains.append(parts[2].strip())  # col Domain
            log.info(f"Majestic Million: {len(domains)} domains fetched")
            return domains
        except Exception as e:
            log.warning(f"Majestic fetch failed: {e}")
            return []

    def _fetch_legit_umbrella(self) -> List[str]:
        """Cisco Umbrella top 1M — public, cập nhật hàng ngày."""
        try:
            import zipfile, io
            r = requests.get(
                "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
                headers=HEADERS, timeout=30, verify=False,
            )
            r.raise_for_status()
            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                with z.open(z.namelist()[0]) as f:
                    domains = []
                    for i, line in enumerate(f):
                        if i > 2000: break
                        parts = line.decode("utf-8", errors="ignore").strip().split(",")
                        if len(parts) >= 2:
                            domains.append(parts[1].strip())
            log.info(f"Umbrella: {len(domains)} domains fetched")
            return domains
        except Exception as e:
            log.warning(f"Umbrella fetch failed: {e}")
            return []

    def _should_refresh_legit(self) -> bool:
        """Kiểm tra xem đã đến lúc refresh legit list chưa (mỗi 3 ngày)."""
        marker = DAILY_DIR / "legit_last_refresh.txt"
        if not marker.exists():
            return True
        try:
            last = date.fromisoformat(marker.read_text().strip())
            return (date.today() - last).days >= LEGIT_REFRESH_DAYS
        except Exception:
            return True

    def _mark_legit_refreshed(self):
        marker = DAILY_DIR / "legit_last_refresh.txt"
        try:
            marker.write_text(date.today().isoformat())
        except Exception:
            pass

    def _get_legit_tranco(self, n: int = LEGIT_PER_DAY) -> List[Dict]:
        """
        Lấy n URL ngẫu nhiên từ Tranco list.
        Seed = today's date → mỗi ngày ra 10 URL khác nhau.
        """
        domains: List[str] = []

        if TRANCO_CACHE.exists():
            try:
                lines = TRANCO_CACHE.read_text(encoding="utf-8").splitlines()
                domains = [l.strip() for l in lines if l.strip()]
            except Exception as e:
                log.error(f"Tranco cache read error: {e}")

        # Nếu không có Tranco cache HOẶC đến lúc refresh → fetch từ Majestic + Umbrella
        if not domains or self._should_refresh_legit():
            log.info("Fetching legit sources (Majestic + Umbrella)...")
            online_domains = self._fetch_legit_majestic() + self._fetch_legit_umbrella()
            if online_domains:
                domains = list(set(domains + online_domains))
                # Cập nhật cache Tranco với domains mới
                try:
                    TRANCO_CACHE.parent.mkdir(parents=True, exist_ok=True)
                    TRANCO_CACHE.write_text(
                        "\n".join(domains[:1_000_000]), encoding="utf-8"
                    )
                    log.info(f"Legit cache updated: {len(domains)} domains")
                except Exception as e:
                    log.error(f"Legit cache write error: {e}")
            self._mark_legit_refreshed()

        if not domains:
            log.warning("No legit domains available")
            return []

        # Xáo trộn với seed = ngày hôm nay → deterministic per day
        rng = random.Random(date.today().isoformat())
        sample = rng.sample(domains, min(n, len(domains)))

        # Xác định nguồn
        majestic_set = set()
        umbrella_set = set()

        return [
            {
                "url":    f"https://{d}" if not d.startswith("http") else d,
                "domain": d,
                "source": "tranco_majestic_umbrella",
                "note":   "Top-ranked safe domain (Tranco/Majestic/Umbrella)",
            }
            for d in sample
        ]

    # ── DAILY BUILD ─────────────────────────────────────────────

    def build_today(self, force: bool = False) -> Dict:
        """
        Build (hoặc load cache) daily feed cho ngày hôm nay.
        """
        today = date.today()
        if not force and self._today_date == today and self._today_data:
            return self._today_data

        # Check file cache
        if not force:
            cached = self._load_today()
            if cached:
                self._today_data = cached
                self._today_date = today
                return cached

        log.info(f"Building daily feed for {today} ...")
        t0 = time.time()

        # 1. Fetch raw phishing
        op_urls   = self._fetch_openphish_raw()
        pt_urls   = self._fetch_phishtank_raw()
        raw_combined = list({u for u in op_urls + pt_urls})  # deduplicate
        random.shuffle(raw_combined)

        # 2. Verify bằng model → chọn 50
        phishing_list = self._verify_with_model(raw_combined, PHISHING_PER_DAY)

        # Fallback nếu model trả về ít hơn target (e.g. không crawl được)
        if len(phishing_list) < PHISHING_PER_DAY:
            needed  = PHISHING_PER_DAY - len(phishing_list)
            already = {e["url"] for e in phishing_list}
            extras  = [
                {"url": u, "probability": None, "verified_by_model": False,
                 "source": "raw_unverified"}
                for u in raw_combined
                if u not in already
            ][:needed]
            phishing_list.extend(extras)

        # 3. Legit URLs từ Tranco
        legit_list = self._get_legit_tranco(LEGIT_PER_DAY)

        data = {
            "date":             today.isoformat(),
            "generated_at":     datetime.now(timezone.utc).isoformat(),
            "build_seconds":    round(time.time() - t0, 1),
            "phishing": {
                "count":   len(phishing_list),
                "target":  PHISHING_PER_DAY,
                "sources": ["openphish", "phishtank"],
                "items":   phishing_list,
            },
            "legit": {
                "count":  len(legit_list),
                "target": LEGIT_PER_DAY,
                "source": "tranco_top1m",
                "items":  legit_list,
            },
        }

        self._save_today(data)
        self._today_data = data
        self._today_date = today

        # Auto-expand: import phishing vào blacklist + legit vào whitelist
        self._auto_import_to_filters(phishing_list, legit_list)

        log.info(
            f"Daily feed built: {len(phishing_list)} phishing, "
            f"{len(legit_list)} legit in {time.time()-t0:.1f}s"
        )
        return data

    def _auto_import_to_filters(self, phishing_list: List[Dict], legit_list: List[Dict]):
        """
        Sau khi build daily feed:
        - URL phishing đã verify qua model → bulk import vào blacklist
        - Domain legit từ Tranco/Majestic/Umbrella → bulk import vào whitelist
        Cả 2 đều tự ghi daily snapshot → blacklist/whitelist mở rộng theo thời gian.
        """
        try:
            from .filter_manager import filter_manager

            # Chỉ import những URL đã verified bởi model (không import raw_unverified)
            phishing_urls = [
                e["url"] for e in phishing_list
                if e.get("url") and e.get("verified_by_model", False)
            ]
            if phishing_urls:
                res_bl = filter_manager.bulk_import_blacklist(phishing_urls, source="daily_feed_ai")
                log.info(f"Auto BL import: +{res_bl['added']} domains")

            legit_domains = [
                e["domain"] for e in legit_list
                if e.get("domain")
            ]
            if legit_domains:
                res_wl = filter_manager.bulk_import_whitelist(legit_domains, source="daily_feed_tranco")
                log.info(f"Auto WL import: +{res_wl['added']} domains")

        except Exception as e:
            log.warning(f"Auto filter import failed: {e}")

    def get_today(self) -> Dict:
        return self.build_today()

    def delete_today_cache(self) -> bool:
        """Xóa cache ngày hôm nay để force rebuild (dùng khi fix legit count = 0)."""
        f = self._today_file()
        try:
            if f.exists():
                f.unlink()
                self._today_data = None
                self._today_date = None
                log.info(f"Deleted today cache: {f.name}")
                return True
            return False
        except Exception as e:
            log.error(f"Delete cache error: {e}")
            return False

    def list_archive(self) -> List[str]:
        """Trả về danh sách các ngày đã có feed archive."""
        return sorted(
            [f.stem for f in DAILY_DIR.glob("*.json")],
            reverse=True,
        )

    def get_archive(self, day_str: str) -> Optional[Dict]:
        """Lấy feed của ngày cụ thể (format: YYYY-MM-DD)."""
        f = DAILY_DIR / f"{day_str}.json"
        if not f.exists():
            return None
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            return None


# Singleton
daily_feed = DailyPublicFeed()