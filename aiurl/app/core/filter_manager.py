import json
import logging
import threading
from datetime import datetime, date
from pathlib import Path
from typing import Tuple, Optional, List, Dict
from urllib.parse import urlparse

log = logging.getLogger(__name__)

FILTER_JSON  = Path("data/filters/filter_list.json")
SNAPSHOT_DIR = Path("data/filters/snapshots")
EXCEL_PATH   = Path("data/white-black.xlsx")
_OLD_CACHE   = Path("data/filters/filter_cache.json")   # Bug 4: thừa, cần xóa


class FilterManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._whitelist: Dict[str, dict] = {}
        self._blacklist: Dict[str, dict] = {}
        self._remove_old_cache()
        self._load_all()

    # ── INIT ───────────────────────────────────────────────────

    def _remove_old_cache(self):
        """Bug 4 fix: xóa filter_cache.json 4MB thừa."""
        if _OLD_CACHE.exists():
            try:
                _OLD_CACHE.unlink()
                log.info("Deleted stale filter_cache.json (4MB redundant file)")
            except Exception as e:
                log.warning(f"Could not delete filter_cache.json: {e}")

    @staticmethod
    def normalize_url(url: str) -> str:
        url = url.strip().rstrip("/").lower()
        if not url.startswith("http"):
            url = "https://" + url
        return url

    @staticmethod
    def extract_domain(url: str) -> str:
        try:
            if not url.startswith("http"):
                url = "https://" + url
            d = urlparse(url).netloc.lower().replace("www.", "").split(":")[0]
            return d.strip()
        except Exception:
            return url.lower().strip()

    def _load_all(self):
        self._load_json()
        self._load_excel()
        self._load_snapshots()
        log.info(f"Filter loaded: W={len(self._whitelist)} B={len(self._blacklist)}")

    def _load_json(self):
        if not FILTER_JSON.exists():
            return
        try:
            data = json.loads(FILTER_JSON.read_text(encoding="utf-8"))
            with self._lock:
                for d, v in data.get("whitelist", {}).items():
                    self._whitelist[d] = v
                for d, v in data.get("blacklist", {}).items():
                    self._blacklist[d] = v
        except Exception as e:
            log.error(f"JSON load: {e}")

    def _load_excel(self):
        if not EXCEL_PATH.exists():
            return
        try:
            import pandas as pd
            df = pd.read_excel(EXCEL_PATH)
            df.columns = [c.lower().strip() for c in df.columns]
            with self._lock:
                for col in df.columns:
                    if "white" in col:
                        lst = self._whitelist
                    elif "black" in col:
                        lst = self._blacklist
                    else:
                        continue
                    for u in df[col].dropna().astype(str):
                        d = self.extract_domain(u.strip())
                        if d and d != "nan" and d not in lst:
                            lst[d] = {
                                "url": self.normalize_url(u), "domain": d,
                                "added_at": "excel", "source": "excel", "note": "",
                            }
        except Exception as e:
            log.warning(f"Excel load: {e}")

    def _load_snapshots(self):
        """Load tất cả daily snapshot → merge vào in-memory lists."""
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
        loaded_b = loaded_w = 0
        for f in sorted(SNAPSHOT_DIR.glob("*.json")):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                with self._lock:
                    for d, v in data.get("blacklist", {}).items():
                        if d not in self._blacklist:
                            self._blacklist[d] = v
                            loaded_b += 1
                    for d, v in data.get("whitelist", {}).items():
                        if d not in self._whitelist:
                            self._whitelist[d] = v
                            loaded_w += 1
            except Exception as e:
                log.warning(f"Snapshot load {f.name}: {e}")
        if loaded_b or loaded_w:
            log.info(f"Snapshots merged: +{loaded_b} BL, +{loaded_w} WL")

    # ── SAVE ───────────────────────────────────────────────────

    def _save(self):
        try:
            FILTER_JSON.parent.mkdir(parents=True, exist_ok=True)
            FILTER_JSON.write_text(json.dumps({
                "whitelist":  self._whitelist,
                "blacklist":  self._blacklist,
                "updated_at": datetime.now().isoformat(),
                "counts": {"whitelist": len(self._whitelist), "blacklist": len(self._blacklist)},
            }, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as e:
            log.error(f"Filter save: {e}")

    def _save_daily_snapshot(self, new_bl: Dict[str, dict], new_wl: Dict[str, dict]):
        """Append domain mới vào snapshot ngày hôm nay."""
        if not new_bl and not new_wl:
            return
        today = date.today().isoformat()
        snap_file = SNAPSHOT_DIR / f"{today}.json"
        try:
            SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
            existing = {}
            if snap_file.exists():
                existing = json.loads(snap_file.read_text(encoding="utf-8"))
            merged_b = {**existing.get("blacklist", {}), **new_bl}
            merged_w = {**existing.get("whitelist", {}), **new_wl}
            snap_file.write_text(json.dumps({
                "date":       today,
                "blacklist":  merged_b,
                "whitelist":  merged_w,
                "bl_count":   len(merged_b),
                "wl_count":   len(merged_w),
                "updated_at": datetime.now().isoformat(),
            }, ensure_ascii=False, indent=2), encoding="utf-8")
            log.info(f"Snapshot {today}: +{len(new_bl)}BL +{len(new_wl)}WL")
        except Exception as e:
            log.error(f"Snapshot save: {e}")

    # ── LAYERED CHECK (Lớp 1+2) ───────────────────────────────

    def check_url(self, url: str) -> Tuple[str, str, Optional[str]]:
        """
        Lớp 1: Whitelist → AN_TOAN (bỏ qua GSB + AI)
        Lớp 2: Blacklist → PHISHING
        Lớp 3+4: UNKNOWN → predict.py tiếp tục qua GSB rồi AI
        """
        d = self.extract_domain(url)
        with self._lock:
            if d in self._whitelist:
                return "WHITELIST", f"Domain {d} trong whitelist", "AN_TOAN"
            if d in self._blacklist:
                return "BLACKLIST", f"Domain {d} trong blacklist", "PHISHING"
        return "UNKNOWN", "Không có trong danh sách", None

    # ── CRUD ───────────────────────────────────────────────────

    def _mk(self, url: str, note: str, source: str):
        d = self.extract_domain(url)
        return d, {
            "url":      self.normalize_url(url),
            "domain":   d,
            "added_at": datetime.now().isoformat(),
            "source":   source,
            "note":     note,
        }

    def add_whitelist(self, url: str, note: str = "", source: str = "manual"):
        d, e = self._mk(url, note, source)
        if not d:
            return {"ok": False, "error": "URL không hợp lệ"}
        with self._lock:
            self._blacklist.pop(d, None)
            existed = d in self._whitelist
            self._whitelist[d] = e
            self._save()
        if not existed:
            self._save_daily_snapshot({}, {d: e})
        return {"ok": True, "domain": d, "existed": existed}

    def remove_whitelist(self, url: str):
        d = self.extract_domain(url)
        with self._lock:
            if d in self._whitelist:
                del self._whitelist[d]
                self._save()
                return {"ok": True, "domain": d}
        return {"ok": False, "error": f"Domain {d} không có trong whitelist"}

    def count_whitelist(self) -> int:
        with self._lock:
            return len(self._whitelist)

    def count_blacklist(self) -> int:
        with self._lock:
            return len(self._blacklist)

    def get_whitelist(self, limit: int = 20) -> List[dict]:
        import heapq
        with self._lock:
            items = list(self._whitelist.values())
        # heapq.nlargest = O(N log limit) — hiệu quả hơn sort full khi limit << N
        return heapq.nlargest(limit, items, key=lambda x: x.get("added_at", ""))

    def get_random_whitelist(self, limit: int = 20) -> List[dict]:
        import random
        with self._lock:
            items = list(self._whitelist.values())
        return random.sample(items, min(limit, len(items)))

    def get_random_blacklist(self, limit: int = 20) -> List[dict]:
        import random
        with self._lock:
            items = list(self._blacklist.values())
        return random.sample(items, min(limit, len(items)))

    def add_blacklist(self, url: str, note: str = "", source: str = "manual"):
        d, e = self._mk(url, note, source)
        if not d:
            return {"ok": False, "error": "URL không hợp lệ"}
        with self._lock:
            self._whitelist.pop(d, None)
            existed = d in self._blacklist
            self._blacklist[d] = e
            self._save()
        if not existed:
            self._save_daily_snapshot({d: e}, {})
        return {"ok": True, "domain": d, "existed": existed}

    def remove_blacklist(self, url: str):
        d = self.extract_domain(url)
        with self._lock:
            if d in self._blacklist:
                del self._blacklist[d]
                self._save()
                return {"ok": True, "domain": d}
        return {"ok": False, "error": f"Domain {d} không có trong blacklist"}

    def get_blacklist(self, limit: int = 50) -> List[dict]:
        import heapq
        with self._lock:
            items = list(self._blacklist.values())
        return heapq.nlargest(limit, items, key=lambda x: x.get("added_at", ""))

    def bulk_import_blacklist(self, urls: List[str], source: str = "feed") -> dict:
        """
        Import hàng loạt URL phishing đã verify qua AI.
        Ghi snapshot ngày hôm nay cho domain mới.
        """
        added = skipped = 0
        new_entries: Dict[str, dict] = {}
        with self._lock:
            for url in urls:
                d = self.extract_domain(url)
                if not d:
                    continue
                if d in self._whitelist:
                    skipped += 1
                    continue
                if d not in self._blacklist:
                    entry = {
                        "url":      self.normalize_url(url),
                        "domain":   d,
                        "added_at": datetime.now().isoformat(),
                        "source":   source,
                        "note":     f"Auto-imported from {source}",
                    }
                    self._blacklist[d] = entry
                    new_entries[d] = entry
                    added += 1
                else:
                    skipped += 1
            if added:
                self._save()
        if new_entries:
            self._save_daily_snapshot(new_entries, {})
        log.info(f"Bulk BL {source}: +{added}, skip={skipped}")
        return {"added": added, "skipped": skipped, "total_blacklist": len(self._blacklist)}

    def bulk_import_whitelist(self, domains: List[str], source: str = "tranco") -> dict:
        """
        Import hàng loạt domain legit (Tranco/Majestic/Umbrella).
        Ghi snapshot ngày hôm nay cho domain mới.
        """
        added = skipped = 0
        new_entries: Dict[str, dict] = {}
        with self._lock:
            for domain in domains:
                d = self.extract_domain(domain)
                if not d:
                    continue
                if d in self._blacklist:
                    skipped += 1
                    continue
                if d not in self._whitelist:
                    entry = {
                        "url":      f"https://{d}",
                        "domain":   d,
                        "added_at": datetime.now().isoformat(),
                        "source":   source,
                        "note":     f"Auto-imported from {source}",
                    }
                    self._whitelist[d] = entry
                    new_entries[d] = entry
                    added += 1
                else:
                    skipped += 1
            if added:
                self._save()
        if new_entries:
            self._save_daily_snapshot({}, new_entries)
        log.info(f"Bulk WL {source}: +{added}, skip={skipped}")
        return {"added": added, "skipped": skipped, "total_whitelist": len(self._whitelist)}

    # ── SNAPSHOT API ──────────────────────────────────────────

    def list_snapshots(self) -> List[str]:
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
        return sorted([f.stem for f in SNAPSHOT_DIR.glob("*.json")], reverse=True)

    def get_snapshot(self, day_str: str) -> Optional[dict]:
        f = SNAPSHOT_DIR / f"{day_str}.json"
        if not f.exists():
            return None
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            return None

    def get_snapshot_summary(self) -> List[dict]:
        result = []
        for day_str in self.list_snapshots()[:30]:
            snap = self.get_snapshot(day_str)
            if snap:
                result.append({
                    "date":      day_str,
                    "blacklist": snap.get("bl_count", 0),
                    "whitelist": snap.get("wl_count", 0),
                })
        return result

    # ── STATS & UTILS ─────────────────────────────────────────

    def get_stats(self) -> dict:
        def cs(d: dict) -> dict:
            c: Dict[str, int] = {}
            for v in d.values():
                s = v.get("source", "manual")
                c[s] = c.get(s, 0) + 1
            return c

        with self._lock:
            return {
                "whitelist_domains":  len(self._whitelist),
                "blacklist_domains":  len(self._blacklist),
                "whitelist_sources":  cs(self._whitelist),
                "blacklist_sources":  cs(self._blacklist),
                "snapshots":          self.list_snapshots(),
                "excel_file":         str(EXCEL_PATH),
                "json_file":          str(FILTER_JSON),
                "snapshot_dir":       str(SNAPSHOT_DIR),
            }

    def reload(self) -> dict:
        with self._lock:
            self._whitelist.clear()
            self._blacklist.clear()
        self._load_all()
        return self.get_stats()


filter_manager = FilterManager()