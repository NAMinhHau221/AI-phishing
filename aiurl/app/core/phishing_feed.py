import json, logging, time, urllib3
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional
import requests

urllib3.disable_warnings()
log = logging.getLogger(__name__)

FEED_CACHE = Path("data/filters/feed_cache.json")
HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
           "Accept": "text/plain,application/json,*/*"}
TIMEOUT = 20

class PhishingFeedManager:
    def __init__(self):
        self._cache: List[dict] = []
        self._last_fetch: Optional[datetime] = None
        self._load_cache()

    def _load_cache(self):
        if FEED_CACHE.exists():
            try:
                data = json.loads(FEED_CACHE.read_text(encoding="utf-8"))
                self._cache = data.get("entries", [])
                ts = data.get("fetched_at")
                if ts: self._last_fetch = datetime.fromisoformat(ts)
                log.info(f"Feed cache: {len(self._cache)} entries")
            except Exception as e: log.error(f"Feed cache load: {e}")

    def _save_cache(self):
        try:
            FEED_CACHE.parent.mkdir(parents=True, exist_ok=True)
            FEED_CACHE.write_text(json.dumps({
                "entries":    self._cache[:3000],
                "fetched_at": datetime.now().isoformat(),
                "count":      len(self._cache),
            }, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as e: log.error(f"Feed save: {e}")

    def _mins_ago(self, date_str: str) -> int:
        try:
            dt = datetime.fromisoformat(date_str.replace("Z",""))
            return max(0, int((datetime.now()-dt).total_seconds()/60))
        except: return 0

    def _fetch_openphish(self) -> List[dict]:
        try:
            r = requests.get("https://openphish.com/feed.txt",
                             headers=HEADERS, timeout=TIMEOUT, verify=False)
            r.raise_for_status()
            now = datetime.now().isoformat()
            entries = [{"url":u.strip(),"source":"openphish","score":8.5,
                        "added":now,"mins_ago":0}
                       for u in r.text.splitlines() if u.strip().startswith("http")][:500]
            log.info(f"OpenPhish: {len(entries)} URLs")
            return entries
        except Exception as e:
            log.warning(f"OpenPhish: {e}"); return []

    def _fetch_urlhaus(self) -> List[dict]:
        try:
            r = requests.post("https://urlhaus-api.abuse.ch/v1/urls/recent/",
                              data={"limit":"500"}, headers=HEADERS, timeout=TIMEOUT, verify=False)
            entries = []
            now = datetime.now().isoformat()
            for item in r.json().get("urls",[]):
                if item.get("url_status") != "online": continue
                added = item.get("date_added", now)
                entries.append({"url":item["url"],"source":"urlhaus","score":8.0,
                                "added":added,"mins_ago":self._mins_ago(added)})
            log.info(f"URLhaus: {len(entries)} URLs"); return entries
        except Exception as e:
            log.warning(f"URLhaus: {e}"); return []

    def _fetch_phishtank(self) -> List[dict]:
        try:
            r = requests.get("http://data.phishtank.com/data/online-valid.json",
                             headers=HEADERS, timeout=30, verify=False)
            if r.status_code == 403:
                log.warning("PhishTank 403 — cần API key miễn phí"); return []
            entries = []
            for item in r.json()[:500]:
                if not item.get("online"): continue
                added = item.get("submission_time", datetime.now().isoformat())
                entries.append({"url":item.get("url",""),"source":"phishtank","score":9.0,
                                "added":added,"mins_ago":self._mins_ago(added)})
            log.info(f"PhishTank: {len(entries)} URLs"); return entries
        except Exception as e:
            log.warning(f"PhishTank: {e}"); return []

    def _fetch_phishstats(self) -> List[dict]:
        try:
            r = requests.get(
                "https://phishstats.info:2096/api/phishing"
                "?_where=(score,gte,6)&_sort=-date&_size=300",
                headers=HEADERS, timeout=TIMEOUT, verify=False)
            entries = []
            raw = r.json()
            if not isinstance(raw, list):
                log.warning(f"PhishStats unexpected format: {type(raw)}")
                return []
            for item in raw:
                # Bug fix: API đôi khi trả về string thay vì dict
                if not isinstance(item, dict):
                    continue
                url = item.get("url", "")
                if not url: continue
                added = item.get("date", datetime.now().isoformat())
                entries.append({"url": url, "source": "phishstats",
                                "score": float(item.get("score", 7.0)),
                                "added": added, "mins_ago": self._mins_ago(added)})
            log.info(f"PhishStats: {len(entries)} URLs"); return entries
        except Exception as e:
            log.warning(f"PhishStats: {e}"); return []

    def fetch_all(self, force=False) -> List[dict]:
        now = datetime.now()
        age = (now-self._last_fetch).total_seconds() if self._last_fetch else 9999
        if not force and age < 21600 and self._cache:  # 6 tiếng
            log.info(f"Feed cache hit ({age/3600:.1f}h / 6h, {len(self._cache)} entries)")
            return self._cache

        log.info("Fetching all phishing feeds...")
        t0 = time.time()
        all_e = []
        all_e.extend(self._fetch_openphish())
        all_e.extend(self._fetch_urlhaus())
        all_e.extend(self._fetch_phishtank())
        all_e.extend(self._fetch_phishstats())

        seen = set(); deduped = []
        for e in all_e:
            u = e.get("url","").strip().lower()
            if u and u not in seen: seen.add(u); deduped.append(e)

        deduped.sort(key=lambda x: (-x.get("score",0), x.get("mins_ago",9999)))
        self._cache = deduped; self._last_fetch = now; self._save_cache()
        log.info(f"Feed done: {len(deduped)} URLs in {time.time()-t0:.1f}s")
        return self._cache

    def get_feed(self, source=None, limit=100, max_hours=48) -> List[dict]:
        if not self._cache: self.fetch_all()
        res = []
        for e in self._cache:
            if source and e.get("source") != source: continue
            if e.get("mins_ago",0) > max_hours*60: continue
            res.append(e)
            if len(res) >= limit: break
        return res

    def get_stats(self) -> dict:
        e = self._cache
        return {
            "total":      len(e),
            "new_1h":     sum(1 for x in e if x.get("mins_ago",9999)<60),
            "new_24h":    sum(1 for x in e if x.get("mins_ago",9999)<1440),
            "by_source":  {s: sum(1 for x in e if x.get("source")==s)
                           for s in ["openphish","urlhaus","phishtank","phishstats"]},
            "last_fetch": self._last_fetch.isoformat() if self._last_fetch else None,
            "cache_age_mins": int((datetime.now()-self._last_fetch).total_seconds()/60)
                              if self._last_fetch else None,
        }

feed_manager = PhishingFeedManager()