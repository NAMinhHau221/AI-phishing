import sys
import logging
import time
from datetime import date, datetime, timedelta
from pathlib import Path
import zipfile
import io

# Đảm bảo import được app modules
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(ROOT / "logs" / "daily_cron.log", encoding="utf-8"),
    ],
)
log = logging.getLogger("daily_cron")

TRANCO_CACHE  = ROOT / "data" / "filters" / "tranco_domains.txt"
TRANCO_URL    = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_MAX_AGE_DAYS = 7  # Cập nhật Tranco mỗi 7 ngày


def update_tranco():
    """Download Tranco top-1M và lưu vào cache file (domain per line)."""
    should_update = True
    if TRANCO_CACHE.exists():
        age = datetime.now() - datetime.fromtimestamp(TRANCO_CACHE.stat().st_mtime)
        if age.days < TRANCO_MAX_AGE_DAYS:
            log.info(f"Tranco cache còn mới ({age.days} ngày tuổi) — bỏ qua update")
            should_update = False

    if not should_update:
        return

    log.info("Downloading Tranco top-1M ...")
    try:
        import requests
        r = requests.get(TRANCO_URL, timeout=120, stream=True)
        r.raise_for_status()

        content = b""
        for chunk in r.iter_content(chunk_size=1024 * 64):
            content += chunk

        log.info(f"Downloaded {len(content)/1024/1024:.1f} MB")

        # Unzip và extract domains (bỏ rank column)
        with zipfile.ZipFile(io.BytesIO(content)) as z:
            csv_name = [n for n in z.namelist() if n.endswith(".csv")][0]
            with z.open(csv_name) as f:
                lines = f.read().decode("utf-8", errors="ignore").splitlines()

        domains = []
        for line in lines:
            parts = line.strip().split(",")
            if len(parts) >= 2:
                domains.append(parts[1].strip().lower())  # column 2 = domain

        TRANCO_CACHE.parent.mkdir(parents=True, exist_ok=True)
        TRANCO_CACHE.write_text("\n".join(domains), encoding="utf-8")
        log.info(f"Tranco cache updated: {len(domains):,} domains → {TRANCO_CACHE}")

    except Exception as e:
        log.error(f"Tranco update failed: {e}")


def build_feed():
    """Build daily feed và import phishing vào blacklist."""
    log.info(f"Building daily feed for {date.today()} ...")
    t0 = time.time()

    try:
        from aiurl.app.core.daily_public_feed import daily_feed
        data = daily_feed.build_today(force=True)

        phishing_count = data["phishing"]["count"]
        legit_count    = data["legit"]["count"]
        log.info(
            f"Daily feed built: {phishing_count} phishing, {legit_count} legit "
            f"in {time.time()-t0:.1f}s"
        )

        # Auto-import vào blacklist
        phishing_urls = [
            item["url"] for item in data["phishing"]["items"]
            if item.get("verified_by_model") or item.get("probability") is not None
        ]
        if phishing_urls:
            from aiurl.app.core.filter_manager import filter_manager
            result = filter_manager.bulk_import_blacklist(
                phishing_urls, source="daily_feed"
            )
            log.info(
                f"Blacklist auto-import: +{result['added']} added, "
                f"{result['skipped']} skipped"
            )

        return True

    except Exception as e:
        log.error(f"Build feed failed: {e}", exc_info=True)
        return False


def cleanup_old_feeds(keep_days: int = 30):
    """Xóa các file feed cũ hơn keep_days ngày."""
    feed_dir = ROOT / "data" / "daily_feed"
    if not feed_dir.exists():
        return
    cutoff = date.today() - timedelta(days=keep_days)
    removed = 0
    for f in feed_dir.glob("*.json"):
        try:
            d = date.fromisoformat(f.stem)
            if d < cutoff:
                f.unlink()
                removed += 1
        except ValueError:
            pass
    if removed:
        log.info(f"Cleaned up {removed} old feed files (keep_days={keep_days})")


if __name__ == "__main__":
    log.info("=" * 60)
    log.info(f"Daily cron started: {datetime.now().isoformat()}")

    # 1. Cập nhật Tranco (nếu cần)
    update_tranco()

    # 2. Build daily feed
    ok = build_feed()

    # 3. Cleanup cũ
    cleanup_old_feeds(keep_days=30)

    log.info(f"Daily cron finished. Status: {'OK' if ok else 'FAILED'}")
    log.info("=" * 60)
    sys.exit(0 if ok else 1)
