"""
import_tranco_whitelist.py
--------------------------
Script one-shot: Tai Tranco top-1M list va day toan bo vao whitelist.

Chay tu root project:
    python import_tranco_whitelist.py [--limit 1000000] [--dry-run]

Tuy chon:
  --limit N      Chi import N domains dau (default: toan bo 1M)
  --dry-run      Chi tai + dem, khong ghi vao whitelist
  --batch N      Batch size khi ghi (default: 10000)
  --source NAME  Ghi nhan nguon (default: "tranco_1m_import")

Output:
  - data/filters/tranco_domains.txt  (cache Tranco domains, 1 per line)
  - data/filters/filter_list.json    (cap nhat qua filter_manager)
  - data/filters/snapshots/          (daily snapshot moi)
"""

import argparse
import io
import json
import logging
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import requests
import urllib3
urllib3.disable_warnings()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
log = logging.getLogger(__name__)

TRANCO_URL   = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_CACHE = Path("data/filters/tranco_domains.txt")
FILTER_JSON  = Path("data/filters/filter_list.json")
SNAPSHOT_DIR = Path("data/filters/snapshots")
HEADERS      = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
}

def normalize_domain(raw: str) -> str:
    d = raw.strip().lower()
    if d.startswith("www."):
        d = d[4:]
    return d

def domain_to_entry(domain: str, source: str) -> dict:
    return {
        "url":      f"https://{domain}",
        "domain":   domain,
        "added_at": datetime.now().isoformat(),
        "source":   source,
        "note":     "Tranco top-1M import",
    }

def download_tranco(limit: int) -> list[str]:
    if TRANCO_CACHE.exists():
        age_h = (time.time() - TRANCO_CACHE.stat().st_mtime) / 3600
        if age_h < 24:
            log.info(f"Dung Tranco cache ({age_h:.1f}h tuoi): {TRANCO_CACHE}")
            lines = TRANCO_CACHE.read_text(encoding="utf-8").splitlines()
            domains = [normalize_domain(l) for l in lines if l.strip()]
            log.info(f"Cache: {len(domains)} domains -> gioi han {limit}")
            return domains[:limit]

    log.info(f"Tai Tranco top-1M tu {TRANCO_URL} ...")
    t0 = time.time()
    try:
        r = requests.get(TRANCO_URL, headers=HEADERS, timeout=120, verify=False, stream=True)
        r.raise_for_status()
        raw_bytes = r.content
        log.info(f"Tai xong: {len(raw_bytes)/1024/1024:.1f} MB trong {time.time()-t0:.1f}s")
    except Exception as e:
        log.error(f"Khong tai duoc Tranco: {e}")
        sys.exit(1)

    domains = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as z:
            fname = z.namelist()[0]
            log.info(f"Giai nen {fname} ...")
            with z.open(fname) as f:
                for i, line in enumerate(f):
                    parts = line.decode("utf-8", errors="ignore").strip().split(",")
                    if len(parts) >= 2:
                        d = normalize_domain(parts[1])
                        if d:
                            domains.append(d)
                    if i % 100_000 == 0 and i > 0:
                        log.info(f"  Doc {i:,} dong, {len(domains):,} domains ...")
    except Exception as e:
        log.error(f"Loi giai nen/parse Tranco: {e}")
        sys.exit(1)

    log.info(f"Parse xong: {len(domains):,} domains")

    try:
        TRANCO_CACHE.parent.mkdir(parents=True, exist_ok=True)
        TRANCO_CACHE.write_text("\n".join(domains), encoding="utf-8")
        log.info(f"Da luu cache: {TRANCO_CACHE}")
    except Exception as e:
        log.warning(f"Khong luu duoc cache: {e}")

    return domains[:limit]

def load_filter_json() -> dict:
    if FILTER_JSON.exists():
        try:
            return json.loads(FILTER_JSON.read_text(encoding="utf-8"))
        except Exception as e:
            log.warning(f"Khong doc duoc filter_list.json: {e}")
    return {"whitelist": {}, "blacklist": {}}

def save_filter_json(data: dict):
    FILTER_JSON.parent.mkdir(parents=True, exist_ok=True)
    data["updated_at"] = datetime.now().isoformat()
    data["counts"] = {
        "whitelist": len(data.get("whitelist", {})),
        "blacklist":  len(data.get("blacklist", {})),
    }
    FILTER_JSON.write_text(
        json.dumps(data, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

def save_snapshot(new_whitelist: dict):
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    snap_path = SNAPSHOT_DIR / f"{datetime.now().date().isoformat()}.json"
    existing = {}
    if snap_path.exists():
        try:
            existing = json.loads(snap_path.read_text(encoding="utf-8"))
        except Exception:
            pass
    existing_wl = existing.get("whitelist", {})
    existing_wl.update(new_whitelist)
    snap = {
        "date": datetime.now().date().isoformat(),
        "whitelist": existing_wl,
        "blacklist": existing.get("blacklist", {}),
        "wl_count": len(existing_wl),
    }
    snap_path.write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
    log.info(f"Snapshot luu: {snap_path} ({len(existing_wl):,} WL entries)")

def run_import(limit: int, dry_run: bool, batch_size: int, source: str):
    log.info("=" * 60)
    log.info(f"Tranco Whitelist Importer — limit={limit:,}, dry_run={dry_run}")
    log.info("=" * 60)

    domains = download_tranco(limit)
    log.info(f"Tong domains can import: {len(domains):,}")

    if dry_run:
        log.info("[DRY RUN] Khong ghi file — chi kiem tra.")
        log.info(f"  Sample (10 dau): {domains[:10]}")
        return

    filter_data = load_filter_json()
    existing_wl: dict = filter_data.get("whitelist", {})
    log.info(f"Whitelist hien tai: {len(existing_wl):,} domains")

    added       = 0
    skipped     = 0
    new_entries = {}
    t0 = time.time()

    for i, domain in enumerate(domains):
        if not domain or len(domain) < 3 or "." not in domain:
            skipped += 1
            continue

        if domain in existing_wl:
            skipped += 1
            continue

        entry = domain_to_entry(domain, source)
        existing_wl[domain]    = entry
        new_entries[domain]    = entry
        added += 1

        if added % batch_size == 0:
            elapsed = time.time() - t0
            rate    = added / elapsed if elapsed > 0 else 0
            log.info(
                f"  [{i+1:,}/{len(domains):,}] +{added:,} added "
                f"| {rate:.0f} domains/s | elapsed {elapsed:.0f}s"
            )

    log.info(f"Import xong: +{added:,} added, {skipped:,} skipped (da co hoac invalid)")

    filter_data["whitelist"] = existing_wl
    log.info("Ghi filter_list.json ...")
    save_filter_json(filter_data)
    log.info(f"  Whitelist moi: {len(existing_wl):,} domains")

    if new_entries:
        save_snapshot(new_entries)

    elapsed = time.time() - t0
    log.info(f"Hoan thanh trong {elapsed:.1f}s ({added/(elapsed or 1):.0f} domains/s)")
    log.info(f"Whitelist tong: {len(existing_wl):,} | Blacklist: {len(filter_data.get('blacklist',{})):,}")

def main():
    parser = argparse.ArgumentParser(
        description="Import Tranco top-1M domains vao whitelist"
    )
    parser.add_argument(
        "--limit", type=int, default=1_000_000,
        help="So domains toi da can import (default: 1000000)",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Chi tai va dem, khong ghi file",
    )
    parser.add_argument(
        "--batch", type=int, default=10_000,
        help="Log tien do moi N domains (default: 10000)",
    )
    parser.add_argument(
        "--source", type=str, default="tranco_1m_import",
        help="Ten nguon ghi vao entry (default: tranco_1m_import)",
    )
    args = parser.parse_args()

    run_import(
        limit     = args.limit,
        dry_run   = args.dry_run,
        batch_size= args.batch,
        source    = args.source,
    )

if __name__ == "__main__":
    main()