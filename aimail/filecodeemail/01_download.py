import os, sys, time, tarfile, zipfile, gzip, bz2, shutil, requests
from pathlib import Path
from tqdm import tqdm

BASE_DIR  = Path("raw_data")
SPAM_DIR  = BASE_DIR / "spamassassin"
FIG_DIR   = BASE_DIR / "figshare"
NAZ_DIR   = BASE_DIR / "nazario"
ENRON_DIR = BASE_DIR / "enron"
LING_DIR  = BASE_DIR / "ling_spam"

for d in [SPAM_DIR, FIG_DIR, NAZ_DIR, ENRON_DIR, LING_DIR]:
    d.mkdir(parents=True, exist_ok=True)


def download_file(url: str, dest: Path, desc: str = "",
                  retries: int = 3, validate_csv: bool = False) -> bool:
    if dest.exists() and dest.stat().st_size > 1024:
        if validate_csv:
            try:
                first = dest.read_bytes()[:200].decode("utf-8", errors="replace")
                if first.strip().startswith(("<!DOCTYPE", "<html")):
                    print(f"  [REDOWNLOAD] {dest.name} là HTML redirect, xóa và tải lại")
                    dest.unlink()
                else:
                    print(f"  [SKIP] {dest.name} đã tồn tại và hợp lệ")
                    return True
            except Exception:
                pass
        else:
            print(f"  [SKIP] {dest.name} đã tồn tại")
            return True

    for attempt in range(1, retries + 1):
        try:
            r = requests.get(url, stream=True, timeout=60,
                             headers={"User-Agent": "Mozilla/5.0"},
                             allow_redirects=True)
            r.raise_for_status()

            ct = r.headers.get("content-type", "").lower()
            if validate_csv and "text/html" in ct:
                print(f"  [SKIP] {dest.name}: server trả HTML (redirect). URL: {url}")
                return False

            total = int(r.headers.get("content-length", 0))
            with open(dest, "wb") as f, tqdm(
                total=total, unit="B", unit_scale=True,
                desc=desc or dest.name, ncols=80
            ) as bar:
                for chunk in r.iter_content(8192):
                    f.write(chunk)
                    bar.update(len(chunk))

            if validate_csv and dest.exists():
                first = dest.read_bytes()[:200].decode("utf-8", errors="replace")
                if first.strip().startswith(("<!DOCTYPE", "<html")):
                    print(f"  [ERROR] {dest.name} là HTML sau download, bỏ qua")
                    dest.unlink()
                    return False
            return True

        except Exception as e:
            wait = 2 ** attempt
            print(f"  [RETRY {attempt}/{retries}] {dest.name}: {e} — chờ {wait}s")
            if dest.exists(): dest.unlink()
            if attempt < retries: time.sleep(wait)

    print(f"  [FAILED] {url} sau {retries} lần thử")
    return False


SPAMASSASSIN_FILES = [
    ("20021010_easy_ham.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20021010_easy_ham.tar.bz2"),
    ("20021010_hard_ham.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20021010_hard_ham.tar.bz2"),
    ("20021010_spam.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20021010_spam.tar.bz2"),
    ("20030228_easy_ham.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2"),
    ("20030228_easy_ham_2.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham_2.tar.bz2"),
    ("20030228_hard_ham.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20030228_hard_ham.tar.bz2"),
    ("20030228_spam.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20030228_spam.tar.bz2"),
    ("20030228_spam_2.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20030228_spam_2.tar.bz2"),
    ("20050311_spam_2.tar.bz2",
     "https://spamassassin.apache.org/old/publiccorpus/20050311_spam_2.tar.bz2"),
]

def download_spamassassin():
    print("\n[1] DOWNLOADING SPAMASSASSIN CORPUS")
    for fname, url in SPAMASSASSIN_FILES:
        dest = SPAM_DIR / fname
        ok = download_file(url, dest, fname)
        if ok:
            extract_dir = SPAM_DIR / fname.replace(".tar.bz2", "")
            if not extract_dir.exists():
                try:
                    with tarfile.open(dest, "r:bz2") as t:
                        t.extractall(SPAM_DIR)
                    print(f"  [OK] Giải nén xong {fname}")
                except Exception as e:
                    print(f"  [ERROR] Giải nén {fname}: {e}")
    print("  SpamAssassin: DONE")


FIGSHARE_FILES = [
    ("CEAS_08.csv",        "https://figshare.com/ndownloader/files/45385521"),
    ("Enron.csv",          "https://figshare.com/ndownloader/files/45385524"),
    ("Ling.csv",           "https://figshare.com/ndownloader/files/45385527"),
    ("Nazario.csv",        "https://figshare.com/ndownloader/files/45385530"),
    ("Nigerian_Fraud.csv", "https://figshare.com/ndownloader/files/45385533"),
    ("SpamAssassin.csv",   "https://figshare.com/ndownloader/files/45385536"),
    ("TREC_07.csv",        "https://figshare.com/ndownloader/files/45385539"),
]

def download_figshare():
    print("\n[2] DOWNLOADING FIGSHARE – SEVEN PHISHING DATASETS")
    success = 0
    for fname, url in FIGSHARE_FILES:
        dest = FIG_DIR / fname
        ok = download_file(url, dest, fname, validate_csv=True)
        if ok: success += 1
    print(f"  figshare: DONE ({success}/{len(FIGSHARE_FILES)} files)")
    if success == 0:
        print("  [INFO] Tải thủ công tại:")
        print("         https://figshare.com/articles/dataset/Seven_Phishing_Email_Datasets/25432108")


NAZARIO_URLS = [
    ("phishing0.mbox", "https://monkey.org/~jose/phishing/phishing0.mbox"),
    ("phishing1.mbox", "https://monkey.org/~jose/phishing/phishing1.mbox"),
    ("phishing2.mbox", "https://monkey.org/~jose/phishing/phishing2.mbox"),
    ("phishing3.mbox", "https://monkey.org/~jose/phishing/phishing3.mbox"),
]

def download_nazario():
    print("\n[3] DOWNLOADING NAZARIO MBOX CORPUS")
    print("  [INFO] Thử monkey.org (đôi khi không ổn định)...")
    success = 0
    for fname, url in NAZARIO_URLS:
        dest = NAZ_DIR / fname
        ok = download_file(url, dest, fname, retries=3)
        if ok: success += 1

    if success == 0:
        print("\n  [FALLBACK] monkey.org không khả dụng, thử Kaggle...")
        _download_nazario_kaggle()
    else:
        print(f"  Nazario: DONE ({success}/{len(NAZARIO_URLS)} files)")


def _download_nazario_kaggle():
    print("""
  Kaggle fallback cho Nazario:
  kaggle datasets download -d rohansood98/phishing-email-dataset-nazario-5-and-trec07
  -p raw_data/nazario --unzip
  Hoặc: https://www.kaggle.com/datasets/rohansood98/phishing-email-dataset-nazario-5-and-trec07
    """)
    try:
        import subprocess
        r = subprocess.run(
            ["kaggle", "datasets", "download",
             "-d", "rohansood98/phishing-email-dataset-nazario-5-and-trec07",
             "-p", str(NAZ_DIR), "--unzip"],
            capture_output=True, text=True, timeout=300
        )
        if r.returncode == 0:
            print("  [OK] Kaggle Nazario download thành công!")
        else:
            print(f"  [INFO] {r.stderr.strip()}")
    except FileNotFoundError:
        print("  [INFO] Kaggle CLI chưa cài (pip install kaggle)")


def download_enron_kaggle():
    print("\n[4] ENRON EMAIL DATASET (Kaggle)")
    print("""
  Setup Kaggle API:
  1. https://www.kaggle.com → Account → API → Create New Token → kaggle.json
  2. Đặt vào ~/.kaggle/kaggle.json
  3. kaggle datasets download -d wcukierski/enron-email-dataset -p raw_data/enron --unzip
  Hoặc: https://www.kaggle.com/datasets/wcukierski/enron-email-dataset
    """)
    enron_csv = ENRON_DIR / "emails.csv"
    if enron_csv.exists():
        print(f"  [OK] {enron_csv} ({enron_csv.stat().st_size/1e6:.0f} MB)")
        return
    try:
        import subprocess
        r = subprocess.run(
            ["kaggle", "datasets", "download",
             "-d", "wcukierski/enron-email-dataset",
             "-p", str(ENRON_DIR), "--unzip"],
            capture_output=True, text=True, timeout=600
        )
        if r.returncode == 0:
            print("  [OK] Enron download thành công!")
        else:
            print(f"  [INFO] {r.stderr.strip()}")
    except FileNotFoundError:
        print("  [INFO] Kaggle CLI chưa cài (pip install kaggle)")


def download_ling_spam():
    print("\n[5] LING-SPAM DATASET")
    ling_csv = LING_DIR / "lingspam.csv"
    github_url = ("https://raw.githubusercontent.com/"
                  "realprogrammersusevim/email-dataset/main/lingspam.csv")
    ok = download_file(github_url, ling_csv, "lingspam.csv",
                       retries=3, validate_csv=True)
    if ok:
        print("  Ling-Spam: DONE")
        return
    print("""
  [INFO] Tải thủ công:
  1. GitHub: https://github.com/realprogrammersusevim/email-dataset
  2. Kaggle:  https://www.kaggle.com/datasets/mandygu/lingspam-dataset
  Đặt file CSV vào: raw_data/ling_spam/lingspam.csv
    """)


if __name__ == "__main__":
    print("       EMAIL PHISHING DATASET DOWNLOADER                ")
    print(f"Thư mục lưu: {BASE_DIR.resolve()}")

    download_spamassassin()
    download_figshare()
    download_nazario()
    download_enron_kaggle()
    download_ling_spam()

    print("\nDOWNLOAD HOÀN TẤT!")
    print("Chạy tiếp: python 02_extract_features.py")