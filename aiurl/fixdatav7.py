import argparse
import re
from pathlib import Path
from urllib.parse import urlparse

import numpy as np
import pandas as pd

def get_tld(url: str) -> str:
    try:
        netloc = urlparse(url).netloc.lower().lstrip("www.")
        parts  = netloc.split(".")
        return parts[-1] if parts else ""
    except Exception:
        return ""

def log(msg: str, level: str = "INFO"):
    icon = {"OK": "[OK]", "WARN": "[WARN]", "ERR": "[ERR]", "HEAD": "[--]"}.get(level, "")
    print(f"  {icon} {msg}", flush=True)

def patch_dataset(input_path: str, output_path: str, dry_run: bool = False):
    print()
    print("Dataset Patcher v1")
    print("Fix bias + leakage trong web_features_v11.csv")
    print(f"  Input : {input_path}")
    print(f"  Output: {output_path}")
    print(f"  Mode  : {'DRY RUN (khong ghi file)' if dry_run else 'WRITE'}")
    print()

    df_raw = pd.read_csv(input_path, low_memory=False)
    log(f"Loaded: {len(df_raw):,} rows x {len(df_raw.columns)} cols", "HEAD")
    log(f"Label raw: {df_raw['label'].value_counts().to_dict()}")

    df = df_raw[
        (df_raw["status_code"] == 200) &
        (df_raw["is_html"] == 1) &
        (df_raw["text_length"] >= 100)
    ].copy()
    log(f"Sau filter (status=200, html=1, text>=100): {len(df):,} rows", "HEAD")
    log(f"Label after filter: {df['label'].value_counts().to_dict()}")

    changes = {}
    print()
    log("[PATCH-A] Drop cot leakage / khong dung", "HEAD")

    DROP_COLS = {
        "is_pro": (
            "LEAKAGE: 100% phishing=True, mixed legit -> gan nhu encode label"
        ),
        "domain_age_unknown": (
            "BUGGY: gia tri -1/0/1 (khong phai binary). "
            "train.py tu tinh lai tu domain_age_days"
        ),
        "random_subdomain_score": (
            "UNUSED: khong nam trong feature list cua train.py"
        ),
    }

    dropped = []
    for col, reason in DROP_COLS.items():
        if col in df.columns:
            df = df.drop(columns=[col])
            log(f"  Drop '{col}': {reason}", "OK")
            dropped.append(col)
        else:
            log(f"  '{col}' khong co trong CSV, bo qua", "WARN")

    changes["A_dropped_cols"] = dropped

    print()
    log("[PATCH-B] path_depth bias analysis", "HEAD")

    legit_zero_pct = (df[df["label"] == 0]["path_depth"] == 0).mean()
    phish_zero_pct = (df[df["label"] == 1]["path_depth"] == 0).mean()

    log(f"  Legit path_depth=0: {legit_zero_pct:.1%} (100% = collection bias!)")
    log(f"  Phish path_depth=0: {phish_zero_pct:.1%}")

    if legit_zero_pct >= 0.99:
        log(
            "  Giai phap: GIU path_depth trong CSV (dung de track),\n"
            "  nhung train.py v2 (da patch) se loai no khoi URL_FEATURES.\n"
            "  Xem patch_train.py hoac web_features_v12_patched.csv se co\n"
            "  cot _path_depth_BIASED de nhac nho.",
            "WARN"
        )
        df = df.rename(columns={"path_depth": "_path_depth_BIASED"})
        log("  Renamed path_depth -> _path_depth_BIASED (train.py se bo qua)", "OK")
        changes["B_path_depth"] = "renamed to _path_depth_BIASED"
    else:
        log("  path_depth bias OK, giu nguyen", "OK")
        changes["B_path_depth"] = "OK, no change"

    print()
    log("[PATCH-C] Fix domain_age_days == 0 -> -1 (WHOIS fail artifact)", "HEAD")

    if "domain_age_days" in df.columns:
        n_zero = (df["domain_age_days"] == 0).sum()
        n_zero_phish = ((df["label"] == 1) & (df["domain_age_days"] == 0)).sum()
        n_zero_legit = ((df["label"] == 0) & (df["domain_age_days"] == 0)).sum()
        log(f"  domain_age==0: {n_zero:,} rows (phish={n_zero_phish}, legit={n_zero_legit})")
        log("  Ly do: WHOIS lookup fail -> default ve 0, model nham la 'domain 0 ngay tuoi'")
        log("  Fix: 0 -> -1 (unknown, giong WHOIS khong tim duoc)")

        df["domain_age_days"] = df["domain_age_days"].replace(0, -1)

        n_still_zero = (df["domain_age_days"] == 0).sum()
        log(f"  Sau fix: domain_age==0 con lai: {n_still_zero}", "OK")
        changes["C_domain_age_fix"] = f"{n_zero} rows: 0 -> -1"
    else:
        log("  'domain_age_days' khong co trong CSV", "WARN")
        changes["C_domain_age_fix"] = "column missing"

    print()
    log("[PATCH-D] Fix subdomain_depth am", "HEAD")

    if "subdomain_depth" in df.columns:
        n_neg = (df["subdomain_depth"] < 0).sum()
        if n_neg > 0:
            df["subdomain_depth"] = df["subdomain_depth"].clip(lower=0)
            log(f"  Fix {n_neg:,} rows: subdomain_depth < 0 -> 0", "OK")
            changes["D_subdomain"] = f"{n_neg} negatives clipped to 0"
        else:
            log("  Khong co gia tri am, OK", "OK")
            changes["D_subdomain"] = "OK"

    print()
    log("[PATCH-E] Can bang class", "HEAD")

    n_ph = int((df["label"] == 1).sum())
    n_lg = int((df["label"] == 0).sum())
    log(f"  Truoc: phishing={n_ph:,}  legit={n_lg:,}  ratio={n_ph/n_lg:.2f}")

    n_min = min(n_ph, n_lg)
    df_ph = df[df["label"] == 1].sample(n=n_min, random_state=42)
    df_lg = df[df["label"] == 0].sample(n=n_min, random_state=42)
    df = pd.concat([df_ph, df_lg]).sample(frac=1, random_state=42).reset_index(drop=True)

    log(f"  Sau: phishing={n_min:,}  legit={n_min:,}  total={len(df):,}", "OK")
    changes["E_balance"] = f"{n_ph} ph + {n_lg} lg -> {n_min}+{n_min}={len(df)}"

    print()
    log("[PATCH-F] Enforce column types", "HEAD")

    binary_cols = [
        "has_ssl", "has_redirect", "cross_domain_redirect", "is_html",
        "has_server_header", "has_x_powered_by", "has_cache_control",
        "has_title", "has_charset", "has_meta_description", "has_login_form",
        "has_password_field", "has_input_fields", "favicon_domain_mismatch",
        "whois_expiry_short", "whois_privacy_protected",
        "whois_registrar_cheap", "whois_country_risk",
        "has_ip_in_url", "has_at_in_url", "has_port",
        "tld_risk", "is_free_platform",
    ]
    for col in ["is_abuse_platform", "brand_in_subdomain", "brand_in_path"]:
        if col in df.columns:
            binary_cols.append(col)

    fixed_types = []
    for col in binary_cols:
        if col not in df.columns:
            continue
        mx = df[col].max()
        if mx > 1:
            df[col] = (df[col] > 0).astype(int)
            fixed_types.append(col)
            log(f"  Fix '{col}': max={mx} -> binary 0/1", "WARN")

    if not fixed_types:
        log("  Tat ca binary cols OK", "OK")
    changes["F_binary_types"] = fixed_types if fixed_types else "all OK"

    print()
    log("SUMMARY", "HEAD")
    log(f"  Final shape: {df.shape}")
    log(f"  Label: {df['label'].value_counts().to_dict()}")
    log(f"  Columns: {len(df.columns)}")

    print()
    print(f"  {'Feature':<40} {'Phish':>8} {'Legit':>8} {'Diff%':>8}  OK?")
    print(f"  {'-'*68}")

    check_cols = [
        "has_ssl", "has_login_form", "has_password_field",
        "security_headers_count", "hidden_elements_count",
        "suspicious_keywords_in_content", "financial_keywords_count",
        "tld_risk", "is_free_platform", "domain_age_days",
        "whois_privacy_protected", "js_entropy",
        "external_link_ratio", "visible_text_ratio",
        "subdomain_depth", "has_redirect",
    ]

    warnings_found = []
    for c in check_cols:
        if c not in df.columns:
            continue
        v1 = df[df["label"] == 1][c].mean()
        v0 = df[df["label"] == 0][c].mean()
        denom = max(abs(v0), abs(v1), 1e-8)
        diff  = (v1 - v0) / denom * 100
        direction = "phish>" if v1 > v0 else "legit>"

        if abs(diff) >= 99:
            icon = "[!]"
            warnings_found.append(c)
        elif abs(diff) > 10:
            icon = "[OK]"
        else:
            icon = "---"
        print(f"  {icon} {c:<38} {v1:>8.3f} {v0:>8.3f} {diff:>+8.1f}%  {direction}")

    if warnings_found:
        print()
        log(f"Features co diff 100% (kiem tra collection bias): {warnings_found}", "WARN")

    print()
    if dry_run:
        log("DRY RUN — khong ghi file. Dung khong co --dry-run de ghi.", "WARN")
    else:
        df.to_csv(output_path, index=False)
        log(f"Da ghi: {output_path}", "OK")
        log(f"  {len(df):,} rows x {len(df.columns)} columns", "OK")

        log_path = Path(output_path).with_suffix(".changelog.txt")
        with open(log_path, "w", encoding="utf-8") as f:
            f.write("web_features patch changelog\n")
            f.write("=" * 50 + "\n\n")
            for k, v in changes.items():
                f.write(f"[{k}]\n{v}\n\n")
            f.write(f"\nFinal shape: {df.shape}\n")
            f.write(f"Label distribution: {df['label'].value_counts().to_dict()}\n")
        log(f"  Changelog: {log_path}", "OK")

    print()
    log("Done!", "OK")
    return df

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Patch web_features_v11.csv — fix bias + leakage khong can crawl lai",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Vi du:
  python patch_dataset.py --input web_features_v11.csv
  python patch_dataset.py --input web_features_v11.csv --output web_features_v12.csv
  python patch_dataset.py --input web_features_v11.csv --dry-run
        """
    )
    parser.add_argument("--input",   default="web_features_v11.csv",
                        help="CSV dau vao (default: web_features_v11.csv)")
    parser.add_argument("--output",  default=None,
                        help="CSV dau ra (default: <input>_patched.csv)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Chi in thong ke, khong ghi file")
    args = parser.parse_args()

    if args.output is None:
        stem = Path(args.input).stem
        args.output = str(Path(args.input).parent / f"{stem.replace('v11','v12')}_patched.csv")

    patch_dataset(args.input, args.output, dry_run=args.dry_run)