import argparse
import pandas as pd
import numpy as np
from pathlib import Path

V10_COLS = [
    'url','label','is_pro','status_code','response_time','has_ssl','has_redirect',
    'redirect_count','cross_domain_redirect','final_url','content_length','is_html',
    'has_server_header','has_x_powered_by','has_cache_control','security_headers_count',
    'has_title','title_length','meta_count','has_charset','has_meta_description',
    'meta_description_length','form_count','has_login_form','has_password_field',
    'has_input_fields','hidden_elements_count','iframe_count','script_count',
    'link_count','img_count','external_link_ratio','external_resource_ratio',
    'text_length','visible_text_ratio','js_length','js_entropy',
    'suspicious_keywords_in_content','financial_keywords_count','urgency_keywords_count',
    'brand_impersonation_score','favicon_domain_mismatch','domain_mismatch_score',
    'domain_age_days','whois_expiry_short','whois_privacy_protected',
    'whois_registrar_cheap','whois_country_risk','url_length','has_ip_in_url',
    'has_at_in_url','subdomain_depth','path_depth','has_port','tld_risk',
    'is_free_platform','domain_age_unknown','is_abuse_platform','brand_in_subdomain',
    'brand_in_path','random_subdomain_score',
]

def cmd_info():
    print("=" * 60)
    print("  build_v11.py — URL lists tu v7 de re-crawl")
    print("=" * 60)
    for f, label in [("v7_phishing_recrawl.txt","phishing"), ("v7_legit_recrawl.txt","legit")]:
        p = Path(f)
        if p.exists():
            n = sum(1 for _ in open(p, encoding="utf-8") if _.strip())
            print(f"  {f}: {n:,} {label} URLs")
        else:
            print(f"  {f}: NOT FOUND — chay build_v11.py --prepare truoc")

    print()
    print("BUOC TIEP THEO:")
    print("  1. Copy URL lists vao data_collection/raw_lists/:")
    print("       copy v7_phishing_recrawl.txt data_collection\\raw_lists\\phishing_normal_raw.txt")
    print("       copy v7_legit_recrawl.txt    data_collection\\raw_lists\\legit_domains_raw.txt")
    print()
    print("  2. Chay collect_final.py:")
    print("       python collect_final.py --step alive  --workers 60")
    print("       python collect_final.py --step crawl  --workers 15")
    print("       python collect_final.py --step whois  --workers 5")
    print("       python collect_final.py --step finalize")
    print()
    print("  3. Merge:")
    print("       python build_v11.py --merge \\")
    print("           --v10 data_collection/web_features_v10.csv \\")
    print("           --new data/web_features/web_features_clean.csv \\")
    print("           --out data_collection/web_features_v11.csv")

def cmd_merge(v10_path: str, new_path: str, out_path: str):
    print(f"[LOAD] V10: {v10_path}")
    v10 = pd.read_csv(v10_path, low_memory=False)
    print(f"  V10: {len(v10):,} rows | label={v10['label'].value_counts().to_dict()}")

    print(f"[LOAD] New crawled: {new_path}")
    new = pd.read_csv(new_path, low_memory=False)
    print(f"  New: {len(new):,} rows | label={new['label'].value_counts().to_dict()}")

    common_cols = [c for c in V10_COLS if c in v10.columns and c in new.columns]
    missing_in_new = [c for c in V10_COLS if c in v10.columns and c not in new.columns]
    if missing_in_new:
        print(f"  New thieu {len(missing_in_new)} cols, fill -1: {missing_in_new}")
        for c in missing_in_new:
            new[c] = -1

    all_cols = [c for c in V10_COLS if c in v10.columns]

    v10_clean = v10[all_cols].copy()
    new_clean  = new[all_cols].copy()

    existing_urls = set(v10_clean['url'].dropna().astype(str))
    new_clean = new_clean[~new_clean['url'].astype(str).isin(existing_urls)]
    print(f"\n[DEDUP] New sau khi loai trung v10: {len(new_clean):,} rows")

    if 'status_code' in new_clean.columns:
        new_clean = new_clean[new_clean['status_code'] == 200]
    if 'is_html' in new_clean.columns:
        new_clean = new_clean[new_clean['is_html'] == 1]
    if 'text_length' in new_clean.columns:
        new_clean = new_clean[pd.to_numeric(new_clean['text_length'], errors='coerce').fillna(0) >= 100]
    print(f"[FILTER] Sau quality filter: {len(new_clean):,} rows")

    merged = pd.concat([v10_clean, new_clean], ignore_index=True)
    merged = merged.drop_duplicates(subset=['url'])

    print(f"\n[MERGE] Total: {len(merged):,} rows")
    print(f"  label: {merged['label'].value_counts().to_dict()}")

    merged.to_csv(out_path, index=False)
    print(f"\n[SAVE] -> {out_path}")
    print(f"  Columns: {len(merged.columns)}")
    print(f"  Dung file nay de train: python train_v4.py --input {out_path} --output models/model_v5")

def main():
    p = argparse.ArgumentParser(description="Build v11 dataset")
    p.add_argument("--info",   action="store_true", help="Xem URL lists va huong dan")
    p.add_argument("--merge",  action="store_true", help="Merge v10 + new crawled -> v11")
    p.add_argument("--v10",  default="data_collection/web_features_v10.csv")
    p.add_argument("--new",  default="data/web_features/web_features_clean.csv")
    p.add_argument("--out",  default="data_collection/web_features_v11.csv")
    args = p.parse_args()

    if args.merge:
        cmd_merge(args.v10, args.new, args.out)
    else:
        cmd_info()

if __name__ == "__main__":
    main()