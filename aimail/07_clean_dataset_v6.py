import warnings
import numpy as np
import pandas as pd
import re
from pathlib import Path

warnings.filterwarnings("ignore")

DATASET_DIR = Path("dataset")
DATASET_DIR.mkdir(exist_ok=True)

# Nguồn sự thật: 05_download_hf_datasets.py và 06_generate_vietnamese_data.py
RENAME_MAP = {
    "phishing_kw_score":  "phishing_keyword_score",
    "urgency_score":      "urgency_threat_score",
    "subject_has_phish":  "subject_has_phish_kw",
    "sender_in_trusted":  "sender_in_trusted_domain",
    "from_link_mismatch": "from_link_domain_mismatch",
    "url_to_text_ratio":  "text_to_link_ratio",   # rename về tên chuẩn
}

# Features cần loại (zero-variance HOẶC lý do khác)
DROP_FEATURES = [
    "trust_score",          # =0 toàn bộ — không có giá trị
    "sender_in_trusted",    # zero-variance → đã rename, sẽ drop bản cũ
    "reply_to_differs",     # =0 toàn bộ — Chrome không parse được header
    "from_link_mismatch",   # =0 toàn bộ — đã rename, drop bản cũ
    "impersonates_brand",   # =0 toàn bộ — feature extraction lỗi trong v6
    "html_only_body",       # =0 toàn bộ — sẽ tính lại từ body
    "received_hops",        # =0 toàn bộ
    "has_mime",             # =-1 toàn bộ — unknown, gây nhiễu
    "header_date_valid",    # =0 toàn bộ
    "num_to_addresses",     # =0 toàn bộ
]

# Features cuối cùng dùng để train (thứ tự này = feature_names.json)
FINAL_FEATURES = [
    # URL signals (reliable từ body)
    "num_shortened_urls",
    "url_ip_based",
    "num_unique_link_domains",
    "text_to_link_ratio",
    # Content intent (core features)
    "phishing_keyword_score",
    "subject_has_phish_kw",
    "asks_credentials",
    "urgency_threat_score",
    "is_bulk",
    # Linguistic (discriminative theo EDA)
    "body_len_log",
    "avg_word_len_log",     # ← log-transformed để tránh outlier
    "capital_ratio",
    "urgent_word_ratio",
    "subject_len",
    "subject_body_overlap",
    "is_reply_or_forward",
    # Marketing/safe signals (features MỚI từ v6)
    "marketing_signals",
    "has_unsubscribe",
    "has_legal_footer",
]

URL_PAT    = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
UNSUB_RE   = re.compile(r"unsubscribe|hủy đăng ký|opt.out|manage.preferences", re.I)
LEGAL_RE   = re.compile(r"privacy.policy|terms.of.service|all rights reserved|©|\u00a9|điều khoản|chính sách bảo mật", re.I)
TRACKING_RE = re.compile(r"tracking.number|mã.vận.đơn|order.#|đơn.hàng.#|booking.#|confirmation.#", re.I)

def compute_extra_features(df_clean):
    """Tính thêm features từ body/subject trong clean dataset."""
    print("  Tính marketing_signals, has_unsubscribe, has_legal_footer từ body...")
    bodies = df_clean["body"].fillna("").astype(str)

    marketing_signals = (
        UNSUB_RE.apply(lambda b: int(bool(UNSUB_RE.search(b))), bodies) +  # noqa
        bodies.apply(lambda b: int(bool(LEGAL_RE.search(b)))) +
        bodies.apply(lambda b: int(bool(TRACKING_RE.search(b))))
    )
    # Fix: apply UNSUB_RE properly
    has_unsubscribe = bodies.apply(lambda b: int(bool(UNSUB_RE.search(b))))
    has_legal_footer = bodies.apply(lambda b: int(bool(LEGAL_RE.search(b))))
    marketing_signals = has_unsubscribe + has_legal_footer + bodies.apply(lambda b: int(bool(TRACKING_RE.search(b))))

    return has_unsubscribe, has_legal_footer, marketing_signals

def main():
    print("        CLEAN DATASET v6 → v7 (Toàn diện)              ")
    report = []

    print("\n[1] Load dataset...")
    feat_path  = DATASET_DIR / "phishing_dataset_features_v6.csv"
    clean_path = DATASET_DIR / "phishing_dataset_clean_v6.csv"

    if not feat_path.exists():
        raise FileNotFoundError(f"Không tìm thấy {feat_path}")
    if not clean_path.exists():
        raise FileNotFoundError(f"Không tìm thấy {clean_path}")

    df_feat  = pd.read_csv(feat_path,  low_memory=False)
    df_clean = pd.read_csv(clean_path, low_memory=False)

    print(f"  Features file: {df_feat.shape}")
    print(f"  Clean file:    {df_clean.shape}")

    # Đảm bảo 2 file có cùng số hàng và thứ tự
    assert len(df_feat) == len(df_clean), "Số hàng không khớp!"
    report.append(f"Input: {len(df_feat):,} rows × {len(df_feat.columns)} feat-cols")

    print("\n[2] Rename features về tên chuẩn...")
    renamed = {}
    for old, new in RENAME_MAP.items():
        if old in df_feat.columns:
            df_feat.rename(columns={old: new}, inplace=True)
            renamed[old] = new
            print(f"  {old} → {new}")
    report.append(f"Renamed: {list(renamed.items())}")

    print("\n[3] Drop zero-variance / useless features...")
    dropped = []
    for feat in DROP_FEATURES:
        if feat in df_feat.columns:
            df_feat.drop(columns=[feat], inplace=True)
            dropped.append(feat)
            print(f"  - {feat}")
    # Cũng loại sender_in_known_brands và asks_click_link nếu zero-variance
    for feat in ["sender_in_known_brands", "asks_click_link"]:
        if feat in df_feat.columns and df_feat[feat].std() == 0:
            df_feat.drop(columns=[feat], inplace=True)
            dropped.append(feat)
            print(f"  - {feat} (zero-variance)")
    report.append(f"Dropped {len(dropped)} features: {dropped}")
    print(f"  Còn lại: {len(df_feat.columns) - 1} features + label")

    print("\n[4] Drop duplicates...")
    n_before = len(df_feat)
    if "content_hash" in df_clean.columns:
        # Dùng content_hash từ clean file để detect dups
        dup_mask = df_clean["content_hash"].duplicated(keep="first")
        df_feat  = df_feat[~dup_mask].reset_index(drop=True)
        df_clean = df_clean[~dup_mask].reset_index(drop=True)
    else:
        # Fallback: dedup theo features
        df_feat  = df_feat.drop_duplicates().reset_index(drop=True)
        df_clean = df_clean.iloc[df_feat.index].reset_index(drop=True)
    n_after = len(df_feat)
    print(f"  Trước: {n_before:,} | Sau: {n_after:,} | Loại: {n_before-n_after:,}")
    report.append(f"Dedup: {n_before:,} → {n_after:,} (loại {n_before-n_after:,})")

    print("\n[5] Fix avg_word_len outlier + log-transform...")
    awl = df_feat["avg_word_len"]
    p99 = awl.quantile(0.99)
    n_outlier = (awl > p99).sum()
    print(f"  Clip tại p99={p99:.2f} ({n_outlier:,} outliers)")
    df_feat["avg_word_len"]     = awl.clip(upper=p99)
    df_feat["avg_word_len_log"] = np.log1p(df_feat["avg_word_len"])
    report.append(f"avg_word_len: clip p99={p99:.2f}, log-transform → avg_word_len_log")

    print("\n[6] Tính marketing/safe signals từ body text...")
    # Kiểm tra xem feat đã có chưa
    needs_compute = not all(c in df_feat.columns
                            for c in ["marketing_signals", "has_unsubscribe", "has_legal_footer"])
    if needs_compute:
        has_unsub, has_legal, mkt_sig = compute_extra_features(df_clean)
        df_feat["has_unsubscribe"]  = has_unsub.values
        df_feat["has_legal_footer"] = has_legal.values
        df_feat["marketing_signals"] = mkt_sig.values
        print(f"  has_unsubscribe:  {has_unsub.mean()*100:.1f}% email có")
        print(f"  has_legal_footer: {has_legal.mean()*100:.1f}% email có")
        print(f"  marketing_signals mean: {mkt_sig.mean():.3f}")
    else:
        print("  Đã có trong dataset, skip")
    report.append("Added: has_unsubscribe, has_legal_footer, marketing_signals")

    print("\n[7] Fill missing values...")
    for col in FINAL_FEATURES:
        if col not in df_feat.columns:
            print(f"   Feature '{col}' không có → fill 0")
            df_feat[col] = 0
        else:
            n_miss = df_feat[col].isna().sum()
            if n_miss > 0:
                print(f"  {col}: {n_miss:,} missing → fill 0")
                df_feat[col] = df_feat[col].fillna(0)

    print("\n[8] Thống kê sau clean:")
    total = len(df_feat)
    counts = df_feat["label"].value_counts().sort_index()
    print(f"  Total: {total:,}")
    for lbl, cnt in counts.items():
        name = "Safe" if lbl == 0 else "Phishing"
        print(f"  {name}: {cnt:,} ({cnt/total*100:.1f}%)")

    print("\n  Feature stats (mean per label):")
    print(f"  {'Feature':35s} {'Safe':>10} {'Phishing':>10} {'Diff':>8} {'Corr(label)':>12}")
    feat_only = [f for f in FINAL_FEATURES if f in df_feat.columns]
    for feat in feat_only:
        safe_m  = df_feat[df_feat.label==0][feat].mean()
        phish_m = df_feat[df_feat.label==1][feat].mean()
        corr    = df_feat[feat].corr(df_feat["label"])
        diff    = phish_m - safe_m
        flag    = " ★" if abs(corr) > 0.1 else ""
        print(f"  {feat:35s} {safe_m:>10.3f} {phish_m:>10.3f} {diff:>+8.3f} {corr:>+11.4f}{flag}")
        report.append(f"  {feat}: safe={safe_m:.3f} phish={phish_m:.3f} corr={corr:+.4f}")

    print("\n[9] Kiểm tra zero-variance còn sót...")
    zero_var_left = [f for f in feat_only if df_feat[f].std() == 0]
    if zero_var_left:
        print(f"   Vẫn còn: {zero_var_left} → loại khỏi FINAL_FEATURES")
        feat_only = [f for f in feat_only if f not in zero_var_left]
    else:
        print(f"   Không có zero-variance nào còn sót")

    print("\n[10] Lưu files...")

    # Features only (dùng để train)
    feat_cols_save = feat_only + ["label"]
    out_feat = DATASET_DIR / "phishing_dataset_features_clean_v7.csv"
    df_feat[feat_cols_save].to_csv(out_feat, index=False)
    print(f"   Features: {out_feat}  ({len(feat_only)} features, {total:,} rows)")

    # Clean full (features + body/subject — dùng để debug / generate thêm)
    clean_meta_cols = [c for c in ["subject", "body", "source_dataset", "content_hash"]
                       if c in df_clean.columns]
    df_combined = pd.concat([
        df_feat[feat_cols_save].reset_index(drop=True),
        df_clean[clean_meta_cols].reset_index(drop=True)
    ], axis=1)
    out_clean = DATASET_DIR / "phishing_dataset_clean_v7.csv"
    df_combined.to_csv(out_clean, index=False)
    print(f"  ✓ Full:     {out_clean}  ({len(df_combined):,} rows)")

    # Lưu feature names JSON (cho api_server load)
    import json
    feat_names_path = DATASET_DIR / "feature_names_v7.json"
    with open(feat_names_path, "w", encoding="utf-8") as f:
        json.dump(feat_only, f, ensure_ascii=False, indent=2)
    print(f"   feature_names_v7.json: {feat_names_path}")

    # Report
    report_path = DATASET_DIR / "feature_stats_v7.txt"
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("Dataset v7 Clean Report\n")
        f.write("=" * 60 + "\n")
        f.write("\n".join(report))
        f.write(f"\n\nFinal features ({len(feat_only)}):\n")
        for fn in feat_only:
            f.write(f"  {fn}\n")
    print(f"   Report: {report_path}")

    print("\n" + "═" * 60)
    print("CLEAN HOÀN TẤT!")
    print(f"  Dataset: {total:,} rows | {len(feat_only)} features")
    print(f"  Safe: {counts.get(0,0):,} ({counts.get(0,0)/total*100:.1f}%)")
    print(f"  Phishing: {counts.get(1,0):,} ({counts.get(1,0)/total*100:.1f}%)")
    print(f"\nChạy tiếp: python 08_train_v7.py")
    print("═" * 60)

if __name__ == "__main__":
    main()