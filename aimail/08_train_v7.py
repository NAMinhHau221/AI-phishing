import json
import pickle
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report, confusion_matrix, f1_score,
    roc_auc_score, precision_recall_curve,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")

DATASET_DIR = Path("dataset")
MODEL_DIR   = Path("models")
MODEL_DIR.mkdir(exist_ok=True)

TRAINING_FEATURES = [
    "num_shortened_urls",
    "url_ip_based",
    "num_unique_link_domains",
    "text_to_link_ratio",
    "phishing_keyword_score",
    "subject_has_phish_kw",
    "asks_credentials",
    "urgency_threat_score",
    "is_bulk",
    "body_len_log",
    "avg_word_len_log",
    "capital_ratio",
    "urgent_word_ratio",
    "subject_len",
    "subject_body_overlap",
    "is_reply_or_forward",
    "marketing_signals",
    "has_unsubscribe",
    "has_legal_footer",
]

FEATURE_ALIASES = {
    "phishing_kw_score":  "phishing_keyword_score",
    "urgency_score":      "urgency_threat_score",
    "subject_has_phish":  "subject_has_phish_kw",
    "url_to_text_ratio":  "text_to_link_ratio",
    "avg_word_len":       "avg_word_len_log",
}

def load_dataset():
    """Load dataset v7 nếu có, fallback về v6 và clean inline."""
    v7_path = DATASET_DIR / "phishing_dataset_features_clean_v7.csv"
    if v7_path.exists():
        print(f"  Đọc dataset v7: {v7_path}")
        df = pd.read_csv(v7_path, low_memory=False)
        print(f"  Shape: {df.shape}")
        return df, "v7"

    v6_path = DATASET_DIR / "phishing_dataset_features_v6.csv"
    if not v6_path.exists():
        v6_path = DATASET_DIR / "phishing_dataset_features_only.csv"
    if not v6_path.exists():
        raise FileNotFoundError(
            "Không tìm thấy dataset! Chạy 07_clean_dataset_v6.py trước."
        )

    print(f"   Không có v7, dùng v6 và clean inline: {v6_path}")
    df = pd.read_csv(v6_path, low_memory=False)

    rename = {k: v for k, v in {
        "phishing_kw_score": "phishing_keyword_score",
        "urgency_score": "urgency_threat_score",
        "subject_has_phish": "subject_has_phish_kw",
        "sender_in_trusted": "sender_in_trusted_domain",
        "from_link_mismatch": "from_link_domain_mismatch",
        "url_to_text_ratio": "text_to_link_ratio",
    }.items() if k in df.columns}
    df = df.rename(columns=rename)

    zero_var = [c for c in df.columns if c != "label" and df[c].std() == 0]
    df = df.drop(columns=zero_var)

    if "avg_word_len" in df.columns:
        p99 = df["avg_word_len"].quantile(0.99)
        df["avg_word_len"] = df["avg_word_len"].clip(upper=p99)
        df["avg_word_len_log"] = np.log1p(df["avg_word_len"])
        df = df.drop(columns=["avg_word_len"])

    for feat in ["marketing_signals", "has_unsubscribe", "has_legal_footer"]:
        if feat not in df.columns:
            df[feat] = 0

    df = df.drop_duplicates().reset_index(drop=True)
    print(f"  Shape sau clean inline: {df.shape}")
    return df, "v6_cleaned"

def prepare_features(df, feature_list):
    """Chuẩn bị ma trận X từ df theo feature_list."""
    missing = [f for f in feature_list if f not in df.columns]
    if missing:
        print(f"   Features thiếu, fill 0: {missing}")
        for f in missing:
            df[f] = 0

    X = df[feature_list].fillna(0).copy()
    X = X.replace(-1, 0)  # -1 (unknown) → 0 (neutral)
    return X.values

def main():
    print("      TRAIN MODEL v7 — XGBoost Edition                   ")

    report_lines = []

    print("\n[1] Load dataset...")
    df, dataset_version = load_dataset()

    assert "label" in df.columns, "Không có cột 'label'!"
    counts = df["label"].value_counts().sort_index()
    total = len(df)
    print(f"\n  Dataset ({dataset_version}): {total:,} rows")
    print(f"  Safe:     {counts.get(0,0):,} ({counts.get(0,0)/total*100:.1f}%)")
    print(f"  Phishing: {counts.get(1,0):,} ({counts.get(1,0)/total*100:.1f}%)")
    imbalance = counts.max() / max(counts.min(), 1)
    print(f"  Imbalance ratio: {imbalance:.2f}x", "" if imbalance < 2 else " >2x")
    report_lines.append(f"Dataset: {dataset_version}, {total:,} rows, imbalance={imbalance:.2f}x")

    print("\n[2] Chọn features...")
    available = [f for f in TRAINING_FEATURES if f in df.columns]
    zero_var  = [f for f in available if df[f].std() == 0]
    if zero_var:
        print(f"   Loại zero-variance: {zero_var}")
        available = [f for f in available if f not in zero_var]

    missing_feats = [f for f in TRAINING_FEATURES if f not in df.columns]
    if missing_feats:
        print(f"   Thiếu features (dùng 0): {missing_feats}")

    print(f"  Dùng {len(available)} features: {available}")
    report_lines.append(f"Features ({len(available)}): {available}")

    print("\n[3] Chuẩn bị X, y...")
    X = prepare_features(df, available)
    y = df["label"].values
    print(f"  X shape: {X.shape}")

    print("\n[4] Train/val split (80/20, stratified)...")
    X_train, X_val, y_train, y_val = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )
    print(f"  Train: {len(X_train):,} | Val: {len(X_val):,}")

    # scale_pos_weight cho XGBoost (tương đương class_weight="balanced")
    # = số mẫu negative / số mẫu positive
    n_safe   = counts.get(0, 1)
    n_phish  = counts.get(1, 1)
    spw      = n_safe / n_phish  # scale_pos_weight
    print(f"  scale_pos_weight cho XGBoost: {spw:.3f}")

    # sample_weight cho GradientBoosting / models không hỗ trợ class_weight
    safe_w  = total / (2 * n_safe)
    phish_w = total / (2 * n_phish)
    sample_weights = np.where(y_train == 0, safe_w, phish_w)

    print("\n[5] Train candidates...")

    candidates = {
        #  XGBoost — mô hình chính
        "XGBoost": XGBClassifier(
            n_estimators=400,
            learning_rate=0.05,
            max_depth=6,
            subsample=0.8,
            colsample_bytree=0.8,
            min_child_weight=5,
            scale_pos_weight=spw,      # xử lý imbalance thay class_weight
            use_label_encoder=False,
            eval_metric="logloss",
            random_state=42,
            n_jobs=-1,
            tree_method="hist",        # nhanh hơn "exact", hỗ trợ GPU nếu có
        ),

        # Giữ RandomForest để so sánh
        "RandomForest": RandomForestClassifier(
            n_estimators=400,
            max_depth=None,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced",
            n_jobs=-1,
            random_state=42,
        ),

        # Giữ LogisticRegression làm baseline
        "LogisticRegression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(
                C=0.5,
                class_weight="balanced",
                max_iter=2000,
                solver="lbfgs",
                random_state=42,
            )),
        ]),
    }

    results = {}
    for name, clf in candidates.items():
        print(f"\n  --- {name} ---")
        t0 = time.time()
        try:
            # XGBoost hỗ trợ sample_weight trực tiếp trong fit()
            if name == "XGBoost":
                clf.fit(
                    X_train, y_train,
                    sample_weight=sample_weights,
                    eval_set=[(X_val, y_val)],
                    verbose=False,
                )
            else:
                clf.fit(X_train, y_train)

            val_proba = clf.predict_proba(X_val)[:, 1]
            val_pred  = (val_proba >= 0.5).astype(int)

            f1_w  = f1_score(y_val, val_pred, average="weighted", zero_division=0)
            f1_s  = f1_score(y_val, val_pred, pos_label=0, zero_division=0)
            f1_p  = f1_score(y_val, val_pred, pos_label=1, zero_division=0)
            auc   = roc_auc_score(y_val, val_proba)
            n_safe_pred  = (val_pred == 0).sum()
            n_phish_pred = (val_pred == 1).sum()
            bias = n_phish_pred / max(len(val_pred), 1)

            print(f"  F1-weighted={f1_w:.4f} | F1-safe={f1_s:.4f} | F1-phish={f1_p:.4f} | AUC={auc:.4f}")
            print(f"  Pred: Safe={n_safe_pred:,} ({n_safe_pred/len(val_pred)*100:.0f}%) | Phishing={n_phish_pred:,} ({n_phish_pred/len(val_pred)*100:.0f}%)")
            print(f"  Time: {time.time()-t0:.1f}s")
            if bias > 0.85:
                print(f"   VẪN BIAS: {bias*100:.0f}% đoán Phishing!")

            results[name] = {
                "clf": clf, "f1_w": f1_w, "f1_s": f1_s, "f1_p": f1_p,
                "auc": auc, "bias": bias, "proba": val_proba,
            }
            report_lines.append(f"{name}: F1w={f1_w:.4f} AUC={auc:.4f} bias={bias:.2f}")
        except Exception as e:
            print(f"   Lỗi: {e}")

    if not results:
        raise RuntimeError("Không train được model nào!")

    print("\n[6] Chọn best model...")

    def score_fn(r):
        bias_penalty  = max(0, r["bias"] - 0.80) * 10
        balance_score = min(r["f1_s"], r["f1_p"])
        return r["f1_w"] * 0.5 + balance_score * 0.5 - bias_penalty

    best_name = max(results, key=lambda k: score_fn(results[k]))
    best_r    = results[best_name]
    best_clf  = best_r["clf"]
    print(f"   Best: {best_name}")
    print(f"    F1-weighted={best_r['f1_w']:.4f} | AUC={best_r['auc']:.4f}")

    print("\n[7] Calibrate threshold trên validation set...")
    val_proba = best_r["proba"]

    print("  Phân phối P(Phishing):")
    for p in [10, 25, 50, 75, 90, 95]:
        print(f"    P{p}: {np.percentile(val_proba, p):.4f}")

    best_f1w, best_t_w = 0, 0.5
    for t in np.arange(0.05, 0.95, 0.005):
        preds = (val_proba >= t).astype(int)
        if preds.sum() == 0 or preds.sum() == len(preds):
            continue
        f1 = f1_score(y_val, preds, average="weighted", zero_division=0)
        if f1 > best_f1w:
            best_f1w, best_t_w = f1, t

    best_f1s, best_t_s = 0, 0.5
    for t in np.arange(0.05, 0.95, 0.005):
        preds = (val_proba >= t).astype(int)
        if preds.sum() == 0 or preds.sum() == len(preds):
            continue
        f1 = f1_score(y_val, preds, pos_label=0, zero_division=0)
        if f1 > best_f1s:
            best_f1s, best_t_s = f1, t

    prec, rec, threshs = precision_recall_curve(y_val, val_proba)
    j = prec[:-1] + rec[:-1] - 1
    best_t_j = float(threshs[np.argmax(j)]) if len(threshs) else 0.5

    print(f"\n  F1-weighted threshold: {best_t_w:.3f} (F1={best_f1w:.4f})")
    print(f"  F1-safe threshold:     {best_t_s:.3f} (F1={best_f1s:.4f})")
    print(f"  Youden's J threshold:  {best_t_j:.3f}")

    safe_ratio = counts.get(0, 0) / total
    if safe_ratio < 0.40:
        threshold = round(float(best_t_w * 0.3 + best_t_s * 0.7), 3)
        method = "F1-hybrid-safe-bias"
    else:
        threshold = round(float(best_t_w), 3)
        method = "F1-weighted"

    print(f"\n   Threshold chọn ({method}): {threshold:.3f}")

    print("\n[8] Final evaluation (threshold={:.3f})...".format(threshold))
    final_pred = (val_proba >= threshold).astype(int)
    print(f"\n{classification_report(y_val, final_pred, target_names=['Safe','Phishing'], zero_division=0)}")

    cm = confusion_matrix(y_val, final_pred)
    safe_total  = cm[0].sum()
    phish_total = cm[1].sum()
    print(f"  Confusion matrix:")
    print(f"             Pred Safe  Pred Phish")
    print(f"  Real Safe   {cm[0,0]:>8,}  {cm[0,1]:>10,}  (FP rate: {cm[0,1]/max(safe_total,1)*100:.1f}%)")
    print(f"  Real Phish  {cm[1,0]:>8,}  {cm[1,1]:>10,}  (FN rate: {cm[1,0]/max(phish_total,1)*100:.1f}%)")

    fp_rate = cm[0,1] / max(safe_total, 1)
    fn_rate = cm[1,0] / max(phish_total, 1)
    if fp_rate > 0.15:
        print(f"   FP rate={fp_rate*100:.1f}% cao!")
    if fn_rate > 0.15:
        print(f"   FN rate={fn_rate*100:.1f}% cao!")

    print("\n[9] Cross-validation 5-fold (XGBoost)...")
    cv_clf = XGBClassifier(
        n_estimators=200,
        learning_rate=0.05,
        max_depth=6,
        scale_pos_weight=spw,
        use_label_encoder=False,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
        tree_method="hist",
        verbosity=0,
    )
    cv_scores = cross_val_score(
        cv_clf, X, y,
        cv=StratifiedKFold(n_splits=5, shuffle=True, random_state=42),
        scoring="f1_weighted", n_jobs=-1
    )
    print(f"  CV F1-weighted: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")
    print(f"  Scores: {[f'{s:.4f}' for s in cv_scores]}")
    report_lines.append(f"CV F1: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    print("\n[10] Feature importance...")
    if hasattr(best_clf, "feature_importances_"):
        importances = best_clf.feature_importances_
    elif hasattr(best_clf, "named_steps"):
        clf_step = best_clf.named_steps.get("clf")
        importances = np.abs(clf_step.coef_[0]) if hasattr(clf_step, "coef_") else None
    else:
        importances = None

    if importances is not None:
        sorted_feats = sorted(zip(available, importances), key=lambda x: -x[1])
        for feat, imp in sorted_feats:
            bar = "█" * int(imp * 300)
            print(f"  {feat:35s}: {imp:.4f} {bar}")

    print("\n[11] Lưu model...")

    with open(MODEL_DIR / "best_model.pkl", "wb") as f:
        pickle.dump(best_clf, f)
    print(f"   best_model.pkl ({best_name})")

    with open(MODEL_DIR / "feature_names.json", "w", encoding="utf-8") as f:
        json.dump(available, f, ensure_ascii=False, indent=2)
    print(f"   feature_names.json ({len(available)} features)")

    thresh_data = {
        "threshold": threshold,
        "method": method,
        "model": best_name,
        "dataset_version": dataset_version,
        "n_features": len(available),
        "feature_names": available,
        "val_f1_weighted": round(float(best_f1w), 4),
        "val_auc": round(float(best_r["auc"]), 4),
        "val_fp_rate": round(float(fp_rate), 4),
        "val_fn_rate": round(float(fn_rate), 4),
        "cv_f1_mean": round(float(cv_scores.mean()), 4),
        "cv_f1_std": round(float(cv_scores.std()), 4),
        "class_distribution": {
            "safe": int(counts.get(0, 0)),
            "phishing": int(counts.get(1, 0)),
        },
        "note": "v7-xgb — XGBoost edition: scale_pos_weight, threshold calibrated",
    }
    with open(MODEL_DIR / "threshold.json", "w") as f:
        json.dump(thresh_data, f, indent=2)
    print(f"   threshold.json (threshold={threshold:.3f})")

    report_path = MODEL_DIR / "training_report_v7.txt"
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("Training Report v7 (XGBoost Edition)\n" + "=" * 60 + "\n")
        f.write("\n".join(report_lines))
        f.write(f"\n\nBest model: {best_name}\n")
        f.write(f"Threshold: {threshold:.3f} ({method})\n")
        f.write(f"Val F1-weighted: {best_f1w:.4f}\n")
        f.write(f"Val AUC: {best_r['auc']:.4f}\n")
        f.write(f"Val FP rate: {fp_rate*100:.1f}%\n")
        f.write(f"Val FN rate: {fn_rate*100:.1f}%\n")
    print(f"   training_report_v7.txt")

    print("\n" + "═" * 60)
    print("TRAIN HOÀN TẤT!")
    print(f"  Model:     {best_name}")
    print(f"  Features:  {len(available)}")
    print(f"  Threshold: {threshold:.3f} ({method})")
    print(f"  Val F1:    {best_f1w:.4f}  AUC: {best_r['auc']:.4f}")
    print(f"  FP rate:   {fp_rate*100:.1f}%  FN rate: {fn_rate*100:.1f}%")
    print(f"\nChạy tiếp: python api_server_v7.py")
    print("═" * 60)

if __name__ == "__main__":
    main()