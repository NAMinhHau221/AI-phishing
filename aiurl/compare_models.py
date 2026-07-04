import os, sys, json, argparse, warnings, time
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.metrics import (
    roc_auc_score, f1_score, recall_score,
    precision_score, accuracy_score, confusion_matrix,
)
from sklearn.preprocessing import StandardScaler
from sklearn.neural_network import MLPClassifier
from sklearn.ensemble import RandomForestClassifier
import xgboost as xgb

URL_FEATURES = [
    "tld_risk", "is_free_platform", "has_ip_in_url", "has_at_in_url",
    "subdomain_depth", "path_depth", "has_port", "url_length",
    "fp_subdomain_brand", "fp_subdomain_susp", "fp_subdomain_len",
    "fp_path_brand", "fp_has_login_form", "fp_has_password", "fp_brand_in_content",
    "url_has_random_subdomain", "url_hyphen_count", "url_digit_ratio",
]
HTTP_FEATURES    = ["has_server_header"]
HTML_FEATURES    = ["has_title", "title_length", "has_charset", "has_meta_description",
                    "meta_description_length", "meta_count", "form_count", "has_login_form",
                    "has_password_field", "has_input_fields", "hidden_elements_count",
                    "iframe_count", "domain_mismatch_score", "favicon_domain_mismatch"]
RATIO_FEATURES   = ["external_link_ratio", "external_resource_ratio", "visible_text_ratio"]
CONTENT_FEATURES = ["suspicious_keywords_in_content", "financial_keywords_count",
                    "urgency_keywords_count", "brand_impersonation_score", "js_entropy"]
WHOIS_FEATURES   = ["domain_age_days", "whois_privacy_protected", "whois_registrar_cheap",
                    "whois_expiry_short", "whois_country_risk"]
ENGINEERED_FEATURES = [
    "url_length_log", "title_length_log", "js_length_log",
    "is_very_new_domain", "is_new_domain", "is_young_domain",
    "domain_age_unknown", "domain_age_risk_score",
    "login_no_ssl", "form_without_ssl", "login_hidden_combo",
    "zero_links_but_form", "high_ext_resource",
    "ssl_mismatch_risk", "fp_risk_score", "registration_risk_score",
    "has_any_keyword", "keyword_density", "js_large_legit_signal",
]

DROPPED = {
    "has_ssl", "has_redirect", "redirect_count", "cross_domain_redirect",
    "security_headers_count", "response_time",
    "link_count", "img_count", "script_count",
    "text_length", "content_length", "js_length", "meta_count",
    "url", "final_url", "label", "is_pro", "status_code",
    "crawl_error", "fetch_error", "supplement_error",
    "domain_age_days", "url_length", "title_length",
    "hidden_elements_count", "iframe_count", "login_hidden_combo",
    "domain_mismatch_score", "form_count", "has_password_field",
    "brand_impersonation_score", "financial_keywords_count",
    # auto-remove nếu bị leakage check
    "meta_description_length",
}

# FEATURE ENGINEERING — giữ nguyên logic từ train_v4.py

def build_features(df: pd.DataFrame) -> pd.DataFrame:
    d = df.copy()
    for col in d.select_dtypes(include="object").columns:
        if col in ("url", "final_url", "crawl_error", "fetch_error", "supplement_error"):
            continue
        d[col] = pd.to_numeric(d[col], errors="coerce")
    d = d.fillna(0)

    if "has_title" in d.columns and d["has_title"].max() > 1:
        d["title_length"] = d["has_title"].where(d["title_length"].fillna(0) == 0, d["title_length"])
        d["has_title"]    = (d["has_title"] > 0).astype(int)
    if "has_meta_description" in d.columns and d["has_meta_description"].max() > 1:
        d["meta_description_length"] = d["has_meta_description"].where(
            d["meta_description_length"].fillna(0) == 0, d["meta_description_length"])
        d["has_meta_description"] = (d["has_meta_description"] > 0).astype(int)

    if "has_ssl" in d.columns:
        d["has_ssl"] = pd.to_numeric(
            d["has_ssl"].map({"True": 1, "False": 0, True: 1, False: 0}).fillna(d["has_ssl"]),
            errors="coerce").fillna(0).astype(int)
    ssl = d.get("has_ssl", pd.Series(0, index=d.index))

    d["url_length_log"]   = np.log1p(d.get("url_length",   pd.Series(50, index=d.index)).clip(0))
    d["title_length_log"] = np.log1p(d.get("title_length", pd.Series(0,  index=d.index)).clip(0))
    d["js_length_log"]    = np.log1p(d.get("js_length",    pd.Series(0,  index=d.index)).clip(0))

    age_raw = pd.to_numeric(d.get("domain_age_days", pd.Series(-1, index=d.index)), errors="coerce").fillna(-1)
    d["domain_age_unknown"] = (age_raw == -1).astype(int)
    d["is_very_new_domain"] = ((age_raw >= 0)  & (age_raw <  30)).astype(int)
    d["is_new_domain"]      = ((age_raw >= 30) & (age_raw <  90)).astype(int)
    d["is_young_domain"]    = ((age_raw >= 90) & (age_raw < 365)).astype(int)
    d["domain_age_risk_score"] = (
        d["is_very_new_domain"] * 4.0 + d["is_new_domain"] * 2.5 +
        d["is_young_domain"]    * 1.0 + d["domain_age_unknown"] * 0.5
    ).clip(upper=4.0)

    reg = pd.Series(0.0, index=d.index)
    reg += (d["domain_age_risk_score"] >= 2.0).astype(float)
    reg += d.get("whois_privacy_protected", pd.Series(0, index=d.index)).clip(0, 1)
    reg += d.get("whois_registrar_cheap",   pd.Series(0, index=d.index)).clip(0, 1)
    reg += d.get("whois_expiry_short",      pd.Series(0, index=d.index)).clip(0, 1)
    reg += d.get("whois_country_risk",      pd.Series(0, index=d.index)).clip(0, 1)
    d["registration_risk_score"] = reg.clip(upper=5.0)

    lf  = d.get("has_login_form",        pd.Series(0, index=d.index))
    fc  = d.get("form_count",            pd.Series(0, index=d.index))
    he  = d.get("hidden_elements_count", pd.Series(0, index=d.index))
    llc = d.get("link_count",            pd.Series(1, index=d.index))
    tld = d.get("tld_risk",              pd.Series(0, index=d.index))
    fp  = d.get("is_free_platform",      pd.Series(0, index=d.index))

    d["login_no_ssl"]        = (lf * (1 - ssl)).clip(0, 1)
    d["form_without_ssl"]    = ((fc > 0) & (ssl == 0)).astype(int)
    d["login_hidden_combo"]  = ((lf > 0) & (he > 2)).astype(int)
    d["zero_links_but_form"] = ((llc < 3) & (fc > 0)).astype(int)
    d["high_ext_resource"]   = (d.get("external_resource_ratio", pd.Series(0, index=d.index)) > 0.6).astype(int)

    no_ssl = (ssl == 0).astype(int)
    d["ssl_mismatch_risk"] = (
        no_ssl * (tld.clip(0,1) + fp.clip(0,1) + (fc > 0).astype(int) +
                  d.get("has_ip_in_url", pd.Series(0, index=d.index)).clip(0,1))
    ).clip(upper=4.0)

    fp_sub_brand  = d.get("fp_subdomain_brand",  pd.Series(0, index=d.index))
    fp_sub_susp   = d.get("fp_subdomain_susp",   pd.Series(0, index=d.index))
    fp_sub_len    = d.get("fp_subdomain_len",     pd.Series(0, index=d.index))
    fp_path_brand = d.get("fp_path_brand",        pd.Series(0, index=d.index))
    fp_login      = d.get("fp_has_login_form",    pd.Series(0, index=d.index))
    fp_password   = d.get("fp_has_password",      pd.Series(0, index=d.index))
    fp_brand_c    = d.get("fp_brand_in_content",  pd.Series(0, index=d.index))
    d["fp_risk_score"] = (
        fp_sub_brand.clip(0,1) * 2.0 + fp_path_brand.clip(0,1) * 1.5 +
        fp_login.clip(0,1) * 1.5     + fp_password.clip(0,1) * 1.5 +
        fp_sub_susp.clip(0,1) * 1.0  + fp_brand_c.clip(0,1) * 1.0 +
        (fp_sub_len > 15).astype(int) * 0.5
    ).clip(upper=5.0)

    skw = d.get("suspicious_keywords_in_content", pd.Series(0, index=d.index))
    fkw = d.get("financial_keywords_count",        pd.Series(0, index=d.index))
    ukw = d.get("urgency_keywords_count",          pd.Series(0, index=d.index))
    d["has_any_keyword"] = ((skw + fkw + ukw) > 0).astype(int)
    text_len = d.get("text_length", pd.Series(1, index=d.index)).clip(lower=1)
    d["keyword_density"] = ((skw + fkw + ukw) / np.log1p(text_len)).clip(upper=10.0)

    js_raw = d.get("js_length", pd.Series(0, index=d.index))
    d["js_large_legit_signal"] = (js_raw > 30_000).astype(int)

    return d.fillna(0)

def get_feature_columns(df: pd.DataFrame):
    all_wanted = (URL_FEATURES + HTTP_FEATURES + HTML_FEATURES +
                  RATIO_FEATURES + CONTENT_FEATURES + WHOIS_FEATURES + ENGINEERED_FEATURES)
    seen, result = set(), []
    for f in all_wanted:
        if f in df.columns and f not in DROPPED and f not in seen:
            seen.add(f)
            result.append(f)
    return result

# DATA LOADING

def load_data(path: str) -> pd.DataFrame:
    print(f"\n[DATA] Loading: {path}")
    df = pd.read_csv(path, low_memory=False)
    print(f"  Raw shape: {df.shape}")

    for col in df.select_dtypes(include="object").columns:
        if col in ("url", "final_url", "crawl_error", "fetch_error", "supplement_error"):
            continue
        df[col] = pd.to_numeric(df[col], errors="coerce")

    if "status_code" in df.columns:
        df = df[df["status_code"] == 200].copy()
    if "is_html" in df.columns:
        df = df[df["is_html"] == 1].copy()
    if "text_length" in df.columns:
        df["text_length"] = pd.to_numeric(df["text_length"], errors="coerce").fillna(0)
        df = df[df["text_length"] >= 100].copy()

    df = df.fillna(0).sample(frac=1, random_state=42).reset_index(drop=True)
    n0 = (df["label"] == 0).sum()
    n1 = (df["label"] == 1).sum()
    print(f"  legit={n0:,}  phishing={n1:,}")
    print(f"  Final shape: {df.shape}")
    return df

# SAMPLE WEIGHTS — giữ nguyên từ train_v4.py

def compute_sample_weights(df: pd.DataFrame, X: pd.DataFrame, recall_w: float = 1.2) -> np.ndarray:
    w = np.ones(len(df))
    # Phishing weight
    is_ph = df["label"].values == 1
    w[is_ph] *= recall_w
    # FP phishing weight × 3.0
    if "fp_risk_score" in X.columns:
        fp_mask = (df["label"].values == 1) & (X["fp_risk_score"].values > 0)
        w[fp_mask] *= 3.0
        n_fp = fp_mask.sum()
        if n_fp > 0:
            print(f"  [WEIGHTS] FP phishing (×3.0): {n_fp:,}")
    # Brand phishing weight × 2.0
    brand_cols = ["fp_subdomain_brand", "fp_path_brand", "fp_brand_in_content"]
    for bc in brand_cols:
        if bc in X.columns:
            bm = (df["label"].values == 1) & (X[bc].values > 0)
            w[bm] *= 2.0
    return w

# FIND OPTIMAL THRESHOLD

def find_threshold(y_true, y_prob, recall_w: float = 1.2):
    best_t, best_score = 0.5, -1
    for t in np.arange(0.30, 0.75, 0.01):
        y_pred = (y_prob >= t).astype(int)
        if y_pred.sum() == 0 or (1 - y_pred).sum() == 0:
            continue
        rec = recall_score(y_true, y_pred, zero_division=0)
        prec = precision_score(y_true, y_pred, zero_division=0)
        score = recall_w * rec + prec
        if score > best_score:
            best_score = score
            best_t = t
    return round(best_t, 2)

# METRICS HELPER

def compute_metrics(y_true, y_prob, threshold):
    y_pred = (y_prob >= threshold).astype(int)
    auc  = roc_auc_score(y_true, y_prob)
    acc  = accuracy_score(y_true, y_pred)
    f1   = f1_score(y_true, y_pred, zero_division=0)
    rec  = recall_score(y_true, y_pred, zero_division=0)
    prec = precision_score(y_true, y_pred, zero_division=0)
    cm   = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr  = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr  = fn / (fn + tp) if (fn + tp) > 0 else 0
    return {"auc": auc, "acc": acc, "f1": f1, "rec": rec, "prec": prec,
            "fpr": fpr, "fnr": fnr, "tp": int(tp), "fp": int(fp),
            "tn": int(tn), "fn": int(fn)}

# MODEL BUILDERS

def build_rf(n0, n1):
    ratio = n0 / n1 if n1 > 0 else 1.0
    return RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_leaf=5,
        max_features="sqrt",
        class_weight={0: 1.0, 1: ratio},
        random_state=42,
        n_jobs=-1,
    )

def build_xgb(n0, n1):
    scale_pos = n0 / n1 if n1 > 0 else 1.0
    return xgb.XGBClassifier(
        n_estimators=300,
        learning_rate=0.05,
        max_depth=6,
        min_child_weight=8,
        subsample=0.8,
        colsample_bytree=0.8,
        scale_pos_weight=scale_pos,
        reg_alpha=0.1,
        reg_lambda=1.5,
        gamma=0.1,
        eval_metric="logloss",
        use_label_encoder=False,
        random_state=42,
        verbosity=0,
    )

def build_mlp():
    return MLPClassifier(
        hidden_layer_sizes=(256, 128, 64),
        activation="relu",
        solver="adam",
        alpha=0.001,
        batch_size=256,
        learning_rate_init=0.001,
        max_iter=200,
        early_stopping=True,
        validation_fraction=0.1,
        n_iter_no_change=15,
        random_state=42,
    )

# CROSS-VALIDATION

def cross_validate_model(name, model_fn, X, y, sample_weights, scaler_needed=False, recall_w=1.2):
    """
    5-fold CV cho một mô hình.
    model_fn: callable()  new model instance
    scaler_needed: True cho MLP
    """
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=7)
    aucs, f1s, accs, recs, precs, fprs, fnrs, thresholds = [], [], [], [], [], [], [], []

    for fi, (tr, te) in enumerate(cv.split(X, y)):
        X_tr, X_te = X.iloc[tr], X.iloc[te]
        y_tr, y_te = y.iloc[tr], y.iloc[te]
        w_tr = sample_weights[tr] if sample_weights is not None else None

        if scaler_needed:
            sc = StandardScaler()
            X_tr = pd.DataFrame(sc.fit_transform(X_tr), columns=X_tr.columns)
            X_te = pd.DataFrame(sc.transform(X_te),    columns=X_te.columns)

        mdl = model_fn()
        if w_tr is not None and not scaler_needed:
            mdl.fit(X_tr, y_tr, sample_weight=w_tr)
        elif w_tr is not None and scaler_needed:
            mdl.fit(X_tr, y_tr, sample_weight=w_tr)
        else:
            mdl.fit(X_tr, y_tr)

        prob = mdl.predict_proba(X_te)[:, 1]
        t    = find_threshold(y_te, prob, recall_w)
        m    = compute_metrics(y_te, prob, t)

        aucs.append(m["auc"]); f1s.append(m["f1"]); accs.append(m["acc"])
        recs.append(m["rec"]); precs.append(m["prec"])
        fprs.append(m["fpr"]); fnrs.append(m["fnr"]); thresholds.append(t)

        print(f"    Fold {fi+1}: AUC={m['auc']:.4f}  F1={m['f1']:.4f}  "
              f"Rec={m['rec']:.4f}  FPR={m['fpr']*100:.1f}%  FNR={m['fnr']*100:.1f}%")

    best_t = float(np.median(thresholds))
    return {
        "cv_auc":  float(np.mean(aucs)),
        "cv_auc_std": float(np.std(aucs)),
        "cv_f1":   float(np.mean(f1s)),
        "cv_acc":  float(np.mean(accs)),
        "cv_rec":  float(np.mean(recs)),
        "cv_prec": float(np.mean(precs)),
        "cv_fpr":  float(np.mean(fprs)),
        "cv_fnr":  float(np.mean(fnrs)),
        "threshold": best_t,
    }

# TRAIN FINAL + HOLDOUT EVAL

def train_and_eval_holdout(name, model_fn, X_dev, y_dev, X_hold, y_hold,
                            sw_dev, threshold, scaler_needed=False):
    if scaler_needed:
        sc = StandardScaler()
        X_dev_s  = pd.DataFrame(sc.fit_transform(X_dev),  columns=X_dev.columns)
        X_hold_s = pd.DataFrame(sc.transform(X_hold),     columns=X_hold.columns)
    else:
        X_dev_s, X_hold_s = X_dev, X_hold

    mdl = model_fn()
    if sw_dev is not None:
        mdl.fit(X_dev_s, y_dev, sample_weight=sw_dev)
    else:
        mdl.fit(X_dev_s, y_dev)

    prob = mdl.predict_proba(X_hold_s)[:, 1]
    m    = compute_metrics(y_hold, prob, threshold)
    return m, mdl, (sc if scaler_needed else None)

# PRINT RESULTS TABLE

def print_results(results: dict):
    SEP = "═" * 100
    sep = "─" * 100

    print(f"\n\n{SEP}")
    print("  BẢNG SO SÁNH 4 MÔ HÌNH — URL PHISHING DETECTION")
    print(f"  Tập dữ liệu: web_features_clean_fixed.csv | Holdout: 20% | CV: 5-fold")
    print(SEP)

    names = list(results.keys())
    W = 18  # column width

    # Header
    print(f"\n{'Chỉ số':<28}", end="")
    for n in names:
        print(f"{n:>{W}}", end="")
    print()
    print(sep)

    metrics = [
        ("CV AUC (mean ± std)",  "cv_auc",  "cv_auc_std", True),
        ("CV F1-Score",          "cv_f1",   None, False),
        ("CV Accuracy",          "cv_acc",  None, False),
        ("CV Recall",            "cv_rec",  None, False),
        ("CV Precision",         "cv_prec", None, False),
        ("CV FPR",               "cv_fpr",  None, False),
        ("CV FNR",               "cv_fnr",  None, False),
    ]

    print("\n  [5-fold Cross-Validation]")
    for label, key, std_key, show_std in metrics:
        print(f"  {label:<26}", end="")
        for n in names:
            r = results[n]
            v = r.get(key, 0)
            if key in ("cv_fpr", "cv_fnr"):
                val = f"{v*100:.2f}%"
            elif show_std and std_key:
                val = f"{v:.4f}±{r.get(std_key,0):.4f}"
            else:
                val = f"{v:.4f}"
            print(f"{val:>{W}}", end="")
        print()

    print(f"\n{sep}")
    print("\n  [Holdout Set (20% unseen)]")
    holdout_metrics = [
        ("AUC-ROC",   "auc"),
        ("Accuracy",  "acc"),
        ("F1-Score",  "f1"),
        ("Recall",    "rec"),
        ("Precision", "prec"),
        ("FPR",       "fpr"),
        ("FNR",       "fnr"),
        ("Threshold", "threshold"),
    ]
    for label, key in holdout_metrics:
        print(f"  {label:<26}", end="")
        for n in names:
            r = results[n]
            v = r.get(key, 0)
            if key in ("fpr", "fnr"):
                val = f"{v*100:.2f}%"
            elif key == "threshold":
                val = f"{v:.2f}"
            else:
                val = f"{v:.4f}"
            print(f"{val:>{W}}", end="")
        print()

    print(f"\n{sep}")
    print("\n  [Confusion Matrix — Holdout]")
    cm_labels = [("TP (phishing đúng)", "tp"), ("FP (legit bị chặn)", "fp"),
                 ("TN (legit đúng)",    "tn"), ("FN (phishing lọt)",  "fn")]
    for label, key in cm_labels:
        print(f"  {label:<26}", end="")
        for n in names:
            val = str(results[n].get(key, 0))
            print(f"{val:>{W}}", end="")
        print()

    print(f"\n{sep}")
    print("\n  [Gap CV – Holdout AUC]")
    print(f"  {'Gap':<26}", end="")
    for n in names:
        r = results[n]
        gap = abs(r.get("cv_auc", 0) - r.get("auc", 0))
        val = f"{gap:.4f}"
        print(f"{val:>{W}}", end="")
    print()

    print(f"\n{SEP}")
    print("  COPY ĐOẠN NÀY VÀO CHAT ĐỂ VIẾT BÁO CÁO:")
    print(SEP)
    for n, r in results.items():
        gap = abs(r.get("cv_auc", 0) - r.get("auc", 0))
        print(f"""
[{n}]
  CV  AUC={r['cv_auc']:.4f}±{r['cv_auc_std']:.4f}  F1={r['cv_f1']:.4f}  Acc={r['cv_acc']:.4f}
      Rec={r['cv_rec']:.4f}  Prec={r['cv_prec']:.4f}  FPR={r['cv_fpr']*100:.2f}%  FNR={r['cv_fnr']*100:.2f}%
  Holdout AUC={r['auc']:.4f}  Acc={r['acc']:.4f}  F1={r['f1']:.4f}
          Rec={r['rec']:.4f}  Prec={r['prec']:.4f}  FPR={r['fpr']*100:.2f}%  FNR={r['fnr']*100:.2f}%
          TP={r['tp']}  FP={r['fp']}  TN={r['tn']}  FN={r['fn']}
          Threshold={r['threshold']:.2f}  |  Gap CV-Holdout={gap:.4f}""")
    print(f"\n{SEP}\n")

# MAIN

def main():
    parser = argparse.ArgumentParser(description="So sánh 4 mô hình URL phishing")
    parser.add_argument("--input",        default="web_features_clean_fixed.csv")
    parser.add_argument("--recall-weight", type=float, default=1.2,
                        help="Trọng số recall trong tìm threshold (default: 1.2)")
    parser.add_argument("--ens-xgb-w",    type=float, default=0.65,
                        help="Trọng số XGBoost trong ensemble (default: 0.65)")
    args = parser.parse_args()

    recall_w = args.recall_weight
    ens_xgb_w = args.ens_xgb_w
    ens_mlp_w = 1.0 - ens_xgb_w

    # ── Load & prepare ────────────────────────────────────────────────────────
    df_raw = load_data(args.input)
    df     = build_features(df_raw)
    feat_cols = get_feature_columns(df)
    print(f"\n[FEATURES] {len(feat_cols)} features: {feat_cols[:10]}...")

    X = df[feat_cols].copy()
    y = df["label"].copy()

    # Sample weights
    sw = compute_sample_weights(df, X, recall_w)

    # Train/holdout split
    X_dev, X_hold, y_dev, y_hold, sw_dev, _ = train_test_split(
        X, y, sw, test_size=0.20, stratify=y, random_state=42
    )
    print(f"\n[SPLIT] Dev={len(X_dev):,}  Holdout={len(X_hold):,}")

    n0 = (y_dev == 0).sum()
    n1 = (y_dev == 1).sum()

    results = {}   # name  merged CV + holdout metrics

    # 1. RANDOM FOREST

    print("\n" + "─"*60)
    print("  [1/4] RANDOM FOREST")
    print("─"*60)
    t0 = time.time()
    rf_fn = lambda: build_rf(n0, n1)
    cv_rf = cross_validate_model("Random Forest", rf_fn, X_dev, y_dev,
                                  sw_dev, scaler_needed=False, recall_w=recall_w)
    hold_rf, _, _ = train_and_eval_holdout(
        "Random Forest", rf_fn, X_dev, y_dev, X_hold, y_hold,
        sw_dev, cv_rf["threshold"], scaler_needed=False)
    results["Random Forest"] = {**cv_rf, **hold_rf}
    print(f"  t={time.time()-t0:.1f}s")

    # 2. XGBOOST

    print("\n" + "─"*60)
    print("  [2/4] XGBOOST")
    print("─"*60)
    t0 = time.time()
    xgb_fn = lambda: build_xgb(n0, n1)
    cv_xgb = cross_validate_model("XGBoost", xgb_fn, X_dev, y_dev,
                                   sw_dev, scaler_needed=False, recall_w=recall_w)
    hold_xgb, xgb_final, _ = train_and_eval_holdout(
        "XGBoost", xgb_fn, X_dev, y_dev, X_hold, y_hold,
        sw_dev, cv_xgb["threshold"], scaler_needed=False)
    results["XGBoost"] = {**cv_xgb, **hold_xgb}
    print(f"  t={time.time()-t0:.1f}s")

    # 3. MLP

    print("\n" + "─"*60)
    print("  [3/4] MLP (Deep Learning)")
    print("─"*60)
    t0 = time.time()
    mlp_fn = lambda: build_mlp()
    cv_mlp = cross_validate_model("MLP", mlp_fn, X_dev, y_dev,
                                   sw_dev, scaler_needed=True, recall_w=recall_w)
    hold_mlp, mlp_final, sc_final = train_and_eval_holdout(
        "MLP", mlp_fn, X_dev, y_dev, X_hold, y_hold,
        sw_dev, cv_mlp["threshold"], scaler_needed=True)
    results["MLP"] = {**cv_mlp, **hold_mlp}
    print(f"  t={time.time()-t0:.1f}s")

    # 4. ENSEMBLE (XGBoost + MLP)

    print("\n" + "─"*60)
    print(f"  [4/4] ENSEMBLE ({ens_xgb_w:.0%} XGBoost + {ens_mlp_w:.0%} MLP)")
    print("─"*60)
    t0 = time.time()

    # CV ensemble: train both on each fold, combine
    cv_ens_aucs, cv_ens_f1s, cv_ens_accs  = [], [], []
    cv_ens_recs, cv_ens_precs = [], []
    cv_ens_fprs, cv_ens_fnrs, cv_ens_ts   = [], [], []
    cv5 = StratifiedKFold(n_splits=5, shuffle=True, random_state=7)

    for fi, (tr, te) in enumerate(cv5.split(X_dev, y_dev)):
        Xtr, Xte = X_dev.iloc[tr], X_dev.iloc[te]
        ytr, yte = y_dev.iloc[tr], y_dev.iloc[te]
        wtr = sw_dev[tr]

        # XGBoost fold
        _xgb = build_xgb(n0, n1); _xgb.fit(Xtr, ytr, sample_weight=wtr)
        xp = _xgb.predict_proba(Xte)[:, 1]

        # MLP fold
        sc_f = StandardScaler()
        Xtr_s = pd.DataFrame(sc_f.fit_transform(Xtr), columns=Xtr.columns)
        Xte_s = pd.DataFrame(sc_f.transform(Xte),    columns=Xte.columns)
        _mlp = build_mlp(); _mlp.fit(Xtr_s, ytr, sample_weight=wtr)
        mp = _mlp.predict_proba(Xte_s)[:, 1]

        ep = ens_xgb_w * xp + ens_mlp_w * mp
        t  = find_threshold(yte, ep, recall_w)
        m  = compute_metrics(yte, ep, t)

        cv_ens_aucs.append(m["auc"]); cv_ens_f1s.append(m["f1"]); cv_ens_accs.append(m["acc"])
        cv_ens_recs.append(m["rec"]); cv_ens_precs.append(m["prec"])
        cv_ens_fprs.append(m["fpr"]); cv_ens_fnrs.append(m["fnr"]); cv_ens_ts.append(t)
        print(f"    Fold {fi+1}: AUC={m['auc']:.4f}  F1={m['f1']:.4f}  "
              f"Rec={m['rec']:.4f}  FPR={m['fpr']*100:.1f}%  FNR={m['fnr']*100:.1f}%")

    ens_t = float(np.median(cv_ens_ts))
    cv_ens = {
        "cv_auc": float(np.mean(cv_ens_aucs)),
        "cv_auc_std": float(np.std(cv_ens_aucs)),
        "cv_f1":  float(np.mean(cv_ens_f1s)),
        "cv_acc": float(np.mean(cv_ens_accs)),
        "cv_rec": float(np.mean(cv_ens_recs)),
        "cv_prec":float(np.mean(cv_ens_precs)),
        "cv_fpr": float(np.mean(cv_ens_fprs)),
        "cv_fnr": float(np.mean(cv_ens_fnrs)),
        "threshold": ens_t,
    }

    # Holdout ensemble — dùng xgb_final và mlp_final đã train trên toàn dev
    xp_hold = xgb_final.predict_proba(X_hold)[:, 1]
    X_hold_s = pd.DataFrame(sc_final.transform(X_hold), columns=X_hold.columns)
    mp_hold  = mlp_final.predict_proba(X_hold_s)[:, 1]
    ep_hold  = ens_xgb_w * xp_hold + ens_mlp_w * mp_hold
    hold_ens = compute_metrics(y_hold, ep_hold, ens_t)

    results["Ensemble (XGB+MLP)"] = {**cv_ens, **hold_ens}
    print(f"  t={time.time()-t0:.1f}s")

    # ── Print final table ────────────────────────────────────────────────────
    print_results(results)

    # Save JSON
    out_file = "comparison_results.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"[SAVE] Kết quả lưu vào: {out_file}\n")

if __name__ == "__main__":
    main()