import json, os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.gridspec import GridSpec

# ── Cấu hình chung ─────────────────────────────────────────────────────────
os.makedirs("figures", exist_ok=True)
plt.rcParams.update({
    "font.family":     "DejaVu Sans",
    "font.size":       11,
    "axes.titlesize":  13,
    "axes.titleweight":"bold",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "figure.dpi":      150,
})

MODELS   = ["Random Forest", "XGBoost", "MLP", "Ensemble\n(XGB+MLP)"]
COLORS   = ["#4C72B0", "#DD8452", "#55A868", "#C44E52"]
COLORS_A = [c + "CC" for c in COLORS]   # alpha version

# Số liệu thực tế từ comparison_results.json 
DATA = {
    "Random Forest":     dict(auc=0.9398, acc=0.8722, f1=0.8683, rec=0.8421,
                              prec=0.8961, fpr=0.0976, fnr=0.1579,
                              tp=2389, fp=277, tn=2561, fn=448,
                              threshold=0.46,
                              cv_auc=0.9396, cv_auc_std=0.0033,
                              cv_f1=0.8671, cv_rec=0.8515, cv_fpr=0.1127),
    "XGBoost":           dict(auc=0.9424, acc=0.8661, f1=0.8656, rec=0.8625,
                              prec=0.8687, fpr=0.1304, fnr=0.1375,
                              tp=2447, fp=370, tn=2468, fn=390,
                              threshold=0.43,
                              cv_auc=0.9412, cv_auc_std=0.0038,
                              cv_f1=0.8685, cv_rec=0.8648, cv_fpr=0.1269),
    "MLP":               dict(auc=0.9282, acc=0.8539, f1=0.8536, rec=0.8516,
                              prec=0.8555, fpr=0.1438, fnr=0.1484,
                              tp=2416, fp=408, tn=2430, fn=421,
                              threshold=0.47,
                              cv_auc=0.9238, cv_auc_std=0.0036,
                              cv_f1=0.8517, cv_rec=0.8405, cv_fpr=0.1333),
    "Ensemble\n(XGB+MLP)": dict(auc=0.9418, acc=0.8696, f1=0.8696, rec=0.8696,
                              prec=0.8696, fpr=0.1304, fnr=0.1304,
                              tp=2467, fp=370, tn=2468, fn=370,
                              threshold=0.44,
                              cv_auc=0.9410, cv_auc_std=0.0040,
                              cv_f1=0.8689, cv_rec=0.8592, cv_fpr=0.1187),
}

KEYS_SHORT = list(DATA.keys())   # 4 keys

# FIGURE 1: Bảng so sánh chỉ số chính 
def fig1_metrics_bar():
    metrics = ["auc", "acc", "f1", "rec", "prec"]
    labels  = ["AUC-ROC", "Accuracy", "F1-Score", "Recall", "Precision"]
    x = np.arange(len(metrics))
    w = 0.18

    fig, ax = plt.subplots(figsize=(12, 5.5))
    for i, (key, color) in enumerate(zip(KEYS_SHORT, COLORS)):
        vals = [DATA[key][m] for m in metrics]
        bars = ax.bar(x + i*w, vals, width=w, color=color,
                      label=key.replace("\n", " "), zorder=3, edgecolor="white")
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.004,
                    f"{v:.3f}", ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    ax.set_xticks(x + w * 1.5)
    ax.set_xticklabels(labels, fontsize=11)
    ax.set_ylim(0.78, 1.01)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.2f}"))
    ax.set_ylabel("Giá trị", fontsize=11)
    ax.set_title("Hình 3.x. So sánh các chỉ số hiệu năng trên tập Holdout — AIURL", pad=12)
    ax.legend(loc="lower right", framealpha=0.9, fontsize=10)
    ax.yaxis.grid(True, linestyle="--", alpha=0.5, zorder=0)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig("figures/aiurl_01_metrics_bar.png", bbox_inches="tight")
    plt.close(fig)
    print("  [OK] aiurl_01_metrics_bar.png")

# ══ FIGURE 2: CV AUC với error bar ════════════════════════════════════════
def fig2_cv_auc_errorbar():
    names  = [k.replace("\n", " ") for k in KEYS_SHORT]
    means  = [DATA[k]["cv_auc"]     for k in KEYS_SHORT]
    stds   = [DATA[k]["cv_auc_std"] for k in KEYS_SHORT]
    x = np.arange(len(names))

    fig, ax = plt.subplots(figsize=(8, 5))
    bars = ax.bar(x, means, color=COLORS, zorder=3, edgecolor="white", width=0.55)
    ax.errorbar(x, means, yerr=[s*2 for s in stds],   # 2σ
                fmt="none", color="black", capsize=6, linewidth=1.8, zorder=4)

    for bar, m, s in zip(bars, means, stds):
        ax.text(bar.get_x() + bar.get_width()/2,
                bar.get_height() + s*2 + 0.003,
                f"{m:.4f}±{s:.4f}", ha="center", va="bottom", fontsize=9)

    ax.set_xticks(x)
    ax.set_xticklabels(names, fontsize=10)
    ax.set_ylim(0.87, 0.97)
    ax.set_ylabel("AUC-ROC (mean ± 2σ)")
    ax.set_title("Hình 3.x. AUC-ROC qua 5-Fold Cross-Validation — AIURL", pad=10)
    ax.yaxis.grid(True, linestyle="--", alpha=0.5, zorder=0)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig("figures/aiurl_02_cv_auc.png", bbox_inches="tight")
    plt.close(fig)
    print("  [OK] aiurl_02_cv_auc.png")

# ══ FIGURE 3: FPR vs FNR (Trade-off) ═════════════════════════════════════
def fig3_fpr_fnr():
    fprs = [DATA[k]["fpr"]*100 for k in KEYS_SHORT]
    fnrs = [DATA[k]["fnr"]*100 for k in KEYS_SHORT]
    names = [k.replace("\n", " ") for k in KEYS_SHORT]

    fig, ax = plt.subplots(figsize=(8, 5.5))
    for i, (name, fpr, fnr, color) in enumerate(zip(names, fprs, fnrs, COLORS)):
        ax.scatter(fpr, fnr, s=220, color=color, zorder=4, edgecolors="white", linewidth=1.5)
        ax.annotate(name, (fpr, fnr),
                    textcoords="offset points", xytext=(8, 5),
                    fontsize=10, color=color, fontweight="bold")

    # Đường diagonal (FPR = FNR)
    lim_min = min(min(fprs), min(fnrs)) - 1
    lim_max = max(max(fprs), max(fnrs)) + 1
    ax.plot([lim_min, lim_max], [lim_min, lim_max],
            "k--", linewidth=0.8, alpha=0.4, label="FPR = FNR")

    ax.set_xlabel("False Positive Rate — FPR (%)\n(Legit bị chặn nhầm)", fontsize=11)
    ax.set_ylabel("False Negative Rate — FNR (%)\n(Phishing bị bỏ sót)", fontsize=11)
    ax.set_title("Hình 3.x. Đánh đổi FPR – FNR trên Holdout — AIURL\n"
                 "(gần góc dưới-trái = tốt hơn)", pad=10)
    ax.legend(fontsize=9)
    ax.xaxis.grid(True, linestyle="--", alpha=0.4); ax.yaxis.grid(True, linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig("figures/aiurl_03_fpr_fnr.png", bbox_inches="tight")
    plt.close(fig)
    print("  [OK] aiurl_03_fpr_fnr.png")

# ══ FIGURE 4: Confusion Matrices 4 mô hình ════════════════════════════════
def fig4_confusion_matrices():
    fig, axes = plt.subplots(1, 4, figsize=(16, 4.5))
    cmaps = ["Blues", "Oranges", "Greens", "Reds"]

    for ax, key, cmap in zip(axes, KEYS_SHORT, cmaps):
        d  = DATA[key]
        cm = np.array([[d["tn"], d["fp"]],
                       [d["fn"], d["tp"]]])
        total = cm.sum()
        im = ax.imshow(cm, cmap=cmap, aspect="auto", vmin=0, vmax=2800)

        for r in range(2):
            for c in range(2):
                val = cm[r, c]
                pct = val / total * 100
                color = "white" if val > 1400 else "black"
                ax.text(c, r, f"{val:,}\n({pct:.1f}%)",
                        ha="center", va="center", fontsize=11,
                        fontweight="bold", color=color)

        ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred Safe", "Pred Phish"], fontsize=9)
        ax.set_yticklabels(["Real Safe", "Real Phish"], fontsize=9)
        ax.set_title(key.replace("\n", " ") + f"\n(thr={d['threshold']:.2f})",
                     fontsize=10, fontweight="bold")

    fig.suptitle("Hình 3.x. Confusion Matrix 4 mô hình trên Holdout — AIURL",
                 fontsize=13, fontweight="bold", y=1.02)
    fig.tight_layout()
    fig.savefig("figures/aiurl_04_confusion_matrices.png", bbox_inches="tight")
    plt.close(fig)
    print("  [OK] aiurl_04_confusion_matrices.png")

# ══ FIGURE 5: Feature Importance — top 20 đặc trưng của Ensemble ══════════
def fig5_feature_importance():
    # Lấy từ ảnh terminal AIURL (XGBoost feature importance top 20)
    features = [
        "has_meta_description", "domain_age_risk_score", "url_hyphen_count",
        "external_link_ratio", "url_digit_ratio", "form_without_ssl",
        "ssl_mismatch_risk", "fp_risk_score", "login_no_ssl",
        "has_login_form", "registration_risk_score", "tld_risk",
        "is_new_domain", "js_length_log", "js_js_length_log",
        "has_input_fields", "suspicious_kw_in_content",
        "domain_age_unknown", "js_entropy", "visible_text_ratio",
    ]
    importances = [
        0.1136, 0.1080, 0.0760, 0.0640, 0.0548,
        0.0473, 0.0416, 0.0377, 0.0327, 0.0326,
        0.0265, 0.0236, 0.0235, 0.0230, 0.0223,
        0.0208, 0.0156, 0.0150, 0.0146, 0.0183,
    ]
    # Sắp xếp lại theo thứ tự giảm dần
    pairs = sorted(zip(features, importances), key=lambda x: x[1])
    features_s, importances_s = zip(*pairs)

    colors = ["#C44E52" if imp >= 0.08 else
              "#DD8452" if imp >= 0.04 else "#4C72B0"
              for imp in importances_s]

    fig, ax = plt.subplots(figsize=(9, 7))
    bars = ax.barh(range(len(features_s)), importances_s, color=colors,
                   edgecolor="white", height=0.7, zorder=3)
    for bar, imp in zip(bars, importances_s):
        ax.text(bar.get_width() + 0.001, bar.get_y() + bar.get_height()/2,
                f"{imp:.4f}", va="center", fontsize=9)

    ax.set_yticks(range(len(features_s)))
    ax.set_yticklabels(features_s, fontsize=9)
    ax.set_xlabel("Mức độ quan trọng (Gain)", fontsize=11)
    ax.set_title("Hình 3.x. Top 20 đặc trưng quan trọng — XGBoost (AIURL)", pad=10)
    ax.xaxis.grid(True, linestyle="--", alpha=0.4, zorder=0)
    ax.set_axisbelow(True)

    p1 = mpatches.Patch(color="#C44E52", label="≥ 0.08 (rất quan trọng)")
    p2 = mpatches.Patch(color="#DD8452", label="0.04 – 0.08 (quan trọng)")
    p3 = mpatches.Patch(color="#4C72B0", label="< 0.04 (bổ trợ)")
    ax.legend(handles=[p1, p2, p3], loc="lower right", fontsize=9)

    fig.tight_layout()
    fig.savefig("figures/aiurl_05_feature_importance.png", bbox_inches="tight")
    plt.close(fig)
    print("  [OK] aiurl_05_feature_importance.png")

# ══ FIGURE 6: Radar chart so sánh đa chiều ════════════════════════════════
def fig6_radar():
    categories   = ["AUC", "Accuracy", "F1", "Recall", "Precision", "1-FPR", "1-FNR"]
    N = len(categories)
    angles = np.linspace(0, 2*np.pi, N, endpoint=False).tolist()
    angles += angles[:1]

    fig, ax = plt.subplots(figsize=(7, 7), subplot_kw={"polar": True})

    for key, color in zip(KEYS_SHORT, COLORS):
        d = DATA[key]
        vals = [d["auc"], d["acc"], d["f1"], d["rec"],
                d["prec"], 1-d["fpr"], 1-d["fnr"]]
        vals += vals[:1]
        ax.plot(angles, vals, color=color, linewidth=2,
                label=key.replace("\n", " "))
        ax.fill(angles, vals, color=color, alpha=0.08)

    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(categories, fontsize=11)
    ax.set_ylim(0.8, 1.0)
    ax.set_yticks([0.82, 0.86, 0.90, 0.94, 0.98])
    ax.set_yticklabels(["0.82","0.86","0.90","0.94","0.98"], fontsize=8)
    ax.set_title("Hình 3.x. Radar so sánh hiệu năng đa chiều — AIURL",
                 pad=20, fontsize=13, fontweight="bold")
    ax.legend(loc="upper right", bbox_to_anchor=(1.32, 1.12), fontsize=10)
    fig.tight_layout()
    fig.savefig("figures/aiurl_06_radar.png", bbox_inches="tight")
    plt.close(fig)
    print("  [OK] aiurl_06_radar.png")

# ══ FIGURE 7: CV Gap (CV AUC vs Holdout AUC) ══════════════════════════════
def fig7_cv_gap():
    names  = [k.replace("\n", " ") for k in KEYS_SHORT]
    cv_auc = [DATA[k]["cv_auc"]  for k in KEYS_SHORT]
    ho_auc = [DATA[k]["auc"]     for k in KEYS_SHORT]
    x = np.arange(len(names))
    w = 0.3

    fig, ax = plt.subplots(figsize=(9, 5))
    b1 = ax.bar(x - w/2, cv_auc, width=w, label="CV AUC (5-fold)",
                color=[c+"AA" for c in COLORS], edgecolor="white", zorder=3)
    b2 = ax.bar(x + w/2, ho_auc, width=w, label="Holdout AUC",
                color=COLORS, edgecolor="white", zorder=3)

    for bar, v in list(zip(b1, cv_auc)) + list(zip(b2, ho_auc)):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.0008,
                f"{v:.4f}", ha="center", va="bottom", fontsize=8.5)

    # Gap annotation
    for i, (cv, ho) in enumerate(zip(cv_auc, ho_auc)):
        gap = abs(cv - ho)
        ax.annotate(f"Δ={gap:.4f}", xy=(x[i], max(cv, ho)+0.003),
                    ha="center", fontsize=8, color="gray",
                    arrowprops=dict(arrowstyle="-", color="gray", lw=0.6),
                    xytext=(x[i], max(cv, ho)+0.006))

    ax.set_xticks(x); ax.set_xticklabels(names, fontsize=10)
    ax.set_ylim(0.900, 0.960)
    ax.set_ylabel("AUC-ROC")
    ax.set_title("Hình 3.x. So sánh CV AUC vs Holdout AUC (kiểm tra overfitting) — AIURL",
                 pad=10)
    ax.legend(fontsize=10)
    ax.yaxis.grid(True, linestyle="--", alpha=0.5, zorder=0)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig("figures/aiurl_07_cv_gap.png", bbox_inches="tight")
    plt.close(fig)
    print("  [OK] aiurl_07_cv_gap.png")

# ══ MAIN ══════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("=== Vẽ biểu đồ AIURL ===")
    fig1_metrics_bar()
    fig2_cv_auc_errorbar()
    fig3_fpr_fnr()
    fig4_confusion_matrices()
    fig5_feature_importance()
    fig6_radar()
    fig7_cv_gap()
    print("\nHoàn tất! Xem thư mục figures/aiurl_*.png")