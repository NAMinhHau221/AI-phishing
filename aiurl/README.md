# Phishing Detector v2 — Ensemble + XAI + Auto Update

## Kết quả phân tích & vấn đề phát hiện

### So sánh v1 vs v2

| Metric | v1 (báo cáo) | v1 (thực) | v2 (target) |
|--------|-------------|-----------|-------------|
| Accuracy | 93.6% | ~88%* | ≥91% |
| ROC-AUC | 97.9% | ~96.5% | ≥96.5% |
| Recall | 92.0% | ~85%* | ≥88% |
| Bias | Cao (URL chết) | Cao | Thấp |
| XAI | ✗ | ✗ | ✓ SHAP |
| Deep Learning | ✗ | ✗ | ✓ MLP |
| Auto Update | ✗ | ✗ | ✓ |

*Ước tính thực tế trên URL mới (còn sống)

### Vấn đề v1 đã fix

**"URL chết" bias**: 36.7% phishing URLs không crawl được (status≠200) vs chỉ 19.4% legit.  
→ Model v1 học "nhiều content = legit" thay vì học pattern phishing thực sự.  
→ Fix: chỉ train trên status=200, dùng ratio features thay vì absolute count features.

---

## Kiến trúc v2

```
URL Input
    │
    ▼
[Filter: Whitelist/Blacklist]
    │ (nếu không có trong filter)
    ▼
[Feature Extraction]
    │ URL features + Web crawl features
    │ + 20 engineered ratio/interaction features
    ▼
[Layer 1: Base Learners]
    ├── XGBoost (tree-based, tabular data)
    └── MLP Deep Learning (256→128→64 neurons)
    │
    ▼
[Layer 2: Meta-Learner]
    Logistic Regression (kết hợp XGBoost + MLP)
    │
    ▼
[SHAP Explainer]
    TreeExplainer → SHAP values → Human-readable reasons
    │
    ▼
[Response]
    prediction + probability + confidence
    + model_breakdown (XGB vs MLP)
    + explanation (top risk/safe factors)
```

---

## Tính năng mới

### 1. Deep Learning (MLP)
- 3 hidden layers: 256 → 128 → 64 neurons
- ReLU activation, Adam optimizer
- Early stopping (tự dừng khi val loss không cải thiện)
- L2 regularization (alpha=0.001)
- Complement XGBoost: học patterns phi tuyến phức tạp

### 2. Explainable AI (SHAP)
```json
{
  "explanation": {
    "method": "SHAP",
    "summary": "Yếu tố rủi ro chính: Form đăng nhập không có SSL",
    "top_risk_factors": [
      {"feature": "login_no_ssl", "shap_value": 0.42, "human_label": "Form đăng nhập không có SSL"},
      {"feature": "no_server_no_ssl", "shap_value": 0.31, "human_label": "Không có server header & không có SSL"}
    ],
    "top_safe_factors": [
      {"feature": "has_ssl", "shap_value": -0.18, "human_label": "Có SSL/HTTPS"}
    ]
  }
}
```

### 3. Tự động cập nhật dữ liệu
```bash
# Chạy 1 lần
python training/auto_updater.py

# Chạy theo lịch (2:00 AM hàng ngày)
python training/auto_updater.py --schedule daily

# Chỉ định nguồn URL thủ công
python training/auto_updater.py --local-phishing new_phishing.csv --local-legit new_legit.csv
```

Luồng tự động:
1. Fetch URL mới từ OpenPhish + Tranco
2. Crawl web features (parallel workers)
3. Merge với dataset cũ
4. Retrain ensemble model
5. So sánh: chỉ deploy nếu F1 mới ≥ F1 cũ + 0.2%
6. Backup model cũ trước khi deploy

### 4. Ensemble (XGBoost + MLP)
```json
{
  "model_breakdown": {
    "xgboost": 0.87,
    "mlp_deep_learning": 0.82,
    "ensemble": 0.85
  }
}
```

---

## Cấu trúc thư mục

```
phishing_v2/
├── training/
│   ├── feature_engineering.py     ← Feature pipeline (train)
│   ├── train_ensemble.py          ← Train XGBoost + MLP + meta-learner
│   └── auto_updater.py            ← Tự động cập nhật data + retrain
│
├── app/
│   ├── core/
│   │   ├── model_v2.py            ← Ensemble inference wrapper
│   │   ├── feature_engineering_inference.py  ← Features lúc serving
│   │   ├── features.py            ← Web crawler (giữ từ v1)
│   │   └── filter_manager.py     ← Whitelist/Blacklist (giữ từ v1)
│   └── api/
│       └── predict_v2.py          ← FastAPI endpoints
│
├── models/
│   └── ensemble_model/
│       ├── xgb_model.json
│       ├── mlp_model.pkl
│       ├── meta_learner.pkl
│       ├── scaler.pkl
│       ├── feature_info.json
│       └── model_metadata.json
│
└── requirements.txt
```

---

## Cách chạy

### Train model
```bash
cd training
pip install -r ../requirements.txt
python train_ensemble.py --input ../data/web_features/web_features_raw.csv
```

### Start API
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### Test API
```bash
curl -X POST http://localhost:8000/api/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example.com/login", "explain": true}'
```

### Auto Update (chạy daily)
```bash
python training/auto_updater.py --schedule daily
```

---

## Bước tiếp theo (Phase 3)

Sau khi v2 stable, có thể nâng cấp thêm:

- **LSTM**: Thêm sequence model cho URL character-level patterns
- **Transformer**: URL-BERT style embedding
- **Active Learning**: Hỏi human label cho cases uncertainty cao
- **Real-time dashboard**: Monitor model drift, F1 theo thời gian
- **A/B Testing**: So sánh v1 vs v2 trên production traffic
