import json, time, logging
from pathlib import Path
from typing import Dict, Any, Tuple, List
import numpy as np
import pandas as pd
import xgboost as xgb
import joblib

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False

from .features import FeatureExtractor
from .filter_manager import filter_manager
from .feature_engineering_inference import build_inference_features

log = logging.getLogger(__name__)

# ── Prediction cache — tránh fetch HTML 2 lần cho cùng URL ──────────────────
# Cache kết quả predict trong 60s để background.js và popup.js nhận cùng score
import threading as _threading
from collections import OrderedDict

class _PredictCache:
    """Thread-safe LRU cache, TTL=60s, max 200 entries."""
    TTL = 60    # giây — đủ để badge và popup dùng chung 1 lần fetch
    MAX = 200   # entries tối đa

    def __init__(self):
        self._data: OrderedDict = OrderedDict()
        self._lock = _threading.Lock()

    def get(self, url: str):
        with self._lock:
            entry = self._data.get(url)
            if entry is None:
                return None
            ts, value = entry
            if time.time() - ts > self.TTL:
                del self._data[url]
                return None
            self._data.move_to_end(url)
            return value

    def set(self, url: str, value):
        with self._lock:
            if url in self._data:
                self._data.move_to_end(url)
            self._data[url] = (time.time(), value)
            while len(self._data) > self.MAX:
                self._data.popitem(last=False)

_predict_cache = _PredictCache()

# ── Post-processing (đồng bộ test.py / train_v4) ─────────────────────────
_FREE_PLATFORMS = {
    "weebly.com","weeblysite.com","wixsite.com","blogspot.com","wordpress.com",
    "tumblr.com","000webhostapp.com","pages.dev","netlify.app","vercel.app",
    "github.io","gitlab.io","glitch.me","replit.app","web.app","firebaseapp.com",
    "framer.app","webflow.io","cargo.site","carrd.co","backblazeb2.com",
    "gitbook.io","notion.site","ipfs.dweb.link","ipfs.io","cf-ipfs.com",
}
_ABUSE_PRONE = {
    "webflow.io","framer.app","workers.dev","pages.dev","gitbook.io",
    "notion.site","ipfs.dweb.link","ipfs.io","cf-ipfs.com",
    "backblazeb2.com","netlify.app","github.io","vercel.app",
}
_BRAND_KW = [
    "paypal","google","facebook","amazon","apple","microsoft","netflix",
    "instagram","dropbox","chase","wellsfargo","citibank","dhl","fedex",
    "linkedin","twitter","youtube","whatsapp","telegram","discord","tiktok",
    "shopee","lazada","ebay","roblox","steam","coinbase","binance",
    "metamask","vietcombank","bidv","momo","zalopay",
]

# ── Trusted TLD patterns — bypass / giảm score cho domain giáo dục, chính phủ ─
import re as _re
_TRUSTED_TLD = _re.compile(
    r'\.(edu|gov|ac|mil)\.(vn|uk|au|jp|kr|nz|sg|th|id|ph|in|cn|de|fr|br)$'
    r'|\.edu\.vn$|\.gov\.vn$|\.ac\.vn$'     # Việt Nam tổ chức
    r'|\.com\.vn$|\.org\.vn$|\.net\.vn$'    # Việt Nam thương mại (ít rủi ro)
    r'|\.edu$|\.gov$|\.mil$',               # TLD quốc tế
    _re.IGNORECASE
)
# Domain .vn (benhvien.vn, …): BUGFIX — regex cũ `(?<!\.)vn$` KHÔNG BAO GIỜ khớp host dạng
# `*.vn` vì ký tự ngay trước `v` luôn là `.` → offset mild-trust không chạy, FP cao trên URL path dài.

# Score penalty: domain trusted TLD → cộng offset âm vào score trước threshold
_TRUSTED_TLD_OFFSET   = -0.18   # .edu.vn / .gov.vn / .edu / .gov
_VN_PLAIN_TLD_OFFSET  = -0.12   # *.vn (ngoài nhóm trusted ở trên) — giảm nhẹ hơn


def _vn_mild_trust_eligible(netloc: str) -> bool:
    """Host kết thúc .vn nhưng không thuộc pattern đã xử lý bởi _TRUSTED_TLD."""
    nl = netloc.lower().strip().split(":")[0]
    if not nl.endswith(".vn"):
        return False
    if _TRUSTED_TLD.search(nl):
        return False
    return True

# ── Correct subdomain depth cho 2-part TLD ─────────────────────────────────
_VN_MULTI_TLD = {
    "edu.vn","gov.vn","ac.vn","org.vn","net.vn",
    "com.vn","int.vn","mil.vn","id.vn","name.vn",
    "co.uk","ac.uk","gov.uk","org.uk",
    "com.au","edu.au","gov.au","net.au",
    "co.jp","ac.jp","go.jp",
    "co.kr","ac.kr","go.kr",
}

def _get_corrected_subdomain_depth(netloc: str) -> int:
    """Tính subdomain_depth đúng cho 2-part TLD (edu.vn, gov.uk, co.jp...)"""
    parts = netloc.lower().split(".")
    suffix2 = ".".join(parts[-2:]) if len(parts) >= 2 else ""
    if suffix2 in _VN_MULTI_TLD:
        return max(0, len(parts) - 3)   # bỏ 2-part TLD + domain
    return max(0, len(parts) - 2)       # bỏ TLD + domain


def _adjust_score_postprocess(score, url, final_url, has_redirect, has_login, has_meta):
    from urllib.parse import urlparse as _up
    check = (final_url or url).lower()
    try:
        p = _up(check); netloc = p.netloc.lower(); path = p.path.lower()
    except Exception:
        return score
    is_free  = int(any(x in netloc for x in _FREE_PLATFORMS))
    is_abuse = int(any(x in netloc for x in _ABUSE_PRONE))
    b_sub = int(any(b in netloc for b in _BRAND_KW))
    b_pth = int(any(b in path   for b in _BRAND_KW))
    _IPFS = {"ipfs.dweb.link","ipfs.io","cf-ipfs.com"}
    if (is_free or is_abuse) and b_sub:          score = max(score, 0.72)
    elif (is_free or is_abuse) and b_pth:         score = max(score, 0.58)
    elif is_abuse and has_login:                  score = max(score, 0.68)
    if any(x in netloc for x in _IPFS) and has_redirect: score = max(score, 0.68)
    elif is_free and not has_meta and score > 0.25:       score = max(score, 0.48)

    # ── Trusted TLD adjustment ──────────────────────────────────────────────
    if _TRUSTED_TLD.search(netloc) and not (is_free or is_abuse or b_sub or b_pth):
        score = max(0.0, score + _TRUSTED_TLD_OFFSET)
        log.debug(f"[trusted_tld] {netloc} → score adjusted by {_TRUSTED_TLD_OFFSET:.2f}")
    # *.vn hợp lệ (không trùng nhánh trusted) — giảm nhẹ để bài báo/path dài ít bị FP
    elif _vn_mild_trust_eligible(netloc) and not (is_free or is_abuse or b_sub or b_pth):
        score = max(0.0, score + _VN_PLAIN_TLD_OFFSET)
        log.debug(f"[vn_mild_trust] {netloc} → score adjusted by {_VN_PLAIN_TLD_OFFSET:.2f}")

    return round(score, 4)


HUMAN_LABELS = {
    "has_ssl":              lambda v,_: f"{'Có' if v else 'Không có'} SSL/HTTPS",
    "has_login_form":       lambda v,_: f"{'Có' if v else 'Không có'} form đăng nhập",
    "has_password_field":   lambda v,_: f"{'Có' if v else 'Không có'} trường mật khẩu",
    "security_headers_count": lambda v,_: f"Security headers: {int(v)}",
    "login_no_ssl":         lambda v,_: "Form đăng nhập không có SSL",
    "no_server_no_ssl":     lambda v,_: "Không có server header & không có SSL",
    "form_no_ssl":          lambda v,_: "Form không có SSL/HTTPS",
    "form_density":         lambda v,_: f"Mật độ form cao ({v:.2f}/1000 ký tự)",
    "suspicious_density":   lambda v,_: f"Từ khóa đáng ngờ mật độ {v:.2f}",
    "has_meta_description": lambda v,_: f"{'Có' if v else 'Không có'} meta description",
    "is_no_meta":           lambda v,_: "Thiếu meta description",
    "link_count":           lambda v,_: f"Số link: {int(v)}",
    "high_script_low_content": lambda v,_: "Nhiều script, rất ít nội dung",
    "brand_no_meta":        lambda v,_: "Brand keyword nhưng không có meta (giả mạo)",
    "is_low_content":       lambda v,_: f"Nội dung rất ít (dưới 300 ký tự)",
    "redirect_no_meta":     lambda v,_: "Có redirect nhưng không có meta description",
    "security_composite":   lambda v,_: f"Điểm bảo mật tổng hợp: {v:.1f}",
    "minimal_page":         lambda v,_: "Trang cực kỳ tối giản (template phishing)",
    "script_link_ratio":    lambda v,_: f"Tỉ lệ script/link cao ({v:.2f})",
    "has_redirect":         lambda v,_: f"{'Có' if v else 'Không có'} redirect",
}

class EnsemblePhishingModel:
    def __init__(self, model_dir: str = "models/model_v8"):
        # Resolve relative path (so it works regardless of current working directory)
        # default model_dir is relative to the aiurl package root.
        pkg_root = Path(__file__).resolve().parents[2]  # aiurl/app/../..
        self.model_dir = (pkg_root / model_dir).resolve()
        self.xgb_model      = None
        self.mlp_model      = None
        self.scaler         = None
        self.shap_explainer = None
        self.feature_names: List[str] = []
        self.best_threshold: float = 0.5
        self.t_safe:   float = 0.375
        self.t_danger: float = 0.5
        self.classify_threshold: float = 0.5
        self.metadata: dict = {}
        self.is_loaded: bool = False
        self.filter_manager = filter_manager
        self._load()

    # ── LOAD ──────────────────────────────────────────────────

    def _load(self) -> bool:
        try:
            xgb_path = self.model_dir / "xgb_model.json"
            if not xgb_path.exists():
                log.error(f"Model không tồn tại: {xgb_path}")
                return False

            self.xgb_model = xgb.XGBClassifier()
            self.xgb_model.load_model(str(xgb_path))

            # MLP + Scaler
            mlp_path = self.model_dir / "mlp_model.pkl"
            if mlp_path.exists():
                self.mlp_model = joblib.load(str(mlp_path))

            scaler_path = self.model_dir / "scaler.pkl"
            if scaler_path.exists():
                self.scaler = joblib.load(str(scaler_path))

            # Feature info
            fi_path = self.model_dir / "feature_info.json"
            if fi_path.exists():
                fi = json.loads(fi_path.read_text(encoding="utf-8"))
                self.feature_names  = fi.get("feature_names", [])
                self.best_threshold = fi.get("best_threshold", 0.5)
                # Đồng bộ với test.py: dùng t_danger làm ngưỡng phân loại PHISHING
                # best_threshold=0.47 (tối ưu F1), t_danger=0.61 (giảm false positive)
                self.t_safe   = fi.get("t_safe",   round(self.best_threshold * 0.75, 2))
                self.t_danger = fi.get("t_danger",  self.best_threshold)
                # API dùng t_danger để phân loại — nhất quán với test.py
                self.classify_threshold = self.t_danger

            # Metadata
            meta_path = self.model_dir / "model_metadata.json"
            if meta_path.exists():
                self.metadata = json.loads(meta_path.read_text(encoding="utf-8"))

            # ── FIX SHAP với XGBoost mới ─────────────────────
            # XGBoost >= 2.0 lưu base_score dạng '[5E-1]' → SHAP crash
            # Fix: patch base_score về float trước khi tạo explainer
            if SHAP_AVAILABLE:
                try:
                    # Thử tạo SHAP explainer bình thường
                    self.shap_explainer = shap.TreeExplainer(self.xgb_model)
                except (ValueError, TypeError) as shap_err:
                    log.warning(f"SHAP init failed ({shap_err}), trying patch...")
                    try:
                        # Patch base_score trong booster
                        booster = self.xgb_model.get_booster()
                        cfg = json.loads(booster.save_config())
                        # Fix base_score nested trong learner
                        learner = cfg.get("learner", {})
                        lmp = learner.get("learner_model_param", {})
                        bs_raw = lmp.get("base_score", "0.5")
                        if isinstance(bs_raw, str):
                            # '[5E-1]' → '0.5'
                            bs_clean = bs_raw.strip("[]")
                            try:
                                bs_float = float(bs_clean)
                            except ValueError:
                                bs_float = 0.5
                            lmp["base_score"] = str(bs_float)
                            learner["learner_model_param"] = lmp
                            cfg["learner"] = learner
                            booster.load_config(json.dumps(cfg))
                            # Load lại model từ booster đã patch
                            self.xgb_model._Booster = booster
                        self.shap_explainer = shap.TreeExplainer(self.xgb_model)
                        log.info("SHAP explainer created after base_score patch")
                    except Exception as e2:
                        log.warning(f"SHAP patch failed ({e2}), dùng rule-based explanation")
                        self.shap_explainer = None
                except Exception as e:
                    log.warning(f"SHAP unavailable: {e}, dùng rule-based")
                    self.shap_explainer = None

            # ── Load xong, set is_loaded = True ──────────────
            self.is_loaded = True
            log.info(
                f"Model loaded: {len(self.feature_names)} features, "
                f"best_threshold={self.best_threshold:.2f}, "
                f"t_safe={self.t_safe:.2f}, t_danger={self.t_danger:.2f} (classify), "
                f"SHAP={'OK' if self.shap_explainer else 'rule-based'}"
            )
            return True

        except Exception as e:
            log.error(f"Load model failed: {e}", exc_info=True)
            # Quan trọng: vẫn set is_loaded = False nhưng không crash
            self.is_loaded = False
            return False

    # ── PREDICT ───────────────────────────────────────────────

    def _predict_proba(self, X: pd.DataFrame):
        xgb_p = float(self.xgb_model.predict_proba(X)[0, 1])
        if self.mlp_model and self.scaler:
            Xs    = self.scaler.transform(X)
            mlp_p = float(self.mlp_model.predict_proba(Xs)[0, 1])
        else:
            mlp_p = xgb_p
        ens_p = 0.70 * xgb_p + 0.30 * mlp_p  # đồng bộ model_v8 feature_info (ensemble_weights)
        return ens_p, xgb_p, mlp_p

    def _prepare_features(self, feat_dict: Dict[str, Any]) -> pd.DataFrame:
        df = build_inference_features(feat_dict)
        for f in self.feature_names:
            if f not in df.columns:
                df[f] = 0.0
        return df[self.feature_names].fillna(0).astype(float)

    # ── EXPLAIN (SHAP + fallback) ──────────────────────────────

    def explain(self, X: pd.DataFrame, top_n: int = 5) -> Dict[str, Any]:
        if SHAP_AVAILABLE and self.shap_explainer:
            try:
                sv = self.shap_explainer.shap_values(X)
                if isinstance(sv, list):
                    sv = sv[1][0] if len(sv) > 1 else sv[0][0]
                elif sv.ndim > 1:
                    sv = sv[0]

                impacts = []
                for fname, sval, fval in zip(self.feature_names, sv, X.values[0]):
                    label_fn = HUMAN_LABELS.get(fname)
                    label = label_fn(float(fval), float(sval)) if label_fn else f"{fname} = {float(fval):.2f}"
                    impacts.append({
                        "feature":     fname,
                        "shap_value":  round(float(sval), 4),
                        "value":       round(float(fval), 4),
                        "direction":   "phishing" if sval > 0 else "safe",
                        "human_label": label,
                    })
                impacts.sort(key=lambda x: abs(x["shap_value"]), reverse=True)
                top_risk = [i for i in impacts if i["direction"] == "phishing"][:top_n]
                top_safe = [i for i in impacts if i["direction"] == "safe"][:top_n]
                summary = ""
                if top_risk: summary += f"Rủi ro chính: {top_risk[0]['human_label']}"
                if top_safe: summary += f". An toàn: {top_safe[0]['human_label']}"
                return {"method": "SHAP", "summary": summary or "—",
                        "top_risk_factors": top_risk, "top_safe_factors": top_safe}
            except Exception as e:
                log.warning(f"SHAP predict failed: {e}")

        # Rule-based fallback
        return self._rule_explain(X)

    def _rule_explain(self, X: pd.DataFrame) -> Dict[str, Any]:
        row = X.iloc[0]
        risk, safe = [], []
        checks = [
            ("login_no_ssl",            "Form đăng nhập không có SSL",          True),
            ("no_server_no_ssl",        "Không có server header & không có SSL", True),
            ("high_script_low_content", "Nhiều script nhưng ít nội dung",        True),
            ("is_no_meta",              "Thiếu meta description",                 True),
            ("minimal_page",            "Trang cực kỳ tối giản (phishing template)", True),
            ("brand_no_meta",           "Brand keyword nhưng không có meta",      True),
            ("has_ssl",                 "Có SSL/HTTPS",                           False),
            ("security_headers_count",  "Có security headers",                    False),
            ("has_meta_description",    "Có meta description",                    False),
            ("has_redirect",            "Có redirect",                            False),
        ]
        for feat, label, is_risk in checks:
            val = float(row.get(feat, 0))
            if val > 0:
                entry = {"feature": feat, "human_label": label,
                         "shap_value": 0.0, "value": val, "direction": "phishing" if is_risk else "safe"}
                (risk if is_risk else safe).append(entry)
        summary = risk[0]["human_label"] if risk else "Không phát hiện dấu hiệu phishing rõ ràng."
        return {"method": "rule_based", "summary": summary,
                "top_risk_factors": risk[:5], "top_safe_factors": safe[:5]}

    # ── PREDICT URL ────────────────────────────────────────────

    def predict_url(self, url: str) -> Tuple[bool, Dict[str, Any]]:
        t0 = time.time()

        # ── Cache hit: trả kết quả cũ nếu còn trong TTL 60s ──────────────────
        cached = _predict_cache.get(url)
        if cached is not None:
            log.debug(f"[cache hit] {url}")
            return cached

        # 1. Filter check
        fres, freason, _ = self.filter_manager.check_url(url)
        if fres in ("WHITELIST", "BLACKLIST"):
            return True, {
                "url": url,
                "prediction":    "AN_TOAN" if fres == "WHITELIST" else "PHISHING",
                "is_phishing":   fres == "BLACKLIST",
                "probability":   0.01 if fres == "WHITELIST" else 0.99,
                "confidence":    "RẤT CAO",
                "source":        "filter",
                "filter_result": fres,
                "filter_reason": freason,
                "explanation":   {"method": "filter", "summary": freason,
                                  "top_risk_factors": [], "top_safe_factors": []},
                "model_breakdown": {"xgboost": 0, "mlp_deep_learning": 0, "ensemble": 0},
                "processing_time": round(time.time() - t0, 3),
                "timestamp":     time.strftime("%Y-%m-%d %H:%M:%S"),
            }

        if not self.is_loaded:
            return False, {"error": "Model chưa load. Chạy: python train_new.py"}

        # 2. Extract features
        try:
            feat_dict = FeatureExtractor.extract_all_features(url)
            feat_dict["url"] = url  # Cần cho extract_url_features trong build_inference_features

            # ── Fix subdomain_depth cho 2-part TLD (edu.vn, gov.vn, co.uk...) ──
            from urllib.parse import urlparse as _up
            _netloc = _up(url).netloc.lower().split(":")[0]
            corrected_depth = _get_corrected_subdomain_depth(_netloc)
            if feat_dict.get("subdomain_depth", 0) != corrected_depth:
                log.debug(
                    f"[subdomain_fix] {_netloc}: "
                    f"{feat_dict.get('subdomain_depth')} → {corrected_depth}"
                )
                feat_dict["subdomain_depth"] = corrected_depth

            X = self._prepare_features(feat_dict)
        except Exception as e:
            return False, {"error": f"Không trích xuất được features: {e}"}

        # 3. Predict
        try:
            ens_p, xgb_p, mlp_p = self._predict_proba(X)
        except Exception as e:
            return False, {"error": f"Prediction lỗi: {e}"}

        # Post-processing — đồng bộ test.py
        try:
            final_url  = feat_dict.get("final_url", url)
            ens_p = _adjust_score_postprocess(
                ens_p, url, final_url,
                int(feat_dict.get("has_redirect", 0)),
                int(feat_dict.get("has_login_form", 0)),
                int(feat_dict.get("has_meta_description", 0)),
            )
        except Exception:
            pass

        is_phishing = ens_p >= self.classify_threshold
        p = ens_p
        if p >= 0.9 or p <= 0.1:    conf = "RẤT CAO"
        elif p >= 0.75 or p <= 0.25: conf = "CAO"
        elif p >= 0.6 or p <= 0.4:   conf = "TRUNG BÌNH"
        else:                          conf = "THẤP"

        # 4. Explain
        expl = self.explain(X)

        result = True, {
            "url":        url,
            "prediction": "PHISHING" if is_phishing else "AN_TOAN",
            "is_phishing": is_phishing,
            "probability": round(ens_p, 4),
            "confidence":  conf,
            "threshold":   self.classify_threshold,
            "source":      "ensemble_ai",
            "model_breakdown": {
                "xgboost":          round(xgb_p, 4),
                "mlp_deep_learning": round(mlp_p, 4),
                "ensemble":          round(ens_p, 4),
            },
            "explanation": expl,
            "feature_highlights": {
                "has_ssl":            bool(X["has_ssl"].iloc[0]) if "has_ssl" in X.columns else None,
                "has_login_form":     bool(X.get("has_login_form", pd.Series([0])).iloc[0]),
                "security_headers":   int(X.get("security_headers_count", pd.Series([0])).iloc[0]),
                "login_no_ssl":       float(X.get("login_no_ssl", pd.Series([0])).iloc[0]),
                "suspicious_density": float(X.get("suspicious_density", pd.Series([0])).iloc[0]),
            },
            "model_info": {
                "type": "ensemble_xgboost_mlp_web_content",
                "cv_auc":     self.metadata.get("cv_auc", 0),
                "cv_f1":      self.metadata.get("cv_f1", 0),
                "feature_count": len(self.feature_names),
                "shap_enabled":  self.shap_explainer is not None,
            },
            "processing_time": round(time.time() - t0, 3),
            "timestamp":       time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        _predict_cache.set(url, result)
        return result

# Singleton
ensemble_model = EnsemblePhishingModel()