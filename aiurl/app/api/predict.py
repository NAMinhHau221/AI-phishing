import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from functools import partial
from typing import Optional, List

from fastapi import APIRouter, HTTPException, BackgroundTasks, Query
from pydantic import BaseModel

from ..core.model import ensemble_model
from ..core.filter_manager import filter_manager
from ..core.phishing_feed import feed_manager
from ..core.google_safebrowsing import google_safebrowsing
from ..core.daily_public_feed import daily_feed

log = logging.getLogger(__name__)
router = APIRouter()

_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="crawl")

# ── SCHEMAS ────────────────────────────────────────────────────

class EmailAnalyzeReq(BaseModel):
    """Schema for email body analysis request."""
    body: str
    explain: bool = False

class EmailAnalyzeResult(BaseModel):
    """Schema for URL found in email."""
    url: str
    prediction: str
    is_phishing: bool
    probability: float
    confidence: str
    google_safe_browsing: dict

class EmailAnalyzeResp(BaseModel):
    """Response for email body analysis."""
    total_urls: int
    phishing_count: int
    safe_count: int
    results: List[EmailAnalyzeResult]
    summary: dict

class PredictReq(BaseModel):
    url:           str
    explain:       bool = True
    force_recheck: bool = False  # True  bỏ qua filter cache, chạy model + GSB

class BatchReq(BaseModel):
    urls:          List[str]
    explain:       bool = False
    force_recheck: bool = False

class FilterReq(BaseModel):
    url:  str
    note: str = ""

class FilterDelReq(BaseModel):
    url: str

# ── HELPERS ────────────────────────────────────────────────────

async def _run_blocking(fn, *args):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(_executor, partial(fn, *args))

async def _gsb_check(url: str) -> dict:
    return await _run_blocking(google_safebrowsing.lookup, url)

# ── PREDICT ────────────────────────────────────────────────────

@router.post("/predict", tags=["Prediction"],
    summary="Phân tích 1 URL",
    description=(
        "Trả về kết quả PHISHING/AN_TOAN + xác suất + SHAP + model breakdown.\n\n"
        "**Fast-path**: Nếu URL đã có trong blacklist/whitelist  trả kết quả ngay "
        "kèm thông tin Google Safe Browsing.\n\n"
        "**force_recheck=true**: Bỏ qua filter cache, chạy lại model + GSB."
    ))
async def predict(req: PredictReq):
    url = req.url.strip()

    # ── 1. Filter fast-path ─────────────────────────────────────
    if not req.force_recheck:
        fres, freason, flabel = filter_manager.check_url(url)
        if fres in ("WHITELIST", "BLACKLIST"):
            gsb = await _gsb_check(url)
            return {
                "url":             url,
                "prediction":      flabel,
                "is_phishing":     fres == "BLACKLIST",
                "probability":     0.01 if fres == "WHITELIST" else 0.99,
                "confidence":      "RAT_CAO",
                "source":          "filter_cache",
                "filter_result":   fres,
                "filter_reason":   freason,
                "google_safe_browsing": gsb,
                "explanation": {
                    "method":           "filter",
                    "summary":          freason,
                    "top_risk_factors": [],
                    "top_safe_factors": [],
                },
                "model_breakdown": {"xgboost": 0, "mlp_deep_learning": 0, "ensemble": 0},
                "note":      "Ket qua tu cache filter. Dung force_recheck=true de chay lai model.",
                "timestamp": datetime.now().isoformat(),
            }

    # ── 2. Model + GSB song song ──────────────────────────────
    if not ensemble_model.is_loaded:
        raise HTTPException(503, "Model chua load. Chay: python train_new.py")

    model_task = _run_blocking(ensemble_model.predict_url, url)
    gsb_task   = _gsb_check(url)
    (ok, result), gsb = await asyncio.gather(model_task, gsb_task)

    if not ok:
        raise HTTPException(500, result.get("error", "Prediction failed"))

    if not req.explain:
        result.pop("explanation", None)

    result["google_safe_browsing"] = gsb

    # Nếu GSB cảnh báo nhưng model cho là an toàn  nâng cấp cảnh báo
    if gsb.get("is_dangerous") and not result.get("is_phishing"):
        result["google_override"] = True
        result["google_override_note"] = (
            "Model AI cho la an toan nhung Google Safe Browsing canh bao nguy hiem. "
            "Khuyen nghi: KHONG truy cap trang nay."
        )

    return result

@router.post("/predict/batch", tags=["Prediction"],
    summary="Phân tích batch tối đa 50 URLs")
async def predict_batch(req: BatchReq):
    if len(req.urls) > 50:
        raise HTTPException(400, "Toi da 50 URLs")
    if not ensemble_model.is_loaded:
        raise HTTPException(503, "Model chua load")

    loop = asyncio.get_event_loop()

    async def _predict_one(url: str):
        if not req.force_recheck:
            fres, freason, flabel = filter_manager.check_url(url)
            if fres in ("WHITELIST", "BLACKLIST"):
                gsb = await _gsb_check(url)
                return {
                    "url":           url,
                    "prediction":    flabel,
                    "is_phishing":   fres == "BLACKLIST",
                    "probability":   0.01 if fres == "WHITELIST" else 0.99,
                    "confidence":    "RAT_CAO",
                    "source":        "filter_cache",
                    "filter_result": fres,
                    "filter_reason": freason,
                    "google_safe_browsing": gsb,
                }

        ok, r = await loop.run_in_executor(
            _executor, partial(ensemble_model.predict_url, url)
        )
        if not ok:
            return {"url": url, "prediction": "ERROR", "error": r.get("error", "")}
        if not req.explain:
            r.pop("explanation", None)
        gsb = await _gsb_check(url)
        r["google_safe_browsing"] = gsb
        if gsb.get("is_dangerous") and not r.get("is_phishing"):
            r["google_override"] = True
        return r

    tasks   = [_predict_one(u) for u in req.urls]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    processed = []
    for url, raw in zip(req.urls, results):
        if isinstance(raw, Exception):
            processed.append({"url": url, "prediction": "ERROR", "error": str(raw)})
        else:
            processed.append(raw)

    return {
        "summary": {
            "total":          len(processed),
            "phishing":       sum(1 for r in processed if r.get("is_phishing")),
            "safe":           sum(1 for r in processed if not r.get("is_phishing") and r.get("prediction") != "ERROR"),
            "error":          sum(1 for r in processed if r.get("prediction") == "ERROR"),
            "google_warnings": sum(1 for r in processed if r.get("google_safe_browsing", {}).get("is_dangerous")),
        },
        "results": processed,
    }

# ── EMAIL BODY URL ANALYSIS ──────────────────────────────────────

@router.post("/analyze/email", tags=["Email Analysis"],
    summary="Phân tích tất cả URLs trong body email",
    description=(
        "Trích xuất tất cả URLs từ body email và kiểm tra phishing.\n"
        "Trả về danh sách URLs với kết quả phân tích cho mỗi URL."
    ))
async def analyze_email(req: EmailAnalyzeReq):
    """
    Phân tích body email, trích xuất URLs và kiểm tra phishing.
    """
    import re
    
    # URL regex pattern
    url_pattern = re.compile(
        r'https?://[^\s<>"\'\)\]]+',
        re.IGNORECASE
    )
    
    # Find all URLs in body
    urls = url_pattern.findall(req.body)
    
    # Remove duplicates while preserving order
    seen = set()
    unique_urls = []
    for url in urls:
        # Clean URL (remove trailing punctuation)
        url = url.rstrip('.,;:!?\'")')
        if url not in seen and len(url) > 10:
            seen.add(url)
            unique_urls.append(url)
    
    if not unique_urls:
        return {
            "total_urls": 0,
            "phishing_count": 0,
            "safe_count": 0,
            "results": [],
            "summary": {
                "message": "Không tìm thấy URL nào trong email",
                "all_safe": True
            }
        }
    
    # Analyze each URL
    results = []
    phishing_count = 0
    safe_count = 0
    
    for url in unique_urls:
        try:
            # Check filter first
            if not req.explain:
                fres, freason, flabel = filter_manager.check_url(url)
                if fres in ("WHITELIST", "BLACKLIST"):
                    gsb = await _gsb_check(url)
                    result = {
                        "url": url,
                        "prediction": flabel,
                        "is_phishing": fres == "BLACKLIST",
                        "probability": 0.01 if fres == "WHITELIST" else 0.99,
                        "confidence": "RAT_CAO",
                        "google_safe_browsing": gsb,
                        "source": "filter_cache"
                    }
                    if fres == "BLACKLIST":
                        phishing_count += 1
                    else:
                        safe_count += 1
                    results.append(result)
                    continue
            
            # Run model prediction
            ok, result = await _run_blocking(ensemble_model.predict_url, url)
            if not ok:
                results.append({
                    "url": url,
                    "prediction": "ERROR",
                    "is_phishing": False,
                    "probability": 0,
                    "confidence": "UNKNOWN",
                    "google_safe_browsing": {},
                    "error": result.get("error", "Unknown error")
                })
                continue
            
            gsb = await _gsb_check(url)
            result["google_safe_browsing"] = gsb
            
            # Override if Google says dangerous
            if gsb.get("is_dangerous") and not result.get("is_phishing"):
                result["google_override"] = True
                result["google_override_note"] = (
                    "Model AI cho là an toàn nhưng Google Safe Browsing cảnh báo nguy hiểm."
                )
            
            if not req.explain:
                result.pop("explanation", None)
            
            if result.get("is_phishing"):
                phishing_count += 1
            else:
                safe_count += 1
            
            results.append(result)
            
        except Exception as e:
            results.append({
                "url": url,
                "prediction": "ERROR",
                "is_phishing": False,
                "probability": 0,
                "confidence": "UNKNOWN",
                "google_safe_browsing": {},
                "error": str(e)
            })
    
    return {
        "total_urls": len(unique_urls),
        "phishing_count": phishing_count,
        "safe_count": safe_count,
        "results": results,
        "summary": {
            "has_phishing": phishing_count > 0,
            "all_safe": phishing_count == 0,
            "message": (
                f"Tìm thấy {phishing_count} URL phishing trong email! "
                if phishing_count > 0 
                else "Không tìm thấy URL phishing trong email."
            )
        }
    }

@router.post("/analyze/email/quick", tags=["Email Analysis"],
    summary="Kiểm tra nhanh URLs trong email (batch)",
    description="Chỉ trả về số lượng URL phishing, không có chi tiết SHAP")
async def analyze_email_quick(req: EmailAnalyzeReq):
    """
    Kiểm tra nhanh body email - chỉ trả về tổng số và số phishing.
    """
    import re
    
    url_pattern = re.compile(
        r'https?://[^\s<>"\'\)\]]+',
        re.IGNORECASE
    )
    
    urls = url_pattern.findall(req.body)
    
    seen = set()
    unique_urls = []
    for url in urls:
        url = url.rstrip('.,;:!?\'")')
        if url not in seen and len(url) > 10:
            seen.add(url)
            unique_urls.append(url)
    
    if not unique_urls:
        return {
            "total_urls": 0,
            "phishing_count": 0,
            "has_phishing": False
        }
    
    # Use batch prediction for speed
    phishing_count = 0
    for url in unique_urls:
        fres, freason, flabel = filter_manager.check_url(url)
        if fres == "BLACKLIST":
            phishing_count += 1
            continue
        if fres == "WHITELIST":
            continue
        
        # Quick model check (no explanation)
        loop = asyncio.get_event_loop()
        ok, result = await loop.run_in_executor(
            _executor, partial(ensemble_model.predict_url, url)
        )
        if ok and result.get("is_phishing"):
            phishing_count += 1
    
    return {
        "total_urls": len(unique_urls),
        "phishing_count": phishing_count,
        "has_phishing": phishing_count > 0
    }


# ── DAILY PUBLIC FEED ──────────────────────────────────────────

@router.get("/public/daily", tags=["Public Feed"],
    summary="Daily public feed — 50 URL phishing + 10 URL legit hom nay")
async def get_daily_feed():
    loop = asyncio.get_event_loop()
    data = await loop.run_in_executor(_executor, daily_feed.get_today)
    return data

@router.post("/public/daily/rebuild", tags=["Public Feed"],
    summary="Rebuild daily feed hom nay (background)")
async def rebuild_daily_feed(bg: BackgroundTasks):
    bg.add_task(daily_feed.build_today, True)
    return {"message": "Dang rebuild daily feed o background..."}

@router.get("/public/daily/archive", tags=["Public Feed"],
    summary="Danh sach cac ngay co archive feed")
async def daily_feed_archive():
    return {"dates": daily_feed.list_archive()}

@router.get("/public/daily/{day}", tags=["Public Feed"],
    summary="Lay feed cua ngay cu the (YYYY-MM-DD)")
async def daily_feed_by_date(day: str):
    data = daily_feed.get_archive(day)
    if data is None:
        raise HTTPException(404, f"Khong co feed cho ngay {day}")
    return data

# ── GOOGLE SAFE BROWSING ───────────────────────────────────────

@router.get("/gsb/check", tags=["Google Safe Browsing"],
    summary="Kiem tra URL voi Google Safe Browsing API")
async def gsb_check(url: str = Query(...)):
    result = await _gsb_check(url)
    return {"url": url, **result}

@router.get("/gsb/status", tags=["Google Safe Browsing"],
    summary="Trang thai Google Safe Browsing integration")
async def gsb_status():
    return {
        "enabled": google_safebrowsing.enabled,
        "message": (
            "Google Safe Browsing dang hoat dong"
            if google_safebrowsing.enabled
            else "Can set GOOGLE_SAFE_BROWSING_API_KEY trong .env — "
                 "dang ky mien phi tai https://developers.google.com/safe-browsing/v4/get-started"
        ),
    }

# ── FEED ──────────────────────────────────────────────────────

@router.get("/feed/phishing", tags=["Feed"],
    summary="Lay danh sach URL phishing moi nhat")
async def get_feed(
    source: Optional[str] = Query(None, description="openphish|urlhaus|phishtank|phishstats"),
    limit:  int = Query(100, ge=1, le=500),
    hours:  int = Query(48,  ge=1, le=168),
):
    entries = feed_manager.get_feed(source=source, limit=limit, max_hours=hours)
    return {
        "count":        len(entries),
        "entries":      entries,
        "cache_stats":  feed_manager.get_stats(),
        "last_updated": feed_manager.get_stats().get("last_fetch"),
    }

@router.post("/feed/refresh", tags=["Feed"],
    summary="Fetch lai tat ca nguon phishing (background)")
async def refresh_feed(bg: BackgroundTasks,
                       import_blacklist: bool = Query(True)):
    def _do():
        entries = feed_manager.fetch_all(force=True)
        if import_blacklist:
            urls = [e["url"] for e in entries if e.get("url")]
            res  = filter_manager.bulk_import_blacklist(urls, source="feed_auto")
            log.info(f"Feed refresh + blacklist: {res}")
    bg.add_task(_do)
    return {"message": "Dang fetch background...", "import_blacklist": import_blacklist}

@router.get("/feed/stats", tags=["Feed"])
async def feed_stats():
    return feed_manager.get_stats()

# ── WHITELIST ──────────────────────────────────────────────────

@router.get("/filter/whitelist", tags=["Filter"])
async def get_whitelist(
    limit: int = Query(20, ge=1, le=1000),
):
    total = filter_manager.count_whitelist()
    items = filter_manager.get_whitelist(limit=limit)
    return {"count": total, "items": items}

@router.get("/filter/whitelist/public", tags=["Filter"],
    summary="20 domain an toàn ngẫu nhiên (đã AI-duyệt) để hiển thị public")
async def get_whitelist_public():
    items = filter_manager.get_random_whitelist(limit=20)
    return {"count": filter_manager.count_whitelist(), "items": items}

@router.post("/filter/whitelist", tags=["Filter"],
    summary="Thêm URL vào whitelist — bắt buộc qua AI verify trước")
async def add_whitelist(req: FilterReq):
    url = req.url.strip()
    if not ensemble_model.is_loaded:
        raise HTTPException(503, "Model chưa load, không thể xác minh URL")

    # Chạy AI predict
    ok, result = await _run_blocking(ensemble_model.predict_url, url)
    if not ok:
        raise HTTPException(500, f"AI predict lỗi: {result.get('error','unknown')}")

    prob       = result.get("probability", 0.5)
    is_phish   = result.get("is_phishing", True)
    threshold  = result.get("threshold", 0.5)
    confidence = result.get("confidence", "")

    # AI phải confirm URL là AN TOÀN mới cho vào whitelist
    if is_phish:
        raise HTTPException(400, {
            "error":       "AI_REJECTED",
            "message":     f"AI xác định URL này là PHISHING (xác suất {prob*100:.1f}%) — không thể thêm vào whitelist.",
            "probability": prob,
            "confidence":  confidence,
            "suggestion":  "Nếu bạn chắc chắn URL an toàn, hãy dùng force_add=true (admin only).",
        })

    note = req.note or f"AI verified safe (prob={prob:.3f}, conf={confidence})"
    r = filter_manager.add_whitelist(url, note=note, source="user_ai_verified")
    if not r.get("ok"):
        raise HTTPException(400, r.get("error"))
    return {**r, "ai_probability": prob, "ai_confidence": confidence}

@router.delete("/filter/whitelist", tags=["Filter"])
async def del_whitelist(req: FilterDelReq):
    r = filter_manager.remove_whitelist(req.url)
    if not r.get("ok"):
        raise HTTPException(404, r.get("error"))
    return r

# ── BLACKLIST ──────────────────────────────────────────────────

@router.get("/filter/blacklist", tags=["Filter"])
async def get_blacklist(
    source: Optional[str] = Query(None),
    limit:  int = Query(50, ge=1, le=5000),
):
    total = filter_manager.count_blacklist()
    items = filter_manager.get_blacklist(limit=limit)
    if source:
        items = [i for i in items if i.get("source") == source]
    return {"count": total, "items": items[:limit]}

@router.get("/filter/blacklist/public", tags=["Filter"],
    summary="20 domain phishing ngẫu nhiên (đã AI-duyệt) để hiển thị public")
async def get_blacklist_public():
    items = filter_manager.get_random_blacklist(limit=20)
    return {"count": filter_manager.count_blacklist(), "items": items}

@router.post("/filter/blacklist", tags=["Filter"],
    summary="Thêm URL vào blacklist — bắt buộc qua AI verify trước")
async def add_blacklist(req: FilterReq):
    url = req.url.strip()
    if not ensemble_model.is_loaded:
        raise HTTPException(503, "Model chưa load, không thể xác minh URL")

    # Chạy AI predict
    ok, result = await _run_blocking(ensemble_model.predict_url, url)
    if not ok:
        raise HTTPException(500, f"AI predict lỗi: {result.get('error','unknown')}")

    prob       = result.get("probability", 0.5)
    is_phish   = result.get("is_phishing", False)
    threshold  = result.get("threshold", 0.5)
    confidence = result.get("confidence", "")

    # AI phải confirm URL là PHISHING mới cho vào blacklist
    if not is_phish:
        raise HTTPException(400, {
            "error":       "AI_REJECTED",
            "message":     f"AI xác định URL này là AN TOÀN (xác suất phishing {prob*100:.1f}%) — không thể thêm vào blacklist.",
            "probability": prob,
            "confidence":  confidence,
            "suggestion":  "Nếu bạn chắc chắn URL nguy hiểm, hãy dùng force_add=true (admin only).",
        })

    note = req.note or f"AI verified phishing (prob={prob:.3f}, conf={confidence})"
    r = filter_manager.add_blacklist(url, note=note, source="user_ai_verified")
    if not r.get("ok"):
        raise HTTPException(400, r.get("error"))
    return {**r, "ai_probability": prob, "ai_confidence": confidence}

@router.delete("/filter/blacklist", tags=["Filter"])
async def del_blacklist(req: FilterDelReq):
    r = filter_manager.remove_blacklist(req.url)
    if not r.get("ok"):
        raise HTTPException(404, r.get("error"))
    return r

@router.post("/filter/blacklist/bulk", tags=["Filter"])
async def bulk_blacklist(urls: List[str], source: str = "manual"):
    if len(urls) > 5000:
        raise HTTPException(400, "Toi da 5000 URLs")
    return filter_manager.bulk_import_blacklist(urls, source=source)

@router.post("/filter/whitelist/bulk", tags=["Filter"],
    summary="Bulk import domain legit vao whitelist (tu Tranco/Majestic/Umbrella)")
async def bulk_whitelist(domains: List[str], source: str = "tranco"):
    if len(domains) > 5000:
        raise HTTPException(400, "Toi da 5000 domains")
    return filter_manager.bulk_import_whitelist(domains, source=source)

# ── SNAPSHOT API ───────────────────────────────────────────────

@router.get("/filter/snapshots", tags=["Filter"],
    summary="Danh sach daily snapshot (moi ngay blacklist/whitelist mo rong)")
async def list_snapshots():
    summary = filter_manager.get_snapshot_summary()
    return {"snapshots": summary, "total_days": len(summary)}

@router.get("/filter/snapshots/{day}", tags=["Filter"],
    summary="Lay snapshot cua ngay cu the (YYYY-MM-DD)")
async def get_snapshot(day: str):
    snap = filter_manager.get_snapshot(day)
    if snap is None:
        raise HTTPException(404, f"Khong co snapshot cho ngay {day}")
    return snap

# ── DAILY FEED CACHE RESET (Bug 1 fix) ────────────────────────

@router.post("/public/daily/reset-cache", tags=["Public Feed"],
    summary="Xoa cache ngay hom nay de force rebuild co legit count dung")
async def reset_daily_cache(bg: BackgroundTasks):
    """
    Bug 1 fix: neu legit count = 0 la do cache cu (build truoc khi fix).
    Endpoint nay xoa file cache hom nay va rebuild lai co legit.
    """
    deleted = daily_feed.delete_today_cache()
    bg.add_task(daily_feed.build_today, True)
    return {
        "deleted_cache": deleted,
        "message": "Cache hom nay da duoc xoa. Dang rebuild o background...",
        "note": "Doi vai giay roi goi GET /public/daily de lay feed moi.",
    }

# ── FILTER CHECK & UTILS ───────────────────────────────────────

@router.get("/filter/check", tags=["Filter"],
    description=(
        "Kiem tra URL trong whitelist/blacklist.\n\n"
        "Neu URL da co trong danh sach  tra ket qua ngay (khong qua model).\n"
        "Dung POST /predict?force_recheck=true de chay lai model."
    ))
async def filter_check(url: str = Query(...)):
    result, reason, label = filter_manager.check_url(url)
    return {
        "url":     url,
        "result":  result,
        "reason":  reason,
        "label":   label,
        "in_list": result in ("WHITELIST", "BLACKLIST"),
        "note": (
            "URL da co trong danh sach — ket qua tra ve khong qua AI model."
            if result in ("WHITELIST", "BLACKLIST")
            else "URL chua co trong danh sach — se duoc xu ly boi AI model."
        ),
    }

@router.post("/filter/reload", tags=["Filter"])
async def filter_reload():
    return filter_manager.reload()

@router.get("/filter/stats", tags=["Filter"])
async def filter_stats():
    return filter_manager.get_stats()

# ── MODEL ──────────────────────────────────────────────────────

@router.get("/model/info", tags=["Model"])
async def model_info():
    if not ensemble_model.is_loaded:
        return {"status": "not_loaded", "message": "Chay: python train_new.py"}
    fs = filter_manager.get_stats()
    return {
        "status":         "loaded",
        "model_type":     "ensemble_xgboost_mlp_web_content_only",
        "deep_learning":  "MLP 256-128-64",
        "explainability": "SHAP TreeExplainer" if ensemble_model.shap_explainer else "rule_based",
        "feature_count":  len(ensemble_model.feature_names),
        "threshold":      ensemble_model.best_threshold,
        "performance":    ensemble_model.metadata,
        "filter":         {"whitelist": fs["whitelist_domains"], "blacklist": fs["blacklist_domains"]},
        "shap_enabled":   ensemble_model.shap_explainer is not None,
        "integrations": {
            "google_safe_browsing": google_safebrowsing.enabled,
            "daily_public_feed":    True,
            "filter_fast_path":     True,
        },
    }

@router.get("/model/features", tags=["Model"])
async def model_features():
    if not ensemble_model.is_loaded:
        raise HTTPException(503, "Model chua load")
    try:
        imp      = ensemble_model.xgb_model.feature_importances_
        features = sorted(
            [{"feature": f, "importance": float(i)}
             for f, i in zip(ensemble_model.feature_names, imp)],
            key=lambda x: -x["importance"],
        )
    except Exception:
        features = [{"feature": f, "importance": 0} for f in ensemble_model.feature_names]
    return {"feature_count": len(features), "features": features}

# ── STATS & HEALTH ─────────────────────────────────────────────

@router.get("/stats", tags=["Stats"])
async def global_stats():
    fs   = filter_manager.get_stats()
    feed = feed_manager.get_stats()
    ok   = ensemble_model.is_loaded
    return {
        "model": {
            "loaded":        ok,
            "cv_auc":        ensemble_model.metadata.get("cv_auc", 0) if ok else 0,
            "cv_f1":         ensemble_model.metadata.get("cv_f1", 0) if ok else 0,
            "feature_count": len(ensemble_model.feature_names) if ok else 0,
            "shap_enabled":  ensemble_model.shap_explainer is not None if ok else False,
        },
        "filter": fs,
        "feed":   feed,
        "integrations": {
            "google_safe_browsing":   google_safebrowsing.enabled,
            "daily_feed_dates": daily_feed.list_archive()[:5],
        },
        "timestamp": datetime.now().isoformat(),
    }

@router.get("/health", tags=["Health"])
async def health():
    return {
        "status":               "ok",
        "model_loaded":         ensemble_model.is_loaded,
        "shap_enabled":         ensemble_model.shap_explainer is not None,
        "whitelist":            filter_manager.count_whitelist(),
        "blacklist":            filter_manager.count_blacklist(),
        "feed_cached":          len(feed_manager._cache),
        "google_safebrowsing":  google_safebrowsing.enabled,
        "daily_feed_available": bool(daily_feed.list_archive()),
        "timestamp":            time.strftime("%Y-%m-%d %H:%M:%S"),
    }

# ── AUTO UPDATE ────────────────────────────────────────────────

@router.post("/update/trigger", tags=["Update"])
async def trigger_update(bg: BackgroundTasks):
    def _run():
        try:
            import sys
            sys.path.insert(0, "training")
            from training.auto_updater import run_update
            run_update()
        except Exception as e:
            log.error(f"Auto update: {e}", exc_info=True)
    bg.add_task(_run)
    return {"message": "Auto update dang chay background. Xem logs/api.log"}



@router.get("/screenshot", tags=["Screenshot"])
async def screenshot(url: str = Query(..., description="URL cần chụp ảnh màn hình")):
    """
    Chụp ảnh màn hình trang web bằng Playwright.
    Trả về ảnh JPEG dạng base64 — không lưu file, không cache.

    Yêu cầu: pip install playwright && playwright install chromium
    """
    import base64, sys, subprocess

    if not url.startswith("http"):
        url = "https://" + url

    # ── Kiểm tra playwright đã cài chưa, tự cài nếu thiếu ──────
    try:
        import playwright  # noqa: F401
    except ModuleNotFoundError:
        log.info("playwright chưa có, đang cài...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "playwright", "-q"])
        subprocess.check_call([sys.executable, "-m", "playwright", "install", "chromium"])
        log.info("Cài playwright xong")

    def _capture():
        from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
        with sync_playwright() as pw:
            browser = pw.chromium.launch(args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--use-gl=swiftshader",        # fix ảnh trắng trên Linux headless
                "--hide-scrollbars",
                "--mute-audio",
            ])
            ctx = browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                ),
                java_script_enabled=True,
                ignore_https_errors=True,
            )
            page = ctx.new_page()

            # Chặn font/media để load nhanh hơn
            def _block(route):
                if route.request.resource_type in ("font", "media"):
                    route.abort()
                else:
                    route.continue_()
            page.route("**/*", _block)

            try:
                page.goto(url, timeout=25000, wait_until="domcontentloaded")
                page.wait_for_timeout(2000)
            except PWTimeout:
                pass  # chụp những gì render được
            except Exception:
                pass

            img_bytes = page.screenshot(type="jpeg", quality=80, full_page=False)
            browser.close()
            return img_bytes

    try:
        loop = asyncio.get_event_loop()
        img_bytes = await loop.run_in_executor(_executor, _capture)
        b64 = base64.b64encode(img_bytes).decode()
        return {"ok": True, "image": f"data:image/jpeg;base64,{b64}"}
    except Exception as e:
        log.warning(f"Screenshot failed for {url}: {e}")
        raise HTTPException(status_code=500, detail=f"Không chụp được: {str(e)}")