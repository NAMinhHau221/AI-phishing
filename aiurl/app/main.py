import logging, time
from pathlib import Path
from fastapi import FastAPI, Request
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=Path(__file__).parent.parent / ".env", override=False)
except ImportError:
    pass
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from .api.predict import router

Path("logs").mkdir(exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[logging.StreamHandler(),
              logging.FileHandler("logs/api.log", encoding="utf-8")],
)
log = logging.getLogger(__name__)

app = FastAPI(
    title="BachPhu Phishing Detection API",
    description="""
## BachPhu Phishing Detection API v2.0

### Endpoints
- **POST /api/v1/predict** — Phân tích 1 URL (+ SHAP explanation)
- **POST /api/v1/predict/batch** — Batch tối đa 50 URLs
- **GET  /api/v1/feed/phishing** — Feed phishing mới nhất
- **POST /api/v1/feed/refresh** — Fetch lại feed (background)
- **GET|POST|DELETE /api/v1/filter/whitelist** — CRUD Whitelist
- **GET|POST|DELETE /api/v1/filter/blacklist** — CRUD Blacklist
- **POST /api/v1/filter/blacklist/bulk** — Import hàng loạt
- **GET  /api/v1/filter/check?url=** — Check URL trong filter
- **GET  /api/v1/model/info** — Thông tin model
- **GET  /api/v1/stats** — Thống kê tổng hợp
- **GET  /api/v1/health** — Health check
    """,
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(CORSMiddleware, allow_origins=["*"],
                  allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

@app.middleware("http")
async def log_req(request: Request, call_next):
    t0 = time.time()
    resp = await call_next(request)
    log.info(f"{request.method} {request.url.path} → {resp.status_code} ({(time.time()-t0)*1000:.0f}ms)")
    return resp

app.include_router(router, prefix="/api/v1")

# Serve frontend
for fdir in ["frontend", "../frontend"]:
    p = Path(fdir)
    if p.exists() and (p/"index.html").exists():
        app.mount("/", StaticFiles(directory=str(p), html=True), name="frontend")
        log.info(f"Frontend served from: {p}"); break

@app.get("/", tags=["Info"], include_in_schema=False)
async def root():
    return {"service":"BachPhu Phishing Detection API","version":"2.0.0",
            "docs":"/docs","health":"/api/v1/health"}

@app.exception_handler(Exception)
async def exc_handler(req, exc):
    log.error(f"Unhandled: {exc}", exc_info=True)
    return JSONResponse(status_code=500,content={"error":"Internal server error","detail":str(exc)})
