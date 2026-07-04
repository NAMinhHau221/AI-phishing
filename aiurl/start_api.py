"""start_api.py"""
import sys
import os
import signal
import argparse
import socket

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

socket.setdefaulttimeout(20)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host",    default="0.0.0.0")
    p.add_argument("--port",    default=8000, type=int)
    p.add_argument("--reload",  action="store_true")
    p.add_argument("--workers", default=1, type=int)
    args = p.parse_args()

    print("=" * 55)
    print("  VAMDC PHISHING DETECTION API  v2.1.0")
    print("=" * 55)
    print(f"  Docs    : http://localhost:{args.port}/docs")
    print(f"  Health  : http://localhost:{args.port}/api/v1/health")
    print(f"  Workers : {args.workers}  |  Socket timeout: 20s")
    print("=" * 55)
    print("  POST /api/v1/predict              Kiem tra 1 URL")
    print("  POST /api/v1/predict/batch        Batch 50 URLs")
    print("  GET  /api/v1/feed/phishing        Feed phishing")
    print("  POST /api/v1/feed/refresh         Refresh feed")
    print("  GET  /api/v1/filter/whitelist     Xem whitelist")
    print("  POST /api/v1/filter/whitelist     Them whitelist")
    print("  GET  /api/v1/filter/blacklist     Xem blacklist")
    print("  POST /api/v1/filter/blacklist     Them blacklist")
    print("  GET  /api/v1/filter/check?url=    Kiem tra filter")
    print("  GET  /api/v1/stats                Thong ke")
    print("=" * 55)
    print("  Ctrl+C de dung\n")

    import uvicorn

    config = uvicorn.Config(
        "app.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        workers=args.workers if not args.reload else 1,
        log_level="info",
        timeout_keep_alive=5,
        timeout_graceful_shutdown=10,
    )
    server = uvicorn.Server(config)

    def _shutdown(signum, frame):
        print(f"\n[SHUTDOWN] Signal {signum} — dang dung server...")
        server.should_exit = True
        import threading
        def _force():
            import time; time.sleep(5)
            print("[SHUTDOWN] Force exit")
            os._exit(0)
        threading.Thread(target=_force, daemon=True).start()

    signal.signal(signal.SIGINT,  _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        server.run()
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] KeyboardInterrupt")
    finally:
        print("[SHUTDOWN] Done.")
        os._exit(0)

if __name__ == "__main__":
    main()