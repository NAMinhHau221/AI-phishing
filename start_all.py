"""
start_all.py — VAMDC Unified Launcher
======================================
Chay dong thoi 3 server tu folder lon:
  - aiurl/      -> FastAPI + uvicorn  (mac dinh port 8000)
  - aimail/     -> Flask              (mac dinh port 5000)
  - gameluadao/ -> Node.js + Socket.IO (mac dinh port 3000)

Dung:
    python start_all.py
    python start_all.py --url-port 8000 --email-port 5000 --game-port 3000
    python start_all.py --reload       # dev mode cho aiurl
    python start_all.py --workers 4    # workers cho aiurl
    python start_all.py --no-game      # khong chay game server

Ctrl+C de tat ca server cung luc.
"""

import sys
import os
import signal
import argparse
import subprocess
import threading
import time

ROOT       = os.path.dirname(os.path.abspath(__file__))
AIURL_DIR  = os.path.join(ROOT, "aiurl")
AIMAIL_DIR = os.path.join(ROOT, "aimail")
GAME_DIR   = os.path.join(ROOT, "gameluadao", "server")


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def _check_dirs(check_game=True):
    missing = []
    if not os.path.isdir(AIURL_DIR):
        missing.append(f"  x aiurl/  khong tim thay tai: {AIURL_DIR}")
    if not os.path.isdir(AIMAIL_DIR):
        missing.append(f"  x aimail/ khong tim thay tai: {AIMAIL_DIR}")
    if check_game and not os.path.isdir(GAME_DIR):
        missing.append(f"  x gameluadao/server/ khong tim thay tai: {GAME_DIR}")
    if missing:
        print("[ERROR] Thieu thu muc:")
        print("\n".join(missing))
        sys.exit(1)


def _make_env():
    """Tao env dict voi PYTHONIOENCODING=utf-8 de fix Unicode tren Windows."""
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    return env


def _stream_output(proc: subprocess.Popen, prefix: str):
    """Doc stdout + stderr cua subprocess va in co prefix."""
    def _pipe(stream):
        for line in iter(stream.readline, b""):
            text = line.decode("utf-8", errors="replace").rstrip()
            if text:
                print(f"{prefix} {text}", flush=True)

    threading.Thread(target=_pipe, args=(proc.stdout,), daemon=True).start()
    threading.Thread(target=_pipe, args=(proc.stderr,), daemon=True).start()


def _watch(name: str, start_fn, stop_event: threading.Event):
    """Monitor subprocess, tu restart neu crash (tru khi dang shutdown)."""
    proc = start_fn()
    _stream_output(proc, f"[{name.upper()}]")
    print(f"[INFO] {name} started (pid={proc.pid})", flush=True)

    while not stop_event.is_set():
        code = proc.wait()
        if stop_event.is_set():
            break
        print(f"[WARN] {name} thoat voi code {code} -- khoi dong lai sau 3s...", flush=True)
        time.sleep(3)
        if stop_event.is_set():
            break
        proc = start_fn()
        _stream_output(proc, f"[{name.upper()}]")
        print(f"[INFO] {name} restarted (pid={proc.pid})", flush=True)

    # Cleanup khi stop_event set
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass

    print(f"[INFO] {name} stopped.", flush=True)


# ──────────────────────────────────────────────────────────────────────────────
# Launchers
# ──────────────────────────────────────────────────────────────────────────────

def make_start_aiurl(host: str, port: int, reload: bool, workers: int):
    """Tra ve ham khoi dong aiurl (de _watch co the goi lai khi restart)."""
    def _start():
        cmd = [
            sys.executable, "-m", "uvicorn", "app.main:app",
            "--host", host,
            "--port", str(port),
            "--log-level", "info",
            "--timeout-keep-alive", "5",
        ]
        if reload:
            cmd.append("--reload")
        else:
            cmd += ["--workers", str(workers)]

        return subprocess.Popen(
            cmd,
            cwd=AIURL_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_make_env(),
        )
    return _start


def make_start_aimail(host: str, port: int):
    """Tra ve ham khoi dong aimail (Flask)."""
    def _start():
        gunicorn = _which("gunicorn")
        if gunicorn:
            cmd = [
                gunicorn, "api_server_v7:app",
                "--bind", f"{host}:{port}",
                "--workers", "1",
                "--timeout", "30",
                "--log-level", "info",
            ]
        else:
            # Flask built-in fallback (Windows khong co gunicorn)
            cmd = [sys.executable, "-m", "flask", "run",
                   "--host", host, "--port", str(port)]

        env = _make_env()
        env["FLASK_APP"] = "api_server_v7.py"

        return subprocess.Popen(
            cmd,
            cwd=AIMAIL_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    return _start


def make_start_game(host: str, port: int):
    """Tra ve ham khoi dong game server (Node.js)."""
    def _start():
        node = _which("node")
        if not node:
            print("[ERROR] Khong tim thay 'node' — cai Node.js truoc: https://nodejs.org", flush=True)
            sys.exit(1)

        # Tu dong cai npm install neu node_modules chua co
        nm = os.path.join(GAME_DIR, "node_modules")
        if not os.path.isdir(nm):
            print("[GAME] node_modules chua co, dang chay npm install...", flush=True)
            subprocess.run(["npm", "install"], cwd=GAME_DIR, check=True)
            print("[GAME] npm install xong!", flush=True)

        env = _make_env()
        env["PORT"] = str(port)
        env["HOST"] = host

        return subprocess.Popen(
            [node, "server.js"],
            cwd=GAME_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
    return _start


def _which(cmd: str):
    import shutil
    return shutil.which(cmd)


# ──────────────────────────────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(description="VAMDC Unified Launcher")
    p.add_argument("--host",        default="0.0.0.0",  help="Bind host cho ca 3 server")
    p.add_argument("--url-port",    default=8000, type=int, help="Port aiurl  (mac dinh 8000)")
    p.add_argument("--email-port",  default=5000, type=int, help="Port aimail (mac dinh 5000)")
    p.add_argument("--game-port",   default=3000, type=int, help="Port game   (mac dinh 3000)")
    p.add_argument("--reload",      action="store_true",    help="Auto-reload aiurl (dev)")
    p.add_argument("--workers",     default=1, type=int,    help="Workers cho aiurl")
    p.add_argument("--no-game",     action="store_true",    help="Khong chay game server")
    args = p.parse_args()

    _check_dirs(check_game=not args.no_game)

    print("=" * 60)
    print("  VAMDC UNIFIED LAUNCHER  v1.2")
    print("=" * 60)
    print(f"  [URL]   aiurl  -> http://localhost:{args.url_port}/docs")
    print(f"          health -> http://localhost:{args.url_port}/api/v1/health")
    print(f"  [EMAIL] aimail -> http://localhost:{args.email_port}/health")
    print(f"          predict-> http://localhost:{args.email_port}/predict")
    if not args.no_game:
        print(f"  [GAME]  game   -> http://localhost:{args.game_port}")
    print("=" * 60)
    print("  Ctrl+C de tat ca server")
    print()

    stop_event = threading.Event()

    start_url   = make_start_aiurl(args.host, args.url_port, args.reload, args.workers)
    start_email = make_start_aimail(args.host, args.email_port)

    threads = []

    t_url = threading.Thread(
        target=_watch, args=("aiurl", start_url, stop_event), daemon=True
    )
    t_email = threading.Thread(
        target=_watch, args=("aimail", start_email, stop_event), daemon=True
    )
    threads += [t_url, t_email]

    if not args.no_game:
        start_game = make_start_game(args.host, args.game_port)
        t_game = threading.Thread(
            target=_watch, args=("game", start_game, stop_event), daemon=True
        )
        threads.append(t_game)

    t_url.start()
    time.sleep(0.5)
    t_email.start()
    if not args.no_game:
        time.sleep(0.5)
        t_game.start()

    def _shutdown(signum, frame):
        print(f"\n[SHUTDOWN] Dang tat tat ca server...", flush=True)
        stop_event.set()
        for t in threads:
            t.join(timeout=8)
        print("[SHUTDOWN] Done.", flush=True)
        os._exit(0)

    signal.signal(signal.SIGINT,  _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while not stop_event.is_set():
            time.sleep(1)
    except KeyboardInterrupt:
        _shutdown(signal.SIGINT, None)


if __name__ == "__main__":
    main()