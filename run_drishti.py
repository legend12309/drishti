"""
DRISHTI — Standalone Desktop Application Entrypoint
Launches the local security engine cleanly in windowed desktop mode (no console window)
and shuts down automatically when the application window is closed.
"""

import os
import sys
import time
import socket
import subprocess
import threading
import urllib.request
import webbrowser
from pathlib import Path

if getattr(sys, "frozen", False):
    APP_DIR = Path(sys.executable).parent
else:
    APP_DIR = Path(__file__).resolve().parent

os.chdir(APP_DIR)
sys.path.insert(0, str(APP_DIR))

# Ensure stdout/stderr are valid writable streams when running in windowed (console=False) mode
DATA_LOG_DIR = Path(os.getenv("LOCALAPPDATA", str(APP_DIR))) / "DRISHTI"
DATA_LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = DATA_LOG_DIR / "drishti_app.log"

if sys.stdout is None:
    sys.stdout = open(LOG_FILE, "a", encoding="utf-8", buffering=1)
if sys.stderr is None:
    sys.stderr = open(LOG_FILE, "a", encoding="utf-8", buffering=1)

from dotenv import load_dotenv
load_dotenv(APP_DIR / ".env")
load_dotenv()

import uvicorn
from backend.main import app


def find_free_port(start_port: int = 8000, max_tries: int = 20) -> int:
    for p in range(start_port, start_port + max_tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    return start_port


def wait_for_server(port: int, timeout_s: float = 15.0) -> bool:
    url = f"http://127.0.0.1:{port}/api/health"
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.2)
    return False


def find_app_browser() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


if __name__ == "__main__":
    port = find_free_port(8000)
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    wait_for_server(port)
    url = f"http://127.0.0.1:{port}"
    browser_exe = find_app_browser()

    if browser_exe:
        profile_dir = DATA_LOG_DIR / "app_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(
            [
                browser_exe,
                f"--app={url}",
                f"--user-data-dir={profile_dir}",
                "--window-size=1440,920",
                "--no-first-run",
                "--no-default-browser-check",
            ]
        )
        # Wait until user closes the DRISHTI desktop window, then shut down cleanly
        proc.wait()
        server.should_exit = True
        server_thread.join(timeout=3.0)
    else:
        webbrowser.open(url)
        server_thread.join()
