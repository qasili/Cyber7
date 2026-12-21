"""Cyber7 desktop launcher: starts the local server and opens it in a native window.

Run from source:  python cyber7_desktop.py
Frozen build:     Cyber7.exe  (see build_exe.bat)
Env: CYBER7_BROWSER=1 opens the default browser instead of a native window.
"""
from __future__ import annotations

import os
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
if BACKEND.is_dir() and str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

import config  # noqa: E402


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_ready(port: int, timeout: float = 40.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


class Api:
    """Exposed to the UI as window.pywebview.api (native save dialog for reports)."""

    def __init__(self):
        self.window = None

    def save_text(self, filename: str, content: str):
        import webview

        name = Path(str(filename)).name or "export.txt"
        dest = self.window.create_file_dialog(webview.SAVE_DIALOG, save_filename=name)
        if not dest:
            return False
        path = dest[0] if isinstance(dest, (list, tuple)) else dest
        Path(path).write_text(content, encoding="utf-8")
        return str(path)


def fatal(msg: str):
    if sys.platform.startswith("win"):
        try:
            import ctypes

            ctypes.windll.user32.MessageBoxW(0, msg, config.APP_NAME, 0x10)
            return
        except Exception:
            pass
    print(msg, file=sys.stderr)


def main() -> int:
    import signal

    for sig in (signal.SIGINT, signal.SIGTERM):          # run atexit (stops the llama-server child)
        try:
            signal.signal(sig, lambda *_: sys.exit(0))
        except Exception:
            pass
    port = int(os.getenv("CYBER7_PORT") or 0) or free_port()
    os.environ["CYBER7_PORT"] = str(port)
    import app as server  # builds KB, ATT&CK, workspace

    threading.Thread(target=server.serve, args=("127.0.0.1", port), daemon=True).start()
    if not wait_ready(port):
        fatal("Cyber7 server failed to start.")
        return 1
    url = f"http://127.0.0.1:{port}/#t={server.TOKEN}"

    if os.getenv("CYBER7_BROWSER") != "1":
        try:
            import webview

            api = Api()
            win = webview.create_window(
                config.APP_NAME, url, width=1360, height=860, min_size=(420, 600),
                js_api=api, background_color="#0a0f16",
            )
            api.window = win
            webview.settings["ALLOW_DOWNLOADS"] = True
            store = config.data_dir() / "webview"
            store.mkdir(exist_ok=True)
            webview.start(private_mode=False, storage_path=str(store))
            return 0
        except Exception as e:  # no WebView2/GTK etc.: fall back to the browser
            print(f"Native window unavailable ({e}); opening your browser instead.", file=sys.stderr)

    import webbrowser

    webbrowser.open(url)
    print(f"Cyber7 is running at {url}\nPress Ctrl+C to quit.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
