"""External llama.cpp engine: run `llama-server` as a child process.

Why: the in-process engine (llama-cpp-python) can fail on some PCs, e.g. Windows error 0xC000001D (the bundled
library uses CPU instructions your processor lacks) or models in formats newer than the bundled llama.cpp
(for example PrismML's Bonsai Q1_0, which needs PrismML's llama.cpp fork). Any `llama-server` build you choose
(official release, PrismML fork, CUDA/Vulkan build) can be used instead.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

log = logging.getLogger("cyber7.engine")
EXE = "llama-server.exe" if sys.platform.startswith("win") else "llama-server"
MAX_ENGINE_BYTES = 3 * 1024 ** 3
RELEASES_API = "https://api.github.com/repos/ggml-org/llama.cpp/releases/latest"


class EngineError(Exception):
    pass


_LIVE: List["ServerLLM"] = []
_JOB: Any = None


def _win_kill_on_close(proc) -> None:
    """Windows: put the child in a job object that is killed when Cyber7 exits (even on a crash)."""
    global _JOB
    try:
        import ctypes
        import ctypes.wintypes as w

        k = ctypes.windll.kernel32  # type: ignore[attr-defined]
        if _JOB is None:
            class BASIC(ctypes.Structure):
                _fields_ = [("a", ctypes.c_int64), ("b", ctypes.c_int64), ("LimitFlags", w.DWORD), ("c", ctypes.c_size_t),
                            ("d", ctypes.c_size_t), ("e", w.DWORD), ("f", ctypes.c_size_t), ("g", w.DWORD), ("h", w.DWORD)]

            class IOC(ctypes.Structure):
                _fields_ = [(n, ctypes.c_uint64) for n in "abcdef"]

            class EXT(ctypes.Structure):
                _fields_ = [("Basic", BASIC), ("Io", IOC), ("p", ctypes.c_size_t), ("j", ctypes.c_size_t), ("pp", ctypes.c_size_t), ("jp", ctypes.c_size_t)]

            job = k.CreateJobObjectW(None, None)
            info = EXT()
            info.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            k.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
            _JOB = job
        k.AssignProcessToJobObject(_JOB, int(proc._handle))  # type: ignore[attr-defined]
    except Exception:
        log.debug("job object setup failed", exc_info=True)


def shutdown_all() -> None:
    for e in list(_LIVE):
        e.close()


import atexit  # noqa: E402

atexit.register(shutdown_all)


# ----------------------------------------------------------------- diagnostics
def cpu_features() -> Dict[str, Any]:
    """Best-effort CPU info: used to explain illegal-instruction crashes."""
    info: Dict[str, Any] = {"avx": None, "avx2": None, "avx512": None}
    try:
        if sys.platform.startswith("win"):
            import ctypes

            f = ctypes.windll.kernel32.IsProcessorFeaturePresent  # type: ignore[attr-defined]
            info.update(avx=bool(f(39)), avx2=bool(f(40)), avx512=bool(f(41)))
        elif Path("/proc/cpuinfo").exists():
            flags = ""
            for line in Path("/proc/cpuinfo").read_text("utf-8", "ignore").splitlines():
                if line.startswith("flags"):
                    flags = line
                    break
            info.update(avx=" avx " in flags + " ", avx2=" avx2 " in flags + " ", avx512=" avx512f " in flags + " ")
    except Exception:
        pass
    return info


def cpu_summary() -> str:
    c = cpu_features()
    if all(v is None for v in c.values()):
        return ""
    yn = lambda v: "yes" if v else ("no" if v is False else "?")
    return f"CPU support: AVX {yn(c['avx'])}, AVX2 {yn(c['avx2'])}, AVX-512 {yn(c['avx512'])}"


# ------------------------------------------------------------------- locating
def _is_exe(p: Path) -> bool:
    return p.is_file() and (sys.platform.startswith("win") or os.access(p, os.X_OK))


def resolve_server(path_str: str) -> Optional[Path]:
    """Accept a file, or a folder that contains (possibly nested) llama-server."""
    if not path_str:
        return None
    p = Path(os.path.expanduser(path_str.strip().strip('"')))
    if p.is_file():
        return p if _is_exe(p) else None
    if p.is_dir():
        for cand in [p / EXE, *sorted(p.rglob(EXE))[:5]]:
            if _is_exe(cand):
                return cand
    return None


def find_server(configured: str, engine_dir: Path) -> Optional[Path]:
    for cand in (configured, str(engine_dir), os.getenv("CYBER7_LLAMA_SERVER", "")):
        r = resolve_server(cand) if cand else None
        if r:
            return r
    w = shutil.which(EXE) or shutil.which("llama-server")
    return Path(w) if w else None


# ------------------------------------------------------------------ the server
class ServerLLM:
    """Adapter with the small slice of the llama_cpp.Llama API that Cyber7 uses."""

    def __init__(self, exe: Path, model: Path, n_ctx: int, n_threads: int, n_gpu_layers: int, log_dir: Path,
                 startup_timeout: float = 600.0):
        self.exe, self.model = exe, model
        self.port = self._free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.log_path = log_dir / "llama-server.log"
        log_dir.mkdir(parents=True, exist_ok=True)
        cmd = [str(exe), "-m", str(model), "--host", "127.0.0.1", "--port", str(self.port), "-c", str(n_ctx)]
        if n_threads and n_threads > 0:
            cmd += ["-t", str(n_threads)]
        if n_gpu_layers:
            cmd += ["-ngl", str(n_gpu_layers if n_gpu_layers > 0 else 999)]
        kw: Dict[str, Any] = {}
        if sys.platform.startswith("win"):
            kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        self._logf = open(self.log_path, "wb")
        try:
            self.proc = subprocess.Popen(cmd, stdout=self._logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                         cwd=str(exe.parent), **kw)
        except OSError as e:
            self._logf.close()
            raise EngineError(f"Could not start {exe.name}: {e}")
        if sys.platform.startswith("win"):
            _win_kill_on_close(self.proc)
        _LIVE.append(self)
        self.http = httpx.Client(timeout=httpx.Timeout(900.0, connect=5.0))
        try:
            self._wait_ready(startup_timeout)
        except Exception:
            self.close()
            raise

    @staticmethod
    def _free_port() -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def _tail(self, n: int = 700) -> str:
        try:
            self._logf.flush()
            data = self.log_path.read_bytes()[-4000:].decode("utf-8", "ignore").strip().splitlines()
            return "\n".join(data[-8:])[-n:]
        except Exception:
            return ""

    def _wait_ready(self, timeout: float):
        end = time.time() + timeout
        while time.time() < end:
            code = self.proc.poll()
            if code is not None:
                hint = " (illegal CPU instruction: this llama-server build doesn't match your CPU)" if code in (3221225501, -1073741795, -4) else ""
                raise EngineError(f"{self.exe.name} exited with code {code}{hint}.\n{self._tail()}")
            try:
                r = self.http.get(self.base + "/health", timeout=2.0)
                if r.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.4)
        raise EngineError(f"{self.exe.name} did not become ready in {int(timeout)} s.\n{self._tail()}")

    # llama_cpp.Llama-compatible surface -------------------------------------------------
    def create_chat_completion(self, messages: List[Dict[str, str]], temperature: float = 0.2, max_tokens: int = 1024) -> Dict[str, Any]:
        if self.proc.poll() is not None:
            raise EngineError(f"{self.exe.name} stopped unexpectedly.\n{self._tail()}")
        r = self.http.post(self.base + "/v1/chat/completions",
                           json={"messages": messages, "temperature": temperature, "max_tokens": max_tokens, "stream": False})
        if r.status_code != 200:
            raise EngineError(f"llama-server HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    def tokenize(self, data: bytes, add_bos: bool = False, special: bool = True) -> List[int]:
        r = self.http.post(self.base + "/tokenize", json={"content": data.decode("utf-8", "ignore"), "add_special": add_bos}, timeout=20.0)
        r.raise_for_status()
        return r.json()["tokens"]

    def close(self):
        if self in _LIVE:
            _LIVE.remove(self)
        try:
            self.http.close()
        except Exception:
            pass
        try:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(8)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
        except Exception:
            pass
        try:
            self._logf.close()
        except Exception:
            pass


# -------------------------------------------------------------------- install
def pick_release_asset(release: Dict[str, Any], platform: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Choose the best CPU build from a GitHub release JSON for this OS."""
    plat = platform or ("win" if sys.platform.startswith("win") else "macos" if sys.platform == "darwin" else "ubuntu")
    import platform as _p
    arm = _p.machine().lower() in ("arm64", "aarch64")
    arch = "arm64" if arm else "x64"
    assets = [a for a in release.get("assets", []) if a.get("name", "").endswith((".zip", ".tar.gz")) and "cudart" not in a["name"]]
    prefs = {
        "win": [f"win-cpu-{arch}", f"win-avx2-{arch}", f"win-avx-{arch}", f"win-noavx-{arch}"],
        "ubuntu": [f"ubuntu-{arch}", f"ubuntu-cpu-{arch}"],
        "macos": [f"macos-{arch}"],
    }.get(plat, [])
    for pref in prefs:
        for a in assets:
            n = a["name"]
            if pref in n and not any(x in n for x in ("cuda", "vulkan", "hip", "sycl", "opencl", "kompute")):
                return a
    return None


def _check_url(url: str):
    u = urlparse(url)
    loop = u.hostname in ("127.0.0.1", "localhost")
    if u.scheme != "https" and not (u.scheme == "http" and loop):
        raise EngineError("Engine download URL must start with https://")
    if not u.hostname:
        raise EngineError("Invalid URL.")


def _safe_extract(zpath: Path, dest: Path):
    total = 0
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            total += info.file_size
            if total > MAX_ENGINE_BYTES:
                raise EngineError("Engine archive is too large.")
            target = (dest / info.filename).resolve()
            if dest.resolve() not in target.parents and target != dest.resolve():
                raise EngineError("Unsafe path in archive.")
        z.extractall(dest)
        for info in z.infolist():                      # extractall drops Unix permissions (the executable bit)
            mode = (info.external_attr >> 16) & 0o777
            if mode and not info.is_dir():
                try:
                    (dest / info.filename).chmod(mode)
                except OSError:
                    pass


def install(engine_dir: Path, url: Optional[str] = None, progress=None) -> Path:
    """Download a llama.cpp build (zip) into engine_dir and return the llama-server path."""
    with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(120.0, connect=15.0), headers={"User-Agent": "Cyber7"}) as c:
        if not url:
            try:
                rel = c.get(RELEASES_API).json()
            except Exception as e:
                raise EngineError(f"Could not reach GitHub to find the latest llama.cpp release ({e}). Paste a download URL instead, or install llama-server yourself.")
            asset = pick_release_asset(rel)
            if not asset:
                raise EngineError("No matching llama.cpp build for this system in the latest release. Paste a download URL instead.")
            url = asset["browser_download_url"]
        _check_url(url)
        if not url.lower().split("?")[0].endswith(".zip"):
            raise EngineError("Only .zip engine builds are supported. Download the .zip, extract it, and set the llama-server path instead.")
        tmp = Path(tempfile.mkdtemp(prefix="c7eng_"))
        try:
            zpath = tmp / "engine.zip"
            got = 0
            with c.stream("GET", url) as r:
                if r.status_code != 200:
                    raise EngineError(f"Download failed (HTTP {r.status_code}).")
                with open(zpath, "wb") as f:
                    for chunk in r.iter_bytes(1 << 20):
                        got += len(chunk)
                        if got > MAX_ENGINE_BYTES:
                            raise EngineError("Download too large.")
                        f.write(chunk)
                        if progress:
                            progress(got)
            stage = tmp / "x"
            stage.mkdir()
            try:
                _safe_extract(zpath, stage)
            except zipfile.BadZipFile:
                raise EngineError("Downloaded file is not a valid zip.")
            exe = resolve_server(str(stage))
            if not exe:
                raise EngineError("That archive doesn't contain llama-server. Use a llama.cpp release zip.")
            if engine_dir.exists():
                shutil.rmtree(engine_dir, ignore_errors=True)
            shutil.move(str(stage), str(engine_dir))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    found = resolve_server(str(engine_dir))
    if not found:
        raise EngineError("Install finished but llama-server was not found.")
    if not sys.platform.startswith("win"):
        found.chmod(found.stat().st_mode | 0o111)
    return found
