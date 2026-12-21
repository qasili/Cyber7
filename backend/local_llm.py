"""Cyber7 local model manager: upload / import / select / run GGUF models with llama-cpp-python.

Why this exists: when the online provider is unreachable (no internet, expired key, quota, provider outage) the
assistant can still answer from a GGUF model you downloaded yourself (Hugging Face, LM Studio, etc.) and uploaded
in the "Local models" tab. llama-cpp-python is an *optional* dependency; everything else works without it.

Copyright (c) 2026 Emmanuel Asili Asamoah. MIT License (see LICENSE).
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple

import engine as eng

log = logging.getLogger("cyber7.local")

GGUF_MAGIC = b"GGUF"
_NAME_BAD = re.compile(r"[^A-Za-z0-9._\- ]+")
DEFAULT_CFG = {"active": None, "n_ctx": 4096, "n_threads": 0, "n_gpu_layers": 0, "engine": "auto", "server_path": "", "builtin_failed": ""}
INSTALL_HINT = (
    "No local engine is available. In Models > Engine, install or select a llama-server "
    "(from a llama.cpp release), or install the built-in one: pip install llama-cpp-python."
)
_NEWFMT = re.compile(r"(q1_0|bonsai|iq1|1[- ]?bit)", re.I)


class LocalModelError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def clean_name(filename: str) -> str:
    base = os.path.basename((filename or "").replace("\\", "/")).strip()
    base = _NAME_BAD.sub("_", base).strip(" .")
    if not base.lower().endswith(".gguf"):
        raise LocalModelError("Only .gguf model files are accepted.")
    if len(base) > 160 or len(base) <= len(".gguf"):
        raise LocalModelError("Invalid file name.")
    return base


def is_gguf_file(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == GGUF_MAGIC
    except OSError:
        return False


class LocalModelManager:
    def __init__(self, data_dir: Path, max_model_gb: float = 24.0, allow_import: bool = True):
        self.dir = Path(data_dir) / "models"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.cfg_file = Path(data_dir) / "local_config.json"
        self.registry_file = self.dir / "registry.json"
        self.engine_dir = Path(data_dir) / "engine"
        self.using: str = ""
        self.max_bytes = int(max_model_gb * 1024 ** 3)
        self.allow_import = allow_import
        self.op_lock = threading.RLock()          # load / unload / infer are mutually exclusive
        self.llm: Any = None
        self.loaded_name: Optional[str] = None
        self.loaded_opts: Dict[str, Any] = {}
        self.last_error: str = ""
        self._llama_mod: Any = None
        self._llama_err: str = ""
        self.cfg: Dict[str, Any] = dict(DEFAULT_CFG)
        self.cfg.update(self._read_json(self.cfg_file, {}))

    # ------------------------------------------------------------ plumbing
    @staticmethod
    def _read_json(p: Path, default):
        try:
            return json.loads(p.read_text("utf-8"))
        except Exception:
            return default

    def _save_cfg(self):
        tmp = self.cfg_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.cfg), "utf-8")
        os.replace(tmp, self.cfg_file)

    def _registry(self) -> Dict[str, str]:
        return self._read_json(self.registry_file, {})

    def _save_registry(self, reg: Dict[str, str]):
        tmp = self.registry_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(reg), "utf-8")
        os.replace(tmp, self.registry_file)

    def runtime(self) -> Tuple[bool, str]:
        """(available, reason). Imports llama_cpp lazily so the server starts without it."""
        if self._llama_mod is not None:
            return True, ""
        if self._llama_err:
            return False, self._llama_err
        try:
            import llama_cpp  # type: ignore

            self._llama_mod = llama_cpp
            return True, ""
        except Exception as e:  # ImportError, or OSError for missing shared libs
            self._llama_err = f"llama-cpp-python is not usable here ({type(e).__name__}: {e})"
            return False, self._llama_err

    def server_exe(self) -> Optional[Path]:
        return eng.find_server(self.cfg.get("server_path") or "", self.engine_dir)

    def available(self) -> Tuple[bool, str]:
        """Can any engine be tried? (built-in importable, or a llama-server exists)."""
        mode = self.cfg.get("engine", "auto")
        ok, why = self.runtime()
        exe = self.server_exe()
        if mode == "builtin":
            return ok, why
        if mode == "external":
            return (True, "") if exe else (False, "No llama-server selected. Install one in Models > Engine.")
        if ok or exe:
            return True, ""
        return False, why

    # -------------------------------------------------------------- listing
    def _paths(self) -> Dict[str, Tuple[Path, str]]:
        out: Dict[str, Tuple[Path, str]] = {}
        for p in sorted(self.dir.glob("*.gguf")):
            if p.is_file():
                out[p.name] = (p, "uploaded")
        for name, path in self._registry().items():
            pp = Path(path)
            if pp.is_file():
                out[name] = (pp, "imported")
        return out

    def list(self) -> List[Dict[str, Any]]:
        items = []
        for name, (p, src) in self._paths().items():
            try:
                size = p.stat().st_size
            except OSError:
                continue
            items.append(
                {
                    "name": name,
                    "size": size,
                    "size_h": _human(size),
                    "source": src,
                    "active": name == self.cfg.get("active"),
                    "loaded": name == self.loaded_name,
                }
            )
        return items

    def has_active(self) -> bool:
        name = self.cfg.get("active")
        return bool(name) and name in self._paths()

    def n_ctx(self) -> int:
        return int(self.loaded_opts.get("n_ctx") or self.cfg.get("n_ctx") or 4096)

    def status(self) -> Dict[str, Any]:
        bok, bwhy = self.runtime()
        ok, why = self.available()
        exe = self.server_exe()
        ver = getattr(self._llama_mod, "__version__", "") if bok else ""
        return {
            "runtime_available": ok,
            "runtime_version": ver,
            "runtime_reason": why,
            "install_hint": "" if ok else INSTALL_HINT,
            "engine": {
                "mode": self.cfg.get("engine", "auto"),
                "using": self.using,
                "builtin_ok": bok,
                "builtin_reason": bwhy or self.cfg.get("builtin_failed") or "",
                "server_path": str(exe) if exe else "",
                "server_configured": self.cfg.get("server_path") or "",
                "cpu": eng.cpu_summary(),
            },
            "models": self.list(),
            "active": self.cfg.get("active") if self.has_active() else None,
            "loaded": self.loaded_name,
            "options": {k: self.cfg.get(k) for k in ("n_ctx", "n_threads", "n_gpu_layers")},
            "last_error": self.last_error,
            "max_model_gb": round(self.max_bytes / 1024 ** 3, 1),
            "import_allowed": self.allow_import,
            "disk_free_h": _human(shutil.disk_usage(self.dir).free),
        }

    # --------------------------------------------------------------- upload
    async def save_upload(self, filename: str, stream: AsyncIterator[bytes], declared_size: Optional[int] = None) -> Dict[str, Any]:
        name = clean_name(filename)
        if declared_size is not None:
            if declared_size > self.max_bytes:
                raise LocalModelError(f"File is {_human(declared_size)}; the limit is {_human(self.max_bytes)} (CYBER7_MAX_MODEL_GB).", 413)
            if declared_size + 256 * 1024 ** 2 > shutil.disk_usage(self.dir).free:
                raise LocalModelError(f"Not enough free disk space for {_human(declared_size)}.", 507)
        tmp = self.dir / f".{name}.part"
        total, first = 0, b""
        try:
            with open(tmp, "wb") as f:
                async for chunk in stream:
                    if not chunk:
                        continue
                    if len(first) < 4:
                        first = (first + chunk)[:4]
                        if len(first) >= 4 and first != GGUF_MAGIC:
                            raise LocalModelError("That file is not a GGUF model (bad header). Download the .gguf version of the model.")
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise LocalModelError(f"File exceeds the {_human(self.max_bytes)} limit (CYBER7_MAX_MODEL_GB).", 413)
                    f.write(chunk)
            if total < 4 or first != GGUF_MAGIC:
                raise LocalModelError("Upload was empty or is not a GGUF model.")
            with self.op_lock:
                if self.loaded_name == name:
                    self._unload_locked()
                os.replace(tmp, self.dir / name)
        except OSError as e:
            raise LocalModelError(f"Could not write the model file: {e}", 507)
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass
        log.info("local model uploaded name=%s size=%d", name, total)
        return {"name": name, "size": total, "size_h": _human(total)}

    def import_path(self, path: str) -> Dict[str, Any]:
        if not self.allow_import:
            raise LocalModelError("Importing by path is disabled on this server (set CYBER7_ALLOW_LOCAL_IMPORT=true).", 403)
        p = Path(os.path.expanduser((path or "").strip().strip('"')))
        if not p.is_absolute():
            raise LocalModelError("Enter the full path to the .gguf file, e.g. C:\\models\\model.gguf or /home/me/model.gguf.")
        if p.suffix.lower() != ".gguf" or not p.is_file():
            raise LocalModelError("No .gguf file exists at that path on the machine running Cyber7.")
        if not is_gguf_file(p):
            raise LocalModelError("That file is not a GGUF model (bad header).")
        name = clean_name(p.name)
        with self.op_lock:
            reg = self._registry()
            reg[name] = str(p.resolve())
            self._save_registry(reg)
        return {"name": name, "size": p.stat().st_size, "size_h": _human(p.stat().st_size)}

    # ---------------------------------------------------- select / unload
    def _resolve(self, name: str) -> Path:
        paths = self._paths()
        if name not in paths:
            raise LocalModelError(f"Model '{name}' was not found. Upload it first.", 404)
        return paths[name][0]

    def select(self, name: str, n_ctx: Optional[int] = None, n_threads: Optional[int] = None, n_gpu_layers: Optional[int] = None) -> Dict[str, Any]:
        """Make `name` the active model and load it now so any problem is reported immediately."""
        path = self._resolve(name)
        ok, why = self.available()
        if not ok:
            raise LocalModelError(f"{why} {INSTALL_HINT}", 501)
        opts = {
            "n_ctx": max(512, min(int(n_ctx or self.cfg.get("n_ctx") or 4096), 131072)),
            "n_threads": max(0, int(self.cfg.get("n_threads") if n_threads is None else n_threads)),
            "n_gpu_layers": int(self.cfg.get("n_gpu_layers") if n_gpu_layers is None else n_gpu_layers),
        }
        with self.op_lock:
            self._load_locked(name, path, opts)
            self.cfg.update(opts)
            self.cfg["active"] = name
            self._save_cfg()
        return {"active": name, "options": opts}

    def _load_locked(self, name: str, path: Path, opts: Dict[str, Any]):
        if self.llm is not None and self.loaded_name == name and self.loaded_opts == opts:
            return
        self._unload_locked()
        t0 = time.time()
        mode = self.cfg.get("engine", "auto")
        exe = self.server_exe()
        errors: List[str] = []
        llm, used = None, ""
        # 1) built-in engine (skipped in auto mode once it has failed on this PC and an external one exists)
        skip_builtin = mode == "external" or (mode == "auto" and self.cfg.get("builtin_failed") and exe)
        if not skip_builtin:
            ok, why = self.runtime()
            if not ok:
                errors.append(f"Built-in engine unavailable: {why}")
            else:
                try:
                    llm = self._llama_mod.Llama(model_path=str(path), n_ctx=opts["n_ctx"], n_threads=opts["n_threads"] or None,
                                                n_gpu_layers=opts["n_gpu_layers"], verbose=False)
                    used = "builtin"
                except Exception as e:
                    errors.append(f"Built-in engine could not load it: {e}")
                    if mode == "auto" and exe:
                        self.cfg["builtin_failed"] = str(e)[:300]
                        self._save_cfg()
        # 2) external llama-server
        if llm is None and mode in ("auto", "external"):
            if exe:
                try:
                    llm = eng.ServerLLM(exe, path, opts["n_ctx"], opts["n_threads"], opts["n_gpu_layers"], self.engine_dir.parent / "logs")
                    used = "external"
                except Exception as e:
                    errors.append(f"{exe.name} could not load it: {e}")
            else:
                errors.append("No llama-server found.")
        if llm is None:
            self.llm = None
            msg = " | ".join(errors)
            self.last_error = f"Could not load {name}: {msg}"
            hints = []
            cpu = eng.cpu_summary()
            if cpu:
                hints.append(cpu + ".")
            if "c00001d" in msg.lower() or "1073741795" in msg or "illegal" in msg.lower():
                hints.append("The built-in engine uses CPU instructions this processor doesn't have. Use Models > Engine to install or choose a llama-server build that matches your CPU.")
            if _NEWFMT.search(name):
                hints.append("This looks like a 1-bit/new-format model (e.g. Bonsai Q1_0). Those need the model maker's own llama.cpp build: download its llama-server and select it in Models > Engine.")
            if not exe:
                hints.append("Models > Engine > Install engine (or set the path to llama-server).")
            hints.append("Otherwise the file may be corrupt or too large for this PC's RAM.")
            raise LocalModelError(f"Could not load {name}. {msg} {' '.join(hints)}", 422)
        self.llm, self.using = llm, used
        self.loaded_name, self.loaded_opts, self.last_error = name, dict(opts), ""
        log.info("local model loaded name=%s engine=%s n_ctx=%s in %.1fs", name, used, opts["n_ctx"], time.time() - t0)

    def _unload_locked(self):
        if self.llm is not None:
            try:
                self.llm.close()
            except Exception:
                pass
        self.llm, self.loaded_name, self.loaded_opts, self.using = None, None, {}, ""

    def unload(self):
        with self.op_lock:
            self._unload_locked()

    def delete(self, name: str):
        with self.op_lock:
            paths = self._paths()
            if name not in paths:
                raise LocalModelError(f"Model '{name}' was not found.", 404)
            path, src = paths[name]
            if self.loaded_name == name:
                self._unload_locked()
            if src == "imported":                     # never delete the user's original file
                reg = self._registry()
                reg.pop(name, None)
                self._save_registry(reg)
            else:
                path.unlink(missing_ok=True)
            if self.cfg.get("active") == name:
                self.cfg["active"] = None
                self._save_cfg()

    def configure(self, **opts):
        with self.op_lock:
            for k, v in opts.items():
                if v is not None and k in ("n_ctx", "n_threads", "n_gpu_layers"):
                    self.cfg[k] = int(v)
            self._save_cfg()

    # --------------------------------------------------------------- engine
    def set_engine(self, mode: Optional[str] = None, server_path: Optional[str] = None):
        with self.op_lock:
            if mode is not None:
                if mode not in ("auto", "builtin", "external"):
                    raise LocalModelError("Engine must be auto, builtin or external.")
                self.cfg["engine"] = mode
            if server_path is not None:
                sp = server_path.strip().strip('"')
                if sp:
                    exe = eng.resolve_server(sp)
                    if not exe:
                        raise LocalModelError("No llama-server executable found at that path (give the file, or the folder that contains it).")
                    self.cfg["server_path"] = str(exe)
                else:
                    self.cfg["server_path"] = ""
            self.cfg["builtin_failed"] = ""
            self._unload_locked()
            self._save_cfg()

    def install_engine(self, url: Optional[str] = None) -> str:
        try:
            exe = eng.install(self.engine_dir, url or None)
        except eng.EngineError as e:
            raise LocalModelError(str(e), 502)
        with self.op_lock:
            self.cfg["server_path"] = str(exe)
            self.cfg["engine"] = "auto"
            self.cfg["builtin_failed"] = ""
            self._unload_locked()
            self._save_cfg()
        return str(exe)

    # ------------------------------------------------------------ inference
    def _ensure_loaded_locked(self):
        name = self.cfg.get("active")
        if not name:
            raise LocalModelError("No local model is selected. Open the Local models tab, upload a .gguf file and press Use.", 409)
        ok, why = self.available()
        if not ok:
            raise LocalModelError(f"{why} {INSTALL_HINT}", 501)
        opts = {k: self.cfg.get(k) for k in ("n_ctx", "n_threads", "n_gpu_layers")}
        opts["n_ctx"] = int(opts["n_ctx"] or 4096)
        opts["n_threads"] = int(opts["n_threads"] or 0)
        opts["n_gpu_layers"] = int(opts["n_gpu_layers"] or 0)
        self._load_locked(name, self._resolve(name), opts)

    def _count(self, text: str) -> int:
        try:
            return len(self.llm.tokenize(text.encode("utf-8", "ignore"), add_bos=False, special=True))
        except Exception:
            return len(text) // 3 + 1

    _BLOCK = re.compile(r"(<(retrieved_context|user_evidence)>\n)(.*?)(\n</\2>)", re.S)

    def _fit(self, system: str, messages: List[Dict[str, str]], max_tokens: int) -> List[Dict[str, str]]:
        """Guarantee the prompt fits the context window (the orchestrator already budgets; this is the safety net).

        Order of sacrifice: oldest history turns -> halve the retrieved context / evidence bodies (the untrusted-data
        tags are kept, so the injection defence still frames whatever remains) -> keep only the tail of the final turn.
        """
        n_ctx = self.n_ctx()
        limit = n_ctx - max_tokens - 64
        sys_cost = self._count(system) + 8
        if sys_cost > limit - 48:
            raise LocalModelError(
                f"The model's context window ({n_ctx} tokens) is too small for Cyber7's prompt. "
                "Select the model again with a larger Context (4096 or more is recommended).", 422)
        cost = lambda ms: sys_cost + sum(self._count(m["content"]) + 8 for m in ms)
        msgs = [dict(m) for m in messages]
        while len(msgs) > 1 and cost(msgs) > limit:
            msgs.pop(0)
        while len(msgs) > 1 and msgs[0]["role"] != "user":
            msgs.pop(0)

        def fits(content: str) -> bool:
            return cost(msgs[:-1] + [{"role": "user", "content": content}]) <= limit

        last = msgs[-1]["content"]
        for _ in range(16):
            if fits(last):
                break
            changed = False

            def cut(m):
                nonlocal changed
                body = m.group(3)
                if not body.strip():
                    return m.group(0)
                changed = True
                keep = body[: len(body) // 2].rstrip()
                return m.group(1) + (keep + " […]" if keep else "") + m.group(4)

            last = self._BLOCK.sub(cut, last)
            if not changed:
                break
        if not fits(last):                                 # last resort: keep the tail (task + question)
            lo, hi, marker = 0, len(last), "[…truncated to fit the model's window…]\n"
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if fits(marker + last[-mid:]):
                    lo = mid
                else:
                    hi = mid - 1
            last = marker + last[-lo:] if lo else last[-200:]
        msgs[-1]["content"] = last
        return msgs

    def chat(self, system: str, messages: List[Dict[str, str]], temperature: float = 0.2, max_tokens: int = 1024) -> str:
        with self.op_lock:
            self._ensure_loaded_locked()
            max_tokens = max(64, min(int(max_tokens), self.n_ctx() // 2))
            msgs = self._fit(system, messages, max_tokens)
            full = [{"role": "system", "content": system}] + msgs
            try:
                out = self.llm.create_chat_completion(messages=full, temperature=float(temperature), max_tokens=max_tokens)
            except Exception as first:
                # some chat templates (e.g. Gemma) have no system role: fold the system text into the first user turn
                try:
                    folded = [dict(m) for m in msgs]
                    folded[0]["content"] = f"{system}\n\n{folded[0]['content']}"
                    out = self.llm.create_chat_completion(messages=folded, temperature=float(temperature), max_tokens=max_tokens)
                except Exception:
                    self.last_error = f"Generation failed: {first}"
                    raise LocalModelError(f"The local model failed to generate: {first}", 500)
            try:
                return (out["choices"][0]["message"]["content"] or "").strip()
            except Exception:
                raise LocalModelError("Unexpected response from the local model.", 500)
