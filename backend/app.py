#!/usr/bin/env python3
"""Cyber7 - offensive & defensive security workbench. Local FastAPI server behind a desktop window.

Security model: listens on 127.0.0.1 only; every /api call needs the per-launch session token; the Host header must be
a loopback name (blocks DNS-rebinding); no CORS. Run from source:  python app.py   (opens your browser with the token).
Copyright (c) 2026 Emmanuel Asili Asamoah. MIT License.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import config
import providers
import tools
from findings import SEVERITIES, STATUSES, Workspace
from intel import AttackDB, CveClient
from local_llm import LocalModelError, LocalModelManager
from orchestrator import Orchestrator, OrchestratorError
from playbooks import public as public_modes
from rag import KnowledgeBase
from security import RateLimiter

DATA_DIR = config.data_dir()
TOKEN = (os.getenv("CYBER7_TOKEN") or secrets.token_urlsafe(24)).strip()
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"} | {h.strip().lower() for h in os.getenv("CYBER7_ALLOWED_HOSTS", "").split(",") if h.strip()}
TOP_K = int(os.getenv("CYBER7_TOP_K", "4"))
MAX_UPLOAD_MB = int(os.getenv("CYBER7_MAX_UPLOAD_MB", "5"))
MAX_MODEL_GB = float(os.getenv("CYBER7_MAX_MODEL_GB", "24"))
LOCAL_MAX_TOKENS = int(os.getenv("CYBER7_LOCAL_MAX_TOKENS", "1024"))
log = logging.getLogger("cyber7")

kb = KnowledgeBase([config.KB_DIR / "localdb12.txt", config.KB_DIR / "attack_enterprise.md"], DATA_DIR / "user_kb.json")
attack = AttackDB(config.KB_DIR / "attack.json")
cve = CveClient(DATA_DIR / "cve_cache.json")
workspace = Workspace(DATA_DIR / "workspace.json")
local_models = LocalModelManager(DATA_DIR, max_model_gb=MAX_MODEL_GB, allow_import=True)
providers.attach_local(local_models)
limiter = RateLimiter(int(os.getenv("CYBER7_RATE_PER_MIN", "240")))
orchestrator = Orchestrator(kb, local_models, attack, cve, workspace, top_k=TOP_K, local_max_tokens=LOCAL_MAX_TOKENS)

SETTINGS_FILE, KEYS_FILE = DATA_DIR / "settings.json", DATA_DIR / "keys.json"
DEFAULT_SETTINGS: Dict[str, Any] = {"provider": "local", "models": {}, "base_urls": {}, "temperature": 0.2, "fallback_local": True, "mode": "defense", "use_tools": True, "use_kb": True}


def _read(p, default):
    try:
        return json.loads(p.read_text("utf-8"))
    except Exception:
        return default


def _write_private(p, obj):
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj), "utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


providers.STORED_KEYS.update({k: v for k, v in _read(KEYS_FILE, {}).items() if isinstance(v, str)})

app = FastAPI(title="Cyber7", version=config.VERSION, docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def host_guard(request: Request, call_next):
    host = (request.headers.get("host") or "").lower()
    name = host.rsplit(":", 1)[0] if not host.endswith("]") else host
    if name not in ALLOWED_HOSTS:
        return JSONResponse({"detail": "Host not allowed."}, status_code=403)
    resp = await call_next(request)
    resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                         "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"})
    return resp


async def guard(request: Request, authorization: Optional[str] = Header(default=None), x_cyber7_token: Optional[str] = Header(default=None)):
    supplied = x_cyber7_token or (authorization[7:] if authorization and authorization.lower().startswith("bearer ") else "")
    if not supplied or not hmac.compare_digest(supplied.encode(), TOKEN.encode()):
        raise HTTPException(401, "Session token missing or wrong. Relaunch Cyber7.", headers={"X-Cyber7-Session": "invalid"})
    if not limiter.allow(request.client.host if request.client else "local"):
        raise HTTPException(429, "Too many requests.")


def _status(code: int) -> int:
    """Upstream 401/403 (bad API key) must never look like a Cyber7 session failure."""
    code = int(code or 502)
    if code in (401, 403):
        return 424
    return code if 400 <= code < 600 else 502


@app.exception_handler(LocalModelError)
async def _lm(_: Request, e: LocalModelError):
    return JSONResponse({"detail": str(e)}, status_code=_status(e.status))


@app.exception_handler(OrchestratorError)
async def _oe(_: Request, e: OrchestratorError):
    return JSONResponse({"detail": str(e)}, status_code=_status(e.status))


@app.exception_handler(providers.ProviderError)
async def _pe(_: Request, e: providers.ProviderError):
    return JSONResponse({"detail": str(e)}, status_code=_status(e.status))


@app.exception_handler(ValueError)
async def _ve(_: Request, e: ValueError):
    return JSONResponse({"detail": str(e)}, status_code=400)


# ---------------------------------------------------------------- schemas
class Turn(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(max_length=12000)


class ChatRequest(BaseModel):
    message: str = Field(default="", max_length=8000)
    history: List[Turn] = Field(default_factory=list, max_length=40)
    mode: str = "defense"
    action: str = Field(default="", max_length=40)
    evidence: str = Field(default="", max_length=30000)
    provider: str = Field(default="local", max_length=40)
    model: str = Field(default="", max_length=200)
    base_url: Optional[str] = Field(default=None, max_length=300)
    temperature: float = Field(default=0.2, ge=0, le=1)
    fallback_local: bool = True
    use_tools: bool = True
    use_kb: bool = True


class Settings(BaseModel):
    provider: str = Field(default="local", max_length=40)
    models: Dict[str, str] = Field(default_factory=dict)
    base_urls: Dict[str, str] = Field(default_factory=dict)
    temperature: float = Field(default=0.2, ge=0, le=1)
    fallback_local: bool = True
    mode: str = "defense"
    use_tools: bool = True
    use_kb: bool = True


class KeyReq(BaseModel):
    provider: str
    key: str = Field(default="", max_length=400)


class ModelsReq(BaseModel):
    provider: str
    base_url: Optional[str] = None


class Text(BaseModel):
    text: str = Field(default="", max_length=400000)


class ConvertReq(BaseModel):
    method: str
    text: str = Field(default="", max_length=400000)
    decode: bool = True


class ScanReq(BaseModel):
    targets: str = Field(max_length=4000)
    ports: str = Field(default="top", max_length=300)
    authorized: bool = False
    banners: bool = True
    timeout: float = Field(default=0.8, ge=0.2, le=5)


class LocalSelect(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    n_ctx: Optional[int] = Field(default=None, ge=512, le=131072)
    n_threads: Optional[int] = Field(default=None, ge=0, le=256)
    n_gpu_layers: Optional[int] = Field(default=None, ge=-1, le=1000)


class LocalName(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class LocalImport(BaseModel):
    path: str = Field(min_length=1, max_length=1000)


class Finding(BaseModel):
    title: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    asset: Optional[str] = None
    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    attack_ids: Optional[List[str]] = None
    description: Optional[str] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    source: Optional[str] = None


class Meta(BaseModel):
    name: Optional[str] = None
    client: Optional[str] = None
    tester: Optional[str] = None
    scope: Optional[str] = None


G = [Depends(guard)]


# -------------------------------------------------------------------- core
@app.get("/api/health")
async def health():
    return {"ok": True, "app": config.APP_NAME, "version": config.VERSION}


@app.get("/api/state", dependencies=G)
async def state():
    return {
        "version": config.VERSION, "modes": public_modes(), "providers": providers.public_catalog(), "kb": kb.stats(),
        "attack": {"version": attack.version, "techniques": len(attack.techniques)}, "local": local_models.status(),
        "workspace": {"meta": workspace.meta(), "findings": len(workspace.list())}, "severities": SEVERITIES, "statuses": STATUSES,
    }


@app.post("/api/chat", dependencies=G)
async def chat(req: ChatRequest, x_provider_key: Optional[str] = Header(default=None)):
    return await orchestrator.run(req, x_provider_key)


@app.get("/api/settings", dependencies=G)
async def get_settings():
    s = {**DEFAULT_SETTINGS, **_read(SETTINGS_FILE, {})}
    return {"settings": s, "keys_saved": {k: True for k, v in providers.STORED_KEYS.items() if v}}


@app.put("/api/settings", dependencies=G)
async def put_settings(s: Settings):
    if s.provider not in providers.PROVIDERS:
        raise HTTPException(400, "Unknown provider.")
    _write_private(SETTINGS_FILE, s.model_dump())
    return {"settings": s.model_dump()}


@app.put("/api/settings/key", dependencies=G)
async def put_key(req: KeyReq):
    """Remember (or forget, with an empty key) an API key on this PC. Keys not saved here stay in memory in the UI only."""
    if req.provider not in providers.PROVIDERS or not providers.PROVIDERS[req.provider]["needs_key"]:
        raise HTTPException(400, "This provider does not use an API key.")
    if req.key.strip():
        providers.STORED_KEYS[req.provider] = req.key.strip()
    else:
        providers.STORED_KEYS.pop(req.provider, None)
    _write_private(KEYS_FILE, providers.STORED_KEYS)
    return {"keys_saved": {k: True for k in providers.STORED_KEYS}}


@app.post("/api/models", dependencies=G)
async def models(req: ModelsReq, x_provider_key: Optional[str] = Header(default=None)):
    if req.provider not in providers.PROVIDERS:
        raise HTTPException(400, "Unknown provider.")
    return {"models": await providers.list_models(req.provider, providers.resolve_key(req.provider, x_provider_key), req.base_url)}


# -------------------------------------------------------------- local GGUF
@app.get("/api/local/status", dependencies=G)
async def local_status():
    return local_models.status()


@app.put("/api/local/upload", dependencies=G)
async def local_upload(request: Request, filename: str):
    declared = request.headers.get("content-length")
    entry = await local_models.save_upload(filename, request.stream(), int(declared) if declared and declared.isdigit() else None)
    return {**entry, **local_models.status()}


@app.post("/api/local/import", dependencies=G)
async def local_import(req: LocalImport):
    entry = await asyncio.to_thread(local_models.import_path, req.path)
    return {**entry, **local_models.status()}


@app.post("/api/local/select", dependencies=G)
async def local_select(req: LocalSelect):
    await asyncio.to_thread(local_models.select, req.name, req.n_ctx, req.n_threads, req.n_gpu_layers)
    return local_models.status()


@app.post("/api/local/unload", dependencies=G)
async def local_unload():
    await asyncio.to_thread(local_models.unload)
    return local_models.status()


@app.post("/api/local/delete", dependencies=G)
async def local_delete(req: LocalName):
    await asyncio.to_thread(local_models.delete, req.name)
    return local_models.status()


class EngineReq(BaseModel):
    mode: Optional[str] = Field(default=None, max_length=12)
    server_path: Optional[str] = Field(default=None, max_length=600)


class EngineInstall(BaseModel):
    url: Optional[str] = Field(default=None, max_length=1000)


@app.post("/api/local/engine", dependencies=G)
async def local_engine(req: EngineReq):
    await asyncio.to_thread(local_models.set_engine, req.mode, req.server_path)
    return local_models.status()


@app.post("/api/local/engine/install", dependencies=G)
async def local_engine_install(req: EngineInstall):
    path = await asyncio.to_thread(local_models.install_engine, req.url)
    return {"path": path, **local_models.status()}


@app.post("/api/local/test", dependencies=G)
async def local_test():
    t0 = time.perf_counter()
    ans = await providers.complete("local", "", "", None, "You are a concise cybersecurity assistant.",
                                   [{"role": "user", "content": "In one sentence, what is the principle of least privilege?"}], temperature=0.2, max_tokens=120)
    return {"answer": ans, "model": local_models.loaded_name, "ms": int((time.perf_counter() - t0) * 1000)}


# ------------------------------------------------------------------- tools
@app.post("/api/tools/ioc", dependencies=G)
async def t_ioc(b: Text):
    return tools.extract_iocs(b.text)


@app.post("/api/tools/decode", dependencies=G)
async def t_decode(b: Text):
    return tools.decode_layers(b.text)


@app.post("/api/tools/convert", dependencies=G)
async def t_convert(b: ConvertReq):
    return {"result": tools.convert(b.method, b.text, b.decode)}


@app.post("/api/tools/hash", dependencies=G)
async def t_hash(b: Text):
    return {"digests": tools.hash_text(b.text), "identify": tools.hash_identify(b.text)}


@app.put("/api/tools/hash-file", dependencies=G)
async def t_hash_file(request: Request):
    hs = {a: hashlib.new(a) for a in ("md5", "sha1", "sha256")}
    n = 0
    async for chunk in request.stream():
        n += len(chunk)
        if n > 8 * 1024 ** 3:
            raise HTTPException(413, "File too large.")
        for h in hs.values():
            h.update(chunk)
    return {"size": n, **{a: h.hexdigest() for a, h in hs.items()}}


@app.post("/api/tools/jwt", dependencies=G)
async def t_jwt(b: Text):
    return tools.jwt_inspect(b.text)


@app.post("/api/tools/headers", dependencies=G)
async def t_headers(b: Text):
    return tools.audit_headers(b.text)


@app.post("/api/tools/sigma", dependencies=G)
async def t_sigma(b: Text):
    res = tools.lint_sigma(b.text, attack.ids())
    res["technique_names"] = {t: (attack.get(t) or {}).get("name", "unknown") for t in res.get("techniques", [])}
    return res


@app.post("/api/tools/cvss", dependencies=G)
async def t_cvss(b: Text):
    return tools.cvss31(b.text)


@app.post("/api/tools/cidr", dependencies=G)
async def t_cidr(b: Text):
    return tools.cidr_info(b.text)


@app.post("/api/tools/scope-check", dependencies=G)
async def t_scope(b: Text):
    sc = tools.Scope(workspace.meta()["scope"])
    return {"targets": [{"target": t, "in_scope": (r := await asyncio.to_thread(sc.check, t))[0], "reason": r[1]} for t in tools.expand_targets(b.text, 64)]}


@app.post("/api/tools/scan", dependencies=G)
async def t_scan(b: ScanReq):
    if not b.authorized:
        raise HTTPException(400, "Confirm you are authorised to test these targets.")
    scope = tools.Scope(workspace.meta()["scope"])
    if scope.empty():
        raise HTTPException(400, "Define the engagement scope in the Findings tab first. Scanning is limited to in-scope targets.")
    res = await tools.tcp_scan(tools.expand_targets(b.targets, 64), tools.parse_ports(b.ports), scope, timeout=b.timeout, banners=b.banners)
    log.info("scan hosts=%d open=%d skipped=%d", res["hosts_scanned"], len(res["open"]), len(res["skipped"]))
    return res


# ------------------------------------------------------------------- intel
@app.get("/api/intel/attack", dependencies=G)
async def i_attack(q: str = ""):
    return {"results": attack.search(q, 15), "version": attack.version}


@app.get("/api/intel/attack/{tid}", dependencies=G)
async def i_attack_one(tid: str):
    t = attack.get(tid)
    if not t:
        raise HTTPException(404, "Technique not found.")
    return t


@app.get("/api/intel/cve/{cid}", dependencies=G)
async def i_cve(cid: str):
    try:
        return await cve.lookup(cid)
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ConnectionError as e:
        raise HTTPException(503, str(e))


# ---------------------------------------------------------------- knowledge
@app.get("/api/kb", dependencies=G)
async def kb_stats():
    return kb.stats()


@app.post("/api/kb/upload", dependencies=G)
async def kb_upload(files: List[UploadFile] = File(...), mode: str = Form("append")):
    if mode not in ("append", "replace"):
        raise HTTPException(400, "mode must be append or replace")
    docs: List[Dict[str, str]] = []
    for f in files:
        raw = await f.read(MAX_UPLOAD_MB * 1024 * 1024 + 1)
        if len(raw) > MAX_UPLOAD_MB * 1024 * 1024:
            raise HTTPException(413, f"{f.filename} exceeds {MAX_UPLOAD_MB} MB.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", "ignore")
        docs.append({"name": os.path.basename(f.filename or "upload.txt"), "text": text})
    if not docs:
        raise HTTPException(400, "No files received.")
    res = kb.add_documents(docs, replace=(mode == "replace"))
    res.pop("_prev_quarantined", None)
    return res


@app.post("/api/kb/reset", dependencies=G)
async def kb_reset():
    kb.reset_user_docs()
    return kb.stats()


# ----------------------------------------------------------------- findings
@app.get("/api/workspace", dependencies=G)
async def ws_get():
    return {"meta": workspace.meta(), "findings": workspace.list()}


@app.put("/api/workspace/meta", dependencies=G)
async def ws_meta(m: Meta):
    return workspace.set_meta(**m.model_dump(exclude_none=True))


@app.post("/api/findings", dependencies=G)
async def f_add(f: Finding):
    return workspace.add(f.model_dump(exclude_none=True))


@app.put("/api/findings/{fid}", dependencies=G)
async def f_update(fid: str, f: Finding):
    r = workspace.update(fid, f.model_dump(exclude_none=True))
    if not r:
        raise HTTPException(404, "Finding not found.")
    return r


@app.delete("/api/findings/{fid}", dependencies=G)
async def f_delete(fid: str):
    if not workspace.delete(fid):
        raise HTTPException(404, "Finding not found.")
    return {"ok": True}


@app.get("/api/report", dependencies=G)
async def report(format: str = "md"):
    if format == "html":
        return {"filename": "cyber7-report.html", "content": workspace.html()}
    return {"filename": "cyber7-report.md", "content": workspace.markdown()}


# ---------------------------------------------------------------- static UI
class NoCacheStatic(StaticFiles):
    async def get_response(self, path, scope):
        r = await super().get_response(path, scope)
        r.headers["Cache-Control"] = "no-store"
        return r


app.mount("/", NoCacheStatic(directory=str(config.WEB_DIR), html=True), name="web")


# --------------------------------------------------------------- entrypoints
def serve(host: str = "127.0.0.1", port: int = 0):
    """Start uvicorn in the current thread (used by the desktop launcher and `python app.py`)."""
    import uvicorn

    uvicorn.run(app, host=host, port=port, log_config=None, access_log=False, log_level="warning")


if __name__ == "__main__":
    import socket
    import threading
    import webbrowser

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    port = int(os.getenv("CYBER7_PORT", "8000"))
    url = f"http://127.0.0.1:{port}/#t={TOKEN}"
    print(f"Cyber7 running. Open: {url}\n(the token changes every launch; set CYBER7_TOKEN to pin it)")
    if os.getenv("CYBER7_NO_BROWSER") != "1":
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    serve("127.0.0.1", port)
