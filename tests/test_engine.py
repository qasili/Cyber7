import http.server
import os
import socketserver
import stat
import subprocess
import sys
import textwrap
import threading
import zipfile
from pathlib import Path

import pytest

import engine as eng

STUB = textwrap.dedent('''\
    #!{py}
    import json, sys
    from http.server import BaseHTTPRequestHandler, HTTPServer
    a = sys.argv
    port = int(a[a.index("--port") + 1])
    class H(BaseHTTPRequestHandler):
        def log_message(self, *x): pass
        def _j(self, o, c=200):
            b = json.dumps(o).encode(); self.send_response(c); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def do_GET(self):
            self._j({{"status": "ok"}}) if self.path == "/health" else self._j({{}}, 404)
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{{}}")
            if self.path == "/tokenize":
                return self._j({{"tokens": list(range(len(body["content"].split())))}})
            if self.path == "/v1/chat/completions":
                last = body["messages"][-1]["content"]
                return self._j({{"choices": [{{"message": {{"role": "assistant", "content": "STUB:" + last[-20:]}}}}]}})
            self._j({{}}, 404)
    HTTPServer(("127.0.0.1", port), H).serve_forever()
''')


def make_stub(dirpath: Path) -> Path:
    dirpath.mkdir(parents=True, exist_ok=True)
    p = dirpath / eng.EXE
    p.write_text(STUB.format(py=sys.executable))
    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return p


@pytest.fixture(scope="module")
def tiny(tmp_path_factory):
    out = tmp_path_factory.mktemp("gg") / "Bonsai-27B-Q1_0.gguf"
    subprocess.run([sys.executable, str(Path(__file__).parent.parent / "tools" / "make_tiny_gguf.py"), str(out)], check=True, capture_output=True)
    return out


@pytest.fixture()
def mgr(appmod, tmp_path, monkeypatch):
    m = appmod.local_models
    m.unload()
    old = dict(m.cfg)
    m.engine_dir = tmp_path / "engine"
    monkeypatch.delenv("CYBER7_LLAMA_SERVER", raising=False)
    monkeypatch.setattr(eng.shutil, "which", lambda *_: None)
    yield m
    m.unload()
    m.cfg.clear(); m.cfg.update(old); m._save_cfg()


@pytest.mark.skipif(sys.platform.startswith("win"), reason="stub uses a shebang script")
def test_external_engine_chat(client, mgr, tiny, tmp_path):
    stub = make_stub(tmp_path / "bin")
    assert client.post("/api/local/engine", json={"mode": "external", "server_path": str(stub)}).status_code == 200
    assert client.post("/api/local/import", json={"path": str(tiny)}).status_code == 200
    r = client.post("/api/local/select", json={"name": tiny.name, "n_ctx": 2048})
    assert r.status_code == 200, r.text
    assert r.json()["engine"]["server_path"] == str(stub)
    t = client.post("/api/local/test").json()
    assert t["answer"].startswith("STUB:"), t
    assert client.get("/api/local/status").json()["engine"]["using"] == "external"
    c = client.post("/api/chat", json={"message": "hello there", "provider": "local"})
    assert c.status_code == 200 and c.json()["answer"].startswith("STUB:") and c.json()["provider_used"] == "local"


@pytest.mark.skipif(sys.platform.startswith("win"), reason="stub uses a shebang script")
def test_auto_falls_back_when_builtin_crashes(client, mgr, tiny, tmp_path, monkeypatch):
    stub = make_stub(tmp_path / "bin")
    calls = []

    class Boom:
        __version__ = "x"

        def Llama(self, **kw):
            calls.append(1)
            raise OSError("[WinError -1073741795] Windows Error 0xc000001d")

    monkeypatch.setattr(mgr, "_llama_mod", Boom())
    client.post("/api/local/engine", json={"mode": "auto", "server_path": str(stub)})
    client.post("/api/local/import", json={"path": str(tiny)})
    assert client.post("/api/local/select", json={"name": tiny.name}).status_code == 200
    assert calls == [1]
    assert client.post("/api/local/test").json()["answer"].startswith("STUB:")
    # remembered: the broken built-in engine is not retried
    mgr.unload()
    assert client.post("/api/local/select", json={"name": tiny.name}).status_code == 200
    assert calls == [1]
    st = client.get("/api/local/status").json()["engine"]
    assert st["using"] == "external" and "c000001d" in st["builtin_reason"].lower() or st["builtin_reason"]


def test_no_engine_gives_actionable_error(client, mgr, tiny, monkeypatch):
    class Boom:
        def Llama(self, **kw):
            raise OSError("[WinError -1073741795] Windows Error 0xc000001d")

    monkeypatch.setattr(mgr, "_llama_mod", Boom())
    client.post("/api/local/engine", json={"mode": "auto", "server_path": ""})
    client.post("/api/local/import", json={"path": str(tiny)})
    r = client.post("/api/local/select", json={"name": tiny.name})
    assert r.status_code == 422
    d = r.json()["detail"]
    assert "Models > Engine" in d and "Bonsai" in d and "CPU instructions" in d


def test_bad_engine_inputs(client, mgr, tmp_path):
    assert client.post("/api/local/engine", json={"server_path": str(tmp_path / "nope.exe")}).status_code == 400
    assert client.post("/api/local/engine", json={"mode": "weird"}).status_code == 400
    assert client.post("/api/local/engine/install", json={"url": "http://evil.example/x.zip"}).status_code == 502
    assert client.post("/api/local/engine/install", json={"url": "https://x.example/engine.tar.gz"}).status_code == 502


@pytest.mark.skipif(sys.platform.startswith("win"), reason="stub uses a shebang script")
def test_install_from_zip_url(client, mgr, tmp_path):
    stub = make_stub(tmp_path / "src")
    z = tmp_path / "srv" / "llama-test-bin.zip"
    z.parent.mkdir()
    with zipfile.ZipFile(z, "w") as zf:
        zf.write(stub, "build/bin/" + eng.EXE)
    evil = tmp_path / "srv" / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../../escape.txt", "x")
    empty = tmp_path / "srv" / "empty.zip"
    with zipfile.ZipFile(empty, "w") as zf:
        zf.writestr("readme.txt", "no server here")

    class Q(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(z.parent), **k)

        def log_message(self, *a):
            pass

    srv = socketserver.TCPServer(("127.0.0.1", 0), Q)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        assert client.post("/api/local/engine/install", json={"url": base + "/evil.zip"}).status_code == 502
        assert not (tmp_path.parent / "escape.txt").exists()
        assert client.post("/api/local/engine/install", json={"url": base + "/empty.zip"}).status_code == 502
        r = client.post("/api/local/engine/install", json={"url": base + "/llama-test-bin.zip"})
        assert r.status_code == 200, r.text
        assert Path(r.json()["path"]).is_file() and eng.EXE in r.json()["path"]
        assert r.json()["engine"]["server_path"].endswith(eng.EXE)
    finally:
        srv.shutdown()


def test_pick_release_asset():
    rel = {"assets": [{"name": n, "browser_download_url": "https://x/" + n} for n in [
        "llama-b9-bin-win-cuda-12.4-x64.zip", "cudart-llama-bin-win-cuda-12.4-x64.zip", "llama-b9-bin-win-vulkan-x64.zip",
        "llama-b9-bin-win-avx2-x64.zip", "llama-b9-bin-win-cpu-x64.zip", "llama-b9-bin-ubuntu-x64.zip"]]}
    assert eng.pick_release_asset(rel, "win")["name"].endswith("win-cpu-x64.zip")
    rel["assets"] = [a for a in rel["assets"] if "cpu" not in a["name"]]
    assert eng.pick_release_asset(rel, "win")["name"].endswith("win-avx2-x64.zip")
    assert eng.pick_release_asset(rel, "ubuntu")["name"].endswith("ubuntu-x64.zip")
    assert eng.pick_release_asset({"assets": []}, "win") is None


def test_provider_401_is_not_session_expiry(client, appmod, monkeypatch):
    import providers

    async def deny(*a, **k):
        raise providers.ProviderError("Provider rejected the API key (401): bad key", 401)

    monkeypatch.setattr(providers, "complete", deny)
    r = client.post("/api/chat", json={"message": "hi", "provider": "openai", "fallback_local": False})
    assert r.status_code != 401 and "X-Cyber7-Session" not in r.headers
    assert "API key" in r.json()["detail"]
    from fastapi.testclient import TestClient
    bad = TestClient(appmod.app, headers={"Authorization": "Bearer nope"}).get("/api/state")
    assert bad.status_code == 401 and bad.headers.get("X-Cyber7-Session") == "invalid"
