# PyInstaller spec: pyinstaller --noconfirm cyber7.spec
from PyInstaller.utils.hooks import collect_all, collect_submodules
import sys

datas = [("web", "web"), ("backend/kb", "backend/kb")]
binaries, hidden = [], ["multipart", "yaml", "h11", "httptools", "websockets"]
hidden += collect_submodules("uvicorn")

for pkg in ("llama_cpp", "webview"):
    try:
        d, b, h = collect_all(pkg)
        datas += d; binaries += b; hidden += h
    except Exception:
        print(f"[spec] optional package missing: {pkg}")

a = Analysis(
    ["cyber7_desktop.py"],
    pathex=["backend"],
    binaries=binaries, datas=datas, hiddenimports=hidden,
    excludes=["tkinter", "matplotlib", "pytest", "IPython"],
)
pyz = PYZ(a.pure)
console = False if sys.platform.startswith("win") else True
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="Cyber7", console=console, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name="Cyber7")
