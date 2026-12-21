#!/usr/bin/env bash
# Linux/macOS build (the Windows .exe must be built on Windows: build_exe.bat or the GitHub workflow).
set -e
cd "$(dirname "$0")"
python3 -m venv .venv-build && . .venv-build/bin/activate
pip install -r backend/requirements.txt pyinstaller
pip install pywebview || echo "[warn] pywebview missing: will open your browser"
pip install llama-cpp-python --prefer-binary --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu || echo "[warn] no llama-cpp"
pyinstaller --noconfirm --clean cyber7.spec
echo "Done: dist/Cyber7/Cyber7"
