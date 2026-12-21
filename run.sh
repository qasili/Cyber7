#!/usr/bin/env bash
# Run Cyber7 from source (opens in your browser if no native window toolkit is installed).
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install -q -r backend/requirements.txt pywebview || pip install -q -r backend/requirements.txt
pip install -q llama-cpp-python --prefer-binary --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu --retries 1 --timeout 15 || echo "[note] local GGUF runtime not installed"
python cyber7_desktop.py
