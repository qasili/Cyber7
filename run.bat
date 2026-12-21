@echo off
REM Run Cyber7 from source (no build). Needs Python 3.10-3.12.
cd /d "%~dp0"
if not exist .venv python -m venv .venv
call .venv\Scripts\activate.bat
pip install -q -r backend\requirements.txt pywebview
pip install -q llama-cpp-python --prefer-binary --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu --retries 1 --timeout 15
python cyber7_desktop.py
