@echo off
REM Builds dist\Cyber7\Cyber7.exe  (needs Python 3.10-3.12 from python.org on PATH)
setlocal
cd /d "%~dp0"
if not exist .venv-build python -m venv .venv-build || goto :err
call .venv-build\Scripts\activate.bat
python -m pip install --upgrade pip || goto :err
pip install -r backend\requirements.txt pywebview pyinstaller || goto :err
echo.
echo Installing local-model runtime (llama-cpp-python, prebuilt CPU wheel)...
pip install llama-cpp-python --prefer-binary --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu
if errorlevel 1 echo [warn] llama-cpp-python not installed: the exe will work online only.
pyinstaller --noconfirm --clean cyber7.spec || goto :err
echo.
echo Done: %~dp0dist\Cyber7\Cyber7.exe
pause
exit /b 0
:err
echo Build failed.
pause
exit /b 1
