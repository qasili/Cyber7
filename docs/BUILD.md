# Building Cyber7.exe

## Option A: on Windows
1. Install Python 3.12 (64-bit) from python.org, tick "Add to PATH".
2. Double-click `build_exe.bat`. It creates a venv, installs dependencies (including the prebuilt CPU `llama-cpp-python` wheel and `pywebview`), and runs PyInstaller with `cyber7.spec`.
3. Result: `dist\Cyber7\Cyber7.exe`. Ship the whole `dist\Cyber7` folder (zip it). Expect ~200 MB.

If the llama-cpp wheel fails to install, the exe still builds and works with online providers; install it later and rebuild, or see Troubleshooting.

## Option B: GitHub Actions
Push the repo, open **Actions → build-exe → Run workflow** (or push a `v*` tag). Download the `Cyber7-windows` artifact.

## Option C: Linux/macOS
`./build_exe.sh` builds `dist/Cyber7/Cyber7`. The Linux build was verified; the Windows build uses the same spec.

## Run from source
`run.bat` / `./run.sh`, or `python cyber7_desktop.py` after `pip install -r backend/requirements.txt pywebview`.

## Tests
`pip install pytest` then `pytest -q` (45 tests, includes a real GGUF through llama.cpp). `python tools/make_tiny_gguf.py out.gguf` creates a tiny random-weight model for smoke tests (its output is gibberish by design).

## Refreshing ATT&CK data
Download `enterprise-attack.json` from the MITRE CTI repository, then `python tools/build_attack_data.py enterprise-attack.json`. It rewrites `backend/kb/attack.json` and `attack_enterprise.md`.

## Release checklist
- [ ] Bump `VERSION` in `backend/config.py` and update `CHANGELOG.md`
- [ ] `pytest -q` passes
- [ ] Build on Windows; launch the exe; upload a GGUF; Test; send a Console message
- [ ] Scan `127.0.0.1` with a scope set; export an HTML report
- [ ] Unsigned exe: expect SmartScreen. Code-sign for distribution (see below)

## Code signing
Unsigned builds trigger Windows SmartScreen and some antivirus heuristics (PyInstaller bundles are a common false positive). For distribution sign `Cyber7.exe` with an Authenticode certificate (`signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 /a Cyber7.exe`) and publish SHA-256 checksums.
