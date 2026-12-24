# Cyber7 2.0: offensive and defensive security workbench

An Offensive and defensive security workbench that runs entirely on your machine. Bring a local GGUF model for fully offline use, or an online API with automatic fallback to the local model. (Windows `.exe`)

## Run it
- **Windows exe:** run `build_exe.bat` (needs Python 3.12 from python.org). Output: `dist\Cyber7\Cyber7.exe`.
  No Python on hand? Push this folder to GitHub, run the **build-exe** workflow, download the `Cyber7-windows` artifact.
- **From source:** `run.bat` (Windows) or `./run.sh`.
- Windows needs the Edge WebView2 runtime (preinstalled on Windows 10/11). Without it the app opens in your browser.

## Tabs
| Tab | What it does |
|---|---|
| Console | Chat with **Defense** or **Offense** playbooks. Auto-tools decode blobs, pull IOCs, look up ATT&CK/CVE and audit headers/JWTs before the model sees anything. |
| Tools | Indicators, Decode, Hashes, JWT, HTTP headers, Sigma lint, CVSS 3.1, ATT&CK (offline), CVE (NVD + KEV), Scope & recon. |
| Findings | Engagement scope, findings log, Markdown/HTML report export. |
| Knowledge | Add your own notes/docs to the search index. |
| Models | **The one place for models.** Drop a `.gguf` from Hugging Face, or set an online provider. |

## Models (offline fallback)
Models tab → *Local GGUF* → drop the file → **Use**. Turn on *fall back to local model* and any online failure is answered offline. Uses the built-in engine (llama-cpp-python) and, if that fails on your PC, a `llama-server` you install in *Models → Engine* (one click). Pick a model that fits RAM; 3-8B Q4/Q5 works on most laptops.

## Safety model
- Server listens on 127.0.0.1 only, with a per-launch token and Host check (blocks DNS rebinding and other local pages).
- Scanner is a plain TCP connect scan, refuses anything outside the scope you define, and needs the authorisation box ticked. Use only on systems you are authorised to test.
- Offense mode gives methodology, ATT&CK mapping, safe verification steps and detections. It does not generate working malware or weaponised exploits.
- Pasted text is treated as untrusted data: injection attempts are flagged and secrets are masked before reaching any online model.
- Data lives in `%APPDATA%\Cyber7` (models, findings, settings). API keys are stored only if you tick *Remember on this PC*.

## Develop
`pip install -r backend/requirements.txt pytest httpx` then `pytest -q`. The ATT&CK data is rebuilt with `tools/build_attack_data.py enterprise-attack.json`.

## Docs
[User guide](docs/USER_GUIDE.md) · [Build](docs/BUILD.md) · [Architecture](docs/ARCHITECTURE.md) · [API](docs/API.md) · [Security](docs/SECURITY.md) · [Responsible use](docs/RESPONSIBLE_USE.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Changelog](CHANGELOG.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

MIT licence, see `LICENSE`.
