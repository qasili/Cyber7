# Cyber7 2.0 — Offensive and defensive security workbench that runs entirely on your machine. 

Cyber7 2.0 is a standalone, independently developed desktop security workbench created as part of personal empirical security research into local-first triage workflows, offline/fallback language-model execution, prompt-injection/secret masking, and scoped assessment tooling.

Designed to run locally on a single workstation as a Windows `.exe` or from source, Cyber7 pairs defense and offense playbooks with offline-capable GGUF inference and automatic fallback from online APIs to local models. It was built for controlled, authorised experimentation and should only be used against targets for which the operator has explicit permission.

> **Research, archive, and responsible-use notice:** Cyber7 2.0 is an archived personal research artefact, not an actively patched product, not a blanket authorisation to test systems, and not a guarantee that every assessment action is safe or appropriate. Use it only within a documented scope and with the required approvals. Preserve scope checks and authorisation gates, review actions before execution, and comply with applicable law, organisational policy, and the terms governing each target.

## Provenance and status

Cyber7 was authored independently as an empirical research workbench rather than forked from or derived from an upstream security distribution. Empirical notes, tool outputs, and evaluation records from this codebase should be treated as point-in-time records of the 2.0 implementation.

Third-party libraries, datasets, and models used alongside Cyber7 remain governed by their respective licences and notices. Review `LICENSE` and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) before reusing or redistributing any component.

## Quick start — Windows 10/11

1. Install **Python 3.12** from `python.org` if building locally (Windows 10/11 also includes the Edge WebView2 runtime; without it, the interface falls back to your browser).
2. Build the desktop executable by running `build_exe.bat`, producing `dist\Cyber7\Cyber7.exe`.
    - If Python is not installed locally, push the repository to GitHub, run the **build-exe** workflow, and download the `Cyber7-windows` artifact.
3. Alternatively, launch directly from source using `run.bat`.
4. Open the local interface served on `127.0.0.1` using the per-launch session token.

## Linux, macOS and WSL

From the repository root, run the source launcher:

```
./run.sh
```

Local inference and offline lookups can operate without external APIs once GGUF weights and local reference datasets are in place, though remote model providers, live CVE/KEV queries, and authorised external target checks still require network access.

## First sign-in and local session handling

Cyber7 binds its local server to `127.0.0.1` only, enforces a per-launch token and `Host` header validation (mitigating DNS rebinding and cross-page local access), and stores API keys only when **Remember on this PC** is explicitly enabled. Keep local configuration and exported findings restricted to authorised operators.

## Local language models and offline fallback

Cyber7 centralises model selection in the **Models** tab, supporting local `.gguf` files (for example from Hugging Face) alongside online API providers with automatic fallback to local inference on failure:

1. Open **Models → Local GGUF**, drop the `.gguf` file, and select **Use**.
2. Enable **fall back to local model** so online provider errors degrade to local execution.
3. By default, Cyber7 uses its built-in `llama-cpp-python` engine; if that fails on the host, install/use `llama-server` under **Models → Engine**.
4. Choose a quantisation that fits available memory (3B–8B Q4/Q5 models typically suit standard laptops).

## Core capabilities

| Tab / Area | Scope and behaviour |
| --- | --- |
| **Console** | Defense and offense playbooks with pre-model auto-tools that decode blobs, extract IOCs, query ATT\&CK/CVE, and audit headers/JWTs. |
| **Tools** | Indicators, Decode, Hashes, JWT, HTTP headers, Sigma lint, CVSS 3.1, offline ATT\&CK, CVE (NVD + KEV), and Scope \& recon. |
| **Findings** | Engagement scope tracking, findings log, and Markdown/HTML report export. |
| **Knowledge** | Local notes and documents indexed for search. |
| **Models** | Unified `.gguf` and online-provider management with offline fallback. |

## Safety model and research use

- **Scope and authorisation:** The scanner performs a plain TCP connect scan, rejects targets outside the defined scope, and requires explicit authorisation confirmation.
- **Playbook boundaries:** Offense mode focuses on methodology, ATT\&CK mapping, safe verification steps, and detections rather than generating working malware or weaponised exploits.
- **Untrusted input handling:** Pasted text is treated as untrusted—injection attempts are flagged and secrets are masked before dispatch to any online model.

For empirical write-ups, document the exact build/commit, model quantisation, fallback behaviour, scope exclusions, and any limitations affecting reproducibility.

## Data and persistence

Application state—including models, findings, and settings—is stored under `%APPDATA%\Cyber7` on Windows. Back up or sanitise exported reports before sharing, as captured indicators and notes may contain sensitive operational details.

## Development and verification

Install test dependencies and run the test suite:

```
pip install -r backend/requirements.txt pytest httpx
pytest -q
```

Rebuild ATT\&CK reference data from an enterprise bundle when needed:

```
python tools/build_attack_data.py enterprise-attack.json
```

When reporting results from this archived build, distinguish between implemented code paths, enabled UI/engine options, and behaviours empirically verified on the test host.

## Documentation and licence

- [User guide](docs/USER_GUIDE.md)
- [Build](docs/BUILD.md)
- [Architecture](docs/ARCHITECTURE.md)
- [API](docs/API.md)
- [Security](docs/SECURITY.md)
- [Responsible use](docs/RESPONSIBLE_USE.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Changelog](CHANGELOG.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

MIT licence — see `LICENSE`.
