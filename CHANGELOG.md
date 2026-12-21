# Changelog

## 2.0.1 (2026-12-19)
Fixes from first Windows test.
- **Fixed:** "Session expired" shown when chat hit an API-key problem. Provider 401/403 errors were mistaken for a lost session; they now return HTTP 424 with the real message. Only a genuinely wrong Cyber7 token shows the session screen.
- **Fixed:** local model failed with `WinError -1073741795` (0xC000001D, illegal CPU instruction) and could not be used. Added an **external engine**: Cyber7 can now run models through any `llama-server` build (official llama.cpp release, a model maker's fork, CUDA/Vulkan builds). In *auto* mode the built-in engine is tried first and, if it fails on your PC, Cyber7 switches to llama-server and remembers.
- New in Models: **Engine** card (path to llama-server, one-click install of the official CPU build or from a zip URL, "always use llama-server" switch, CPU feature readout).
- Clearer load errors: CPU instruction hint, and a note for 1-bit/new-format models such as Bonsai Q1_0.

## 2.0.0 (2026-12-19)
Rebuilt as a standalone desktop security workbench.
- New UI with Defense and Offense modes; five tabs: Console, Tools, Findings, Knowledge, Models.
- Single Models tab: local GGUF upload/import (llama.cpp) or an online provider, with automatic offline fallback.
- New orchestrator: deterministic auto-tools (decode, IOC, ATT&CK, CVE, JWT, headers) → BM25 retrieval → injection screen and secret masking → model call → fallback. Prompts are sized to the model's context window.
- Offline MITRE ATT&CK (Enterprise v20.1, 706 techniques) bundled and indexed.
- Ten tools, a scope-enforced TCP scanner, findings log and Markdown/HTML reports.
- Security hardening: loopback-only server, per-launch token, Host check, CSP headers.
- Windows packaging: PyInstaller spec, `build_exe.bat`, GitHub Actions build.
- Removed: PWA/Android app, Docker, legacy tabs and tools.

## 1.x
Web/PWA version with online providers and a local GGUF tab.
