# Architecture

```
cyber7_desktop.py  → picks a free port, starts uvicorn thread, opens pywebview window (or browser)
backend/app.py     → FastAPI: token + Host guard, REST API, serves web/
  orchestrator.py  → chat pipeline
  tools.py         → pure functions: IOC, decode, hash, JWT, headers, Sigma, CVSS, scope, scan
  intel.py         → AttackDB (offline), CveClient (NVD 2.0 + cache)
  rag.py           → BM25 knowledge base (inverted index) + quarantine of injection-like chunks
  playbooks.py     → Defense/Offense system prompts and actions
  providers.py     → online providers (OpenAI, Gemini, Anthropic, OpenAI-compatible) + "local"
  local_llm.py     → GGUF manager (upload, import, load, generate); picks engine
  engine.py        → external llama-server child process, engine installer, CPU diagnostics
  findings.py      → engagement workspace, findings, reports
  security.py      → rate limiter, URL checks, injection patterns, secret masking
web/               → index.html, styles.css, app.js (no build step, no external requests)
```

## Chat pipeline
1. Validate mode/action.
2. **Auto-tools** on the raw input (local, deterministic): ATT&CK IDs, CVE IDs (NVD), JWT, headers, base64/PowerShell decode, IOC extraction after decoding, hash identification.
3. **Retrieve** top-k chunks from the knowledge base (query includes ATT&CK technique names).
4. **Screen**: flag prompt-injection patterns, mask secrets in anything sent to a model.
5. **Call**: targets are `[chosen provider, local GGUF]`. The prompt is sized to the model window (context, evidence, tool output, history, max tokens). On `ProviderError` or `ValueError` the next target is tried.
6. **Return**: answer, sources, tool results, flags, provider/model used, fallback info, attempts, trace.

Tool output, retrieved text and user evidence are wrapped in `<tool_results>`, `<retrieved_context>`, `<user_evidence>` and treated as untrusted data by the system prompt.

## Local engines
`auto` (default): built-in llama-cpp-python first; if it raises (for example 0xC000001D) and a llama-server exists, that failure is stored and llama-server is used from then on. `builtin` / `external` force one. llama-server is started on 127.0.0.1 on a free port with the model, context, threads and GPU layers, polled on `/health`, and stopped on unload. Engine zips are https-only and extracted with path checks.

## Trust boundaries
- Browser/window ↔ server: loopback only, bearer token on every `/api` call except `/api/health`, Host must be loopback, no CORS.
- Server ↔ online providers: only masked text leaves the machine; keys held in memory or optionally `keys.json` (mode 600).
- Server ↔ targets: only the scanner, only within the declared scope.

## Frozen build
`config.resource_dir()` returns the PyInstaller bundle dir; `web/` and `backend/kb/` are bundled as data. User data lives outside the bundle in the data directory.
