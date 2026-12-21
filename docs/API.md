# Local API

Base: `http://127.0.0.1:<port>`. Every `/api/*` call except `/api/health` needs `Authorization: Bearer <token>` (or `X-Cyber7-Token`). The token is printed/passed at launch (`#t=` in the window URL) or fixed with `CYBER7_TOKEN`. Requests with a non-loopback Host are rejected.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | liveness (no token) |
| GET | `/api/state` | version, modes, providers, KB and ATT&CK status, local model, workspace |
| POST | `/api/chat` | `{message, history, mode, action, evidence, provider, model, base_url, temperature, fallback_local, use_tools, use_kb}` |
| GET/PUT | `/api/settings` · PUT `/api/settings/key` · POST `/api/models` | engine settings, keys, provider model list |
| GET | `/api/local/status` | runtime and installed models |
| PUT | `/api/local/upload?filename=` | raw-stream GGUF upload |
| POST | `/api/local/engine` · `/api/local/engine/install` | `{mode: auto/builtin/external, server_path}` · `{url?}` (https .zip, or latest official build) |
| POST | `/api/local/{import,select,unload,delete,test}` | register by path, load, unload, delete, smoke-test |
| POST | `/api/tools/{ioc,decode,convert,hash,jwt,headers,sigma,cvss,cidr,scope-check,scan}` · PUT `/api/tools/hash-file` | tools |
| GET | `/api/intel/attack?q=` · `/api/intel/attack/{id}` · `/api/intel/cve/{id}` | ATT&CK and CVE |
| GET/POST | `/api/kb` · `/api/kb/upload` · `/api/kb/reset` | knowledge base |
| GET/PUT | `/api/workspace` · `/api/workspace/meta` | engagement |
| POST/PUT/DELETE | `/api/findings[/{id}]` | findings CRUD |
| GET | `/api/report?format=md|html` | report |

Errors are JSON `{"detail": ...}`. HTTP 401 with header `X-Cyber7-Session: invalid` means the Cyber7 token is wrong. Upstream provider key problems return 424 (never 401).

## Environment variables
| Variable | Default | Meaning |
|---|---|---|
| `CYBER7_TOKEN` | random | fixed session token |
| `CYBER7_PORT` | random (desktop), 8000 (`python app.py`) | port |
| `CYBER7_DATA_DIR` | `%APPDATA%\Cyber7` | user data |
| `CYBER7_BROWSER` | unset | `1` = use browser, not native window |
| `CYBER7_NO_BROWSER` | unset | `1` = don't auto-open (`python app.py`) |
| `CYBER7_ALLOWED_HOSTS` | loopback | extra Host values (testing only) |
| `CYBER7_TOP_K` | 4 | retrieved chunks |
| `CYBER7_MAX_UPLOAD_MB` | 5 | knowledge file size |
| `CYBER7_MAX_MODEL_GB` | 24 | GGUF size cap |
| `CYBER7_LOCAL_MAX_TOKENS` | 1024 | local reply cap |
| `CYBER7_RATE_PER_MIN` | 240 | rate limit |
| `CYBER7_ALLOW_PRIVATE_URLS` | true | allow LAN/localhost provider URLs (Ollama, LM Studio) |
| `CYBER7_LLAMA_SERVER` | unset | path to a llama-server to use |
| `NVD_API_KEY` | unset | higher NVD rate limit |
| `OPENAI_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_COMPAT_API_KEY` | unset | provider keys |
