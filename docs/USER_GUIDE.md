# Cyber7 user guide

## First launch
1. Start `Cyber7.exe`. A window opens (or your browser, if WebView2 is missing).
2. Open **Models** and choose an engine (below). The chip at the top right shows the active one.
3. Pick **Defense** or **Offense** at the top, then use the **Console**.

## Models
**Local GGUF (offline).** Download a `.gguf` file from Hugging Face (3-8B instruct models in Q4_K_M or Q5_K_M suit most laptops; the file should be smaller than your free RAM). Drag it onto the drop zone, or register a file already on disk by path. Press **Use**, then **Test**. Options: context size, CPU threads, GPU layers.
**Engine.** Local models run on an engine. Cyber7 tries its built-in one first; if that doesn't work on your PC it uses `llama-server` (part of llama.cpp). In *Models > Engine* you can press **Install engine** (downloads the official CPU build into your Cyber7 data folder), paste a zip URL, or give the path to a `llama-server.exe` you already have, for example a CUDA build for your GPU, or a fork required by a special model format.
**Online API.** Choose a provider, press *List models*, select one, and paste your key. Tick *Remember on this PC* to keep the key in your Cyber7 data folder (otherwise it lasts for the session).
**Fallback.** With *fall back to local model* ticked, any online error (no network, bad key, rate limit) is answered by the loaded GGUF, and the Console says so.

## Console
Pick an action chip (Defense: Triage, Sigma rule, Hunt queries, IR playbook, Harden, Explain. Offense: Attack path, Recon plan, Analyze output, CVE assessment, Write finding, Privesc review), type a question, and use **+ Evidence** for logs, scan output, configs or encoded blobs.
- **Auto-tools** run before the model: decode base64/PowerShell, extract IOCs, look up ATT&CK IDs and CVEs, audit headers and JWTs. Their output appears under *Tool results*.
- **Knowledge** adds matching passages from the knowledge base, listed under *Sources*.
- **Save as finding** turns an answer into a finding.
- The pipeline pills show each stage and its timing.

## Tools
Indicators (IOC extraction, defang) · Decode (peel layers) · Hashes (compute, identify type) · JWT · HTTP headers (grade A-F) · Sigma lint · CVSS 3.1 · ATT&CK (offline search) · CVE (NVD, 7-day cache) · Scope & recon (TCP connect scan).

## Findings and reports
Fill in engagement name, client, tester and **scope** (one per line: CIDR, IP, host, or `*.domain`; the wildcard does not match the bare domain). Add findings with severity, status, evidence and remediation. Export a Markdown or HTML report.

## Scanning
Scope & recon refuses any target outside the scope, caps at 64 hosts, and needs the *I am authorised* box ticked. It is a plain connect scan with banner grab; it is not a replacement for Nmap.

## Knowledge
Upload `.md`, `.txt`, or other text files (up to 5 MB each) to add your own runbooks and notes. Files that contain instruction-like text aimed at the model are quarantined and listed.

## Your data
Stored in `%APPDATA%\Cyber7` (Linux `~/.local/share/cyber7`): `models/`, `workspace.json`, `settings.json`, `keys.json` (only if remembered), `user_kb.json`, `cve_cache.json`. Delete the folder to reset everything.
