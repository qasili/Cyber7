# Troubleshooting

| Symptom | Fix |
|---|---|
| Opens in the browser, not a window | Install the Edge WebView2 runtime (Windows 10/11 usually has it). Or set nothing: the browser mode is fully functional. |
| "Session expired" | The token changes every launch. Close the tab and relaunch Cyber7. |
| Windows SmartScreen warning | Unsigned build. *More info → Run anyway*, or sign the exe (docs/BUILD.md). |
| Antivirus flags the exe | Common PyInstaller false positive. Build it yourself, or sign and submit to your AV vendor. |
| `WinError -1073741795` / `0xC000001D` when loading a model | The built-in engine needs CPU instructions your processor lacks (see the CPU line in Models > Engine). Open **Models > Engine** and press **Install engine** (official CPU build, runs on any x64 CPU), or point it at your own `llama-server.exe`; then press **Use** again. Tick *Always use llama-server* to skip the built-in engine. |
| Bonsai / `Q1_0` / other 1-bit models won't load | These formats need the model maker's own llama.cpp build (for Bonsai: the PrismML fork, see the model page on Hugging Face). Download or build its `llama-server`, select it in **Models > Engine**, then **Use**. Official llama.cpp builds may not support them. |
| "No API key for …" / "Provider rejected the API key" | Open Models > Online API, paste the key (press *Remember on this PC* to keep it). This is a provider problem, not a Cyber7 session problem. |
| Models tab says runtime missing | `llama-cpp-python` isn't installed. `pip install llama-cpp-python --prefer-binary --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu`, then rebuild/relaunch. If no wheel exists for your Python, use Python 3.12. |
| Model fails to load | Not enough RAM, or file isn't GGUF / is a newer quant than the bundled llama.cpp. Try a smaller quant or update `llama-cpp-python`. |
| "Prompt too large" (422) | Model context is too small. Raise *context* in Models or use a model with a larger window. |
| Online provider errors, no fallback | Tick *fall back to local model* and load a GGUF. |
| Upload stalls on huge GGUF | Use *Register by path* instead of uploading; it avoids copying. |
| CVE lookup fails | Needs internet to services.nvd.nist.gov. Add `NVD_API_KEY` for fewer rate limits. Cached CVEs work offline. |
| Scan refused | Target is outside scope or the authorisation box is unticked. |
| Port in use | Set `CYBER7_PORT` or leave unset (random). |
