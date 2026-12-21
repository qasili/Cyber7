# Security policy

## Reporting a vulnerability
Email the maintainer (Emmanuel Asili Asamoah) with steps to reproduce. Please allow 14 days before public disclosure.

## Design notes
- Loopback-only listener, per-launch bearer token, Host validation (anti DNS-rebinding), no CORS, CSP/nosniff/frame-deny headers, request rate limit.
- Uploads are streamed to disk with size caps; GGUF files are validated by magic bytes; archives are never extracted.
- Decoder output is capped (5 MB) against decompression bombs.
- Report HTML escapes all user content.
- Scanner enforces scope server-side, independent of the UI.
- Engine installer accepts https URLs only (plain http to loopback for tests), caps size, rejects archives with unsafe paths. The downloaded binary is not signature-checked: install only from sources you trust, or select your own llama-server.
- Untrusted text is tagged and the system prompt instructs models to treat it as data. This reduces, but cannot eliminate, prompt-injection risk; review model output before acting on it.
- `keys.json` is created with owner-only permissions on POSIX; on Windows it relies on your user profile ACLs. Don't tick *Remember* on shared machines.

## Known limitations
- Local model quality varies; small models can be wrong. Verify ATT&CK/CVE claims against the tool results shown.
- CVE data needs internet; offline it serves cached entries only.
- The exe is unsigned unless you sign it.
