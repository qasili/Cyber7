# Contributing
- `pip install -r backend/requirements.txt pytest` and run `pytest -q` before any PR.
- Keep tools in `backend/tools.py` pure (no I/O) and add a test for each.
- UI is plain HTML/CSS/JS; no build step and no external network requests.
- Offense features: methodology and detection only; no weaponised payloads.
