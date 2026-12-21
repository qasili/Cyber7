"""Cyber7 paths and runtime flags (works from source and from a frozen PyInstaller build)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "Cyber7"
VERSION = "2.0.1"
FROZEN = bool(getattr(sys, "frozen", False))


def resource_dir() -> Path:
    """Folder holding web/ and backend/kb/ (the PyInstaller bundle dir when frozen)."""
    if FROZEN:
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent.parent


def data_dir() -> Path:
    """Per-user writable folder: models, findings, settings, uploaded knowledge."""
    env = os.getenv("CYBER7_DATA_DIR")
    if env:
        p = Path(env)
    elif sys.platform.startswith("win"):
        p = Path(os.getenv("APPDATA") or Path.home() / "AppData" / "Roaming") / APP_NAME
    elif sys.platform == "darwin":
        p = Path.home() / "Library" / "Application Support" / APP_NAME
    else:
        p = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local" / "share") / APP_NAME.lower()
    p.mkdir(parents=True, exist_ok=True)
    return p


WEB_DIR = resource_dir() / "web"
KB_DIR = resource_dir() / "backend" / "kb"
