import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
os.environ["CYBER7_DATA_DIR"] = tempfile.mkdtemp(prefix="cyber7-test-")
os.environ["CYBER7_TOKEN"] = "test-token"
os.environ["CYBER7_ALLOWED_HOSTS"] = "testserver"
os.environ["CYBER7_RATE_PER_MIN"] = "100000"

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def appmod():
    import app
    return app


@pytest.fixture()
def client(appmod):
    c = TestClient(appmod.app, headers={"Authorization": "Bearer test-token"})
    return c
