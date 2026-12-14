"""Pytest configuration: project root on sys.path + temp data isolation."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Isolate all runtime data per test session (never touch a real ./data dir)
os.environ.setdefault("DATA_DIR", str(ROOT / "data_test"))

import pytest  # noqa: E402


@pytest.fixture()
def temp_db(tmp_path):
    """A throwaway Repository for unit tests."""
    from app.db.repository import Repository
    return Repository(tmp_path / "test.db")
