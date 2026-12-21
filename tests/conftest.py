"""Fixture bersama untuk tes AI Sentinel.

Variabel lingkungan harus diset sebelum ``sentinel.config`` diimpor, jadi
modul ini menetapkannya di level atas (conftest dimuat lebih dulu oleh pytest).
"""

from __future__ import annotations

import os
import tempfile

os.environ.setdefault("SENTINEL_DB", os.path.join(tempfile.mkdtemp(), "test.db"))
os.environ["SENTINEL_SIMULATOR"] = "0"

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def client():
    from sentinel.main import app

    with TestClient(app) as test_client:
        yield test_client
