"""Penyimpanan state harus tahan dijalankan dari folder read-only.

Kasus nyata: `AnAV-Sentinel.exe` dipasang di `C:\\Program Files\\An AV` dan
shortcut Start Menu memakai `WorkingDir: {app}`. Database default dulu
`data/sentinel.db` relatif, sehingga `os.makedirs("data")` melempar
PermissionError dan EXE mati sebelum sempat melayani HTTP.
"""

from __future__ import annotations

import os
import sys

import pytest

from sentinel import config
from sentinel.store import Store

# os.geteuid hanya ada di POSIX; jangan dipanggil saat dekorator dievaluasi di Windows.
_IS_ROOT = getattr(os, "geteuid", lambda: -1)() == 0


def test_default_database_path_is_per_user(monkeypatch):
    monkeypatch.delenv("SENTINEL_DB", raising=False)
    path = config.default_database_path()
    assert os.path.isabs(path)
    assert path.endswith("sentinel.db")
    assert os.path.dirname(path) == config.user_data_dir()


def test_data_dir_can_be_overridden(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "state"))
    assert config.user_data_dir() == str(tmp_path / "state")
    monkeypatch.delenv("SENTINEL_DB", raising=False)
    assert config.default_database_path() == str(tmp_path / "state" / "sentinel.db")


def test_store_uses_configured_path(monkeypatch, tmp_path):
    target = tmp_path / "nested" / "sentinel.db"
    monkeypatch.setattr("sentinel.store.settings.database_path", str(target))
    store = Store()
    try:
        assert store._db is not None
        assert store._db_note is None
        assert target.exists()
    finally:
        if store._db is not None:
            store._db.close()


@pytest.mark.skipif(os.name == "nt", reason="izin folder di Windows berbeda")
@pytest.mark.skipif(_IS_ROOT, reason="root menembus izin folder")
def test_store_falls_back_when_directory_is_read_only(monkeypatch, tmp_path, capsys):
    locked = tmp_path / "Program Files" / "An AV"
    locked.mkdir(parents=True)
    os.chmod(locked, 0o555)
    monkeypatch.setattr("sentinel.store.settings.database_path",
                        str(locked / "data" / "sentinel.db"))
    try:
        store = Store()
        try:
            assert store._db is not None, "Store harus tetap hidup dengan database cadangan"
            assert store._db_note is not None
            assert "cadangan" in store._db_note
            assert "[sentinel]" in capsys.readouterr().err
        finally:
            if store._db is not None:
                store._db.close()
    finally:
        os.chmod(locked, 0o755)


def test_startup_failure_message_is_actionable(capsys):
    from sentinel.__main__ import _report_startup_failure

    _report_startup_failure("127.0.0.1", 8770, 1, "address already in use")
    err = capsys.readouterr().err
    assert "--port 8771" in err
    assert "8770" in err


def test_import_failure_message_does_not_blame_the_port(capsys):
    from sentinel.__main__ import _report_startup_failure

    _report_startup_failure("127.0.0.1", 8770, 3, "Could not import module")
    err = capsys.readouterr().err
    assert "gagal dimuat" in err
    assert "--port 8771" not in err


def test_main_entry_point_loads_the_app_object():
    from sentinel.__main__ import _load_app

    assert _load_app().__class__.__name__ == "FastAPI"


def test_module_entry_point_exposes_main():
    from sentinel.__main__ import main

    assert callable(main)
    assert sys.modules["sentinel.__main__"] is not None
