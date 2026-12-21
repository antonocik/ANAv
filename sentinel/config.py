import os
import sys
from dataclasses import dataclass


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def user_data_dir() -> str:
    r"""Folder tulis-per-user.

    EXE dipasang di ``C:\Program Files\An AV`` dan shortcut berjalan dengan
    working directory folder itu, yang tidak bisa ditulis user biasa. Menyimpan
    SQLite di sana membuat proses gagal start, jadi state selalu ditaruh di
    folder milik user.
    """
    override = os.environ.get("SENTINEL_DATA_DIR")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return os.path.join(base, "AnAV")
    elif sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/AnAV")
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "anav")


def default_database_path() -> str:
    return os.environ.get("SENTINEL_DB") or os.path.join(user_data_dir(), "sentinel.db")


@dataclass
class Settings:
    risk_block_threshold: float = _env_float("SENTINEL_BLOCK_THRESHOLD", 0.85)
    risk_alert_threshold: float = _env_float("SENTINEL_ALERT_THRESHOLD", 0.55)
    auto_block_enabled: bool = _env_bool("SENTINEL_AUTO_BLOCK", True)
    auto_block_minutes: int = _env_int("SENTINEL_BLOCK_MINUTES", 15)
    max_auto_blocks: int = _env_int("SENTINEL_MAX_BLOCKS", 64)
    event_buffer: int = _env_int("SENTINEL_EVENT_BUFFER", 4000)
    detection_buffer: int = _env_int("SENTINEL_DETECTION_BUFFER", 1500)
    model_learning_rate: float = _env_float("SENTINEL_LEARNING_RATE", 0.05)
    simulator_enabled: bool = _env_bool("SENTINEL_SIMULATOR", True)
    simulator_interval: float = _env_float("SENTINEL_SIM_INTERVAL", 1.2)
    database_path: str = default_database_path()


settings = Settings()

RULE_WEIGHTS = {"low": 0.3, "medium": 0.55, "high": 0.8, "critical": 1.0}

SEVERITY_ORDER = ["low", "medium", "high", "critical"]
