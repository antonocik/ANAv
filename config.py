"""Global configuration, platform paths and persistent user settings.

The module intentionally avoids importing any third-party package so that it can
be used by every layer of the application (core, database and UI) without
circular imports.
"""

from __future__ import annotations

import copy
import json
import os
import platform
import shutil
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Optional

APP_NAME = "An AV"
APP_VERSION = "1.0.6.1"
APP_PUBLISHER = "An AV Security"
APP_TAGLINE = "Layered endpoint security"

IS_WINDOWS = sys.platform.startswith("win")
IS_LINUX = sys.platform.startswith("linux")
IS_MACOS = sys.platform == "darwin"

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
ASSETS_DIR = BASE_DIR / "assets"
DEFAULT_SIGNATURES_FILE = DATA_DIR / "signatures.json"
DEFAULT_YARA_RULES = DATA_DIR / "rules.yar"
DEFAULT_IP_BLACKLIST = DATA_DIR / "ip_blacklist.txt"
ICON_PNG = ASSETS_DIR / "anav.png"
ICON_ICO = ASSETS_DIR / "anav.ico"


def _user_data_dir() -> Path:
    """Return a writable per-user directory for mutable state."""
    if IS_WINDOWS:
        root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        candidate = root / "AnAV"
    elif IS_MACOS:
        candidate = Path.home() / "Library" / "Application Support" / "AnAV"
    else:
        root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
        candidate = root / "an_av"
    try:
        candidate.mkdir(parents=True, exist_ok=True)
        probe = candidate / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return candidate
    except OSError:
        return Path(tempfile.gettempdir()) / "AnAV"


USER_DATA_DIR = _user_data_dir()
CONFIG_FILE = USER_DATA_DIR / "config.json"
DB_FILE = USER_DATA_DIR / "antivirus.db"
QUARANTINE_DIR = USER_DATA_DIR / "quarantine"
LOG_DIR = USER_DATA_DIR / "logs"
YARA_RULES_FILE = USER_DATA_DIR / "rules.yar"
HOSTS_BASELINE_FILE = USER_DATA_DIR / "hosts.baseline"
RUNTIME_DIR = USER_DATA_DIR / "runtime"
CLAMAV_DIR = USER_DATA_DIR / "clamav"

for _directory in (USER_DATA_DIR, QUARANTINE_DIR, LOG_DIR, RUNTIME_DIR, CLAMAV_DIR):
    try:
        _directory.mkdir(parents=True, exist_ok=True)
    except OSError:
        # A read-only home is not fatal: features that need persistence will
        # report their own errors through the UI.
        pass

# ---------------------------------------------------------------------------
# Detection tuning
# ---------------------------------------------------------------------------
SUSPICIOUS_SCORE = 40
MALICIOUS_SCORE = 70
MAX_FILE_SIZE_MB = 256
HASH_CHUNK_SIZE = 1024 * 1024
HIGH_ENTROPY_THRESHOLD = 7.2
DEFAULT_SHRED_PASSES = 3

# Executables that are interesting for static analysis.
SCANNABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".msi",
    ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".jar", ".lnk", ".inf", ".reg", ".py", ".sh", ".elf", ".apk",
    ".docm", ".xlsm", ".pptm", ".doc", ".xls", ".pdf", ".rtf", ".zip",
    ".rar", ".7z", ".iso", ".img", ".tmp",
}
DOUBLE_EXTENSION_EXECUTABLES = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".vbs", ".jar",
    ".ps1", ".hta", ".msi", ".lnk",
}
DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
    ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".avi", ".zip", ".rar",
    ".7z", ".iso", ".img",
}
SUSPICIOUS_PE_IMPORTS = {
    "virtualalloc", "virtualallocex", "virtualprotect", "writeprocessmemory",
    "createremotethread", "createremotethreadex", "openprocess",
    "setwindowshookexa", "setwindowshookexw", "getasynckeystate",
    "urldownloadtofilea", "urldownloadtofilew", "shellexecutea",
    "shellexecutew", "winexec", "cryptencrypt", "cryptgenkey",
    "isdebuggerpresent", "checkremotedebuggerpresent", "ntunmapviewofsection",
    "queueuserapc", "setthreadcontext", "ntcreatethreadex", "adjusttokenprivileges",
    "lookupprivilegevaluea", "lookupprivilegevaluew", "createprocessa",
}
PACKER_SECTION_NAMES = {b"UPX0", b"UPX1", b"UPX2", b".aspack", b".adata", b"MPRESS1", b"MPRESS2", b".petite", b".themida"}
SUSPICIOUS_SCRIPT_PATTERNS = [
    (r"powershell(\.exe)?\s+.*-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}", "PowerShell encoded command"),
    (r"frombase64string\s*\(", "Base64 payload decoding"),
    (r"downloadstring\s*\(", "Remote payload download"),
    (r"invoke-expression|iex\s*\(", "Dynamic code execution"),
    (r"mshta(\.exe)?\s+https?://", "MSHTA remote script"),
    (r"certutil(\.exe)?\s+.*-urlcache", "Certutil download abuse"),
    (r"bitsadmin(\.exe)?\s+/transfer", "Bitsadmin download abuse"),
    (r"vssadmin(\.exe)?\s+delete\s+shadows", "Shadow copy deletion"),
    (r"bcdedit(\.exe)?\s+.*recoveryenabled\s+no", "Boot recovery tampering"),
    (r"schtasks(\.exe)?\s+.*\/create", "Scheduled task persistence"),
    (r"reg\s+add\s+.*\\run\b", "Registry run key persistence"),
    (r"wmic\s+.*process\s+call\s+create", "WMI process creation"),
    (r"ntdsutil|procdump.*lsass|sekurlsa", "Credential dumping indicators"),
]
CANARY_PREFIX = ".~AV_Canary_"
RANSOM_NOTE_NAMES = (
    "readme_decrypt", "how_to_decrypt", "restore_files", "decrypt_instructions",
    "your_files_are_encrypted", "read_me_for_decrypt", "unlock_files",
)

# ---------------------------------------------------------------------------
# Default settings written to config.json on first run
# ---------------------------------------------------------------------------
DEFAULT_CONFIG: Dict[str, Any] = {
    "version": APP_VERSION,
    "theme": "aqua_glass",
    "ui": {
        "start_minimized": False,
        "close_to_tray": True,
        "show_notifications": True,
        "refresh_interval_ms": 3000,
    },
    "cloud": {
        "virustotal_enabled": False,
        "virustotal_api_key": "",
        "vt_upload_unknown": False,
        "cache_ttl_days": 7,
        "requests_per_minute": 4,
        "timeout_seconds": 15,
    },
    "scan": {
        "worker_threads": 4,
        "deep_scan": True,
        "max_file_size_mb": MAX_FILE_SIZE_MB,
        "follow_symlinks": False,
        "exclusions": [],
        "auto_quarantine": True,
        "shred_passes": DEFAULT_SHRED_PASSES,
        "quick_scan_paths": [],
        "full_scan_roots": [],
        "boot_scan_paths": [],
        "suspicious_score": SUSPICIOUS_SCORE,
        "malicious_score": MALICIOUS_SCORE,
    },
    "shields": {
        "realtime": True,
        "usb_guard": True,
        "ransomware_shield": True,
        "persistence_guard": True,
        "hosts_shield": True,
        "privacy_guard": True,
        "network_monitor": True,
    },
    "realtime": {
        "watch_paths": [],
        "scan_on_write": True,
        "max_file_size_mb": 64,
        "debounce_seconds": 1.5,
        "browser_download_guard": True,
    },
    "usb": {
        "auto_scan": True,
        "block_autorun": True,
        "prompt_before_scan": True,
        "max_files": 5000,
    },
    "ransomware": {
        "canary_dirs": [],
        "canary_count": 3,
        "burst_threshold": 3,
        "burst_window_seconds": 10,
        "kill_process": True,
    },
    "persistence": {
        "monitor_registry": True,
        "monitor_startup_folders": True,
        "auto_block_unknown": False,
    },
    "hosts": {
        "protect": True,
        "restore_on_change": True,
        "extra_hosts": [],
    },
    "privacy": {
        "webcam": True,
        "microphone": True,
        "trusted_apps": [],
        "poll_seconds": 10,
    },
    "network": {
        "blacklist_file": str(DEFAULT_IP_BLACKLIST),
        "poll_seconds": 10,
        "alert_on_blacklist": True,
        "show_system_processes": False,
    },
    "quarantine": {
        "auto_quarantine": True,
        "encrypt": True,
        "keep_days": 30,
    },
    "clamav": {
        "database_dir": str(CLAMAV_DIR),
        "download_url": "https://database.clamav.net",
        "prefer_freshclam": True,
        "auto_update": False,
        "update_hours": 24,
        "freshclam_path": "",
        "clamscan_path": "",
    },
    "smadav": {
        "hash_list_url": "",
        "auto_update": False,
    },
    "scheduler": {
        "enabled": True,
        "check_interval_seconds": 30,
        "signature_update_enabled": False,
        "signature_update_url": "",
        "yara_update_url": "",
        "signature_update_hours": 24,
    },
    "update": {
        "repository": "antonocik/ANAv",
        "allow_prerelease": False,
        "timeout_seconds": 15,
    },
    "logging": {
        "level": "INFO",
        "max_log_mb": 5,
        "keep_days": 60,
    },
}


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge ``override`` into a copy of ``base``."""
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


class ConfigManager:
    """Thread-safe JSON configuration with sensible defaults."""

    def __init__(self, path: Path = CONFIG_FILE):
        self.path = Path(path)
        self._lock = threading.RLock()
        self._data: Dict[str, Any] = copy.deepcopy(DEFAULT_CONFIG)
        self.load()

    def load(self) -> Dict[str, Any]:
        with self._lock:
            if self.path.exists():
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    if not isinstance(raw, dict):
                        raise ValueError("configuration root must be an object")
                    self._data = deep_merge(DEFAULT_CONFIG, raw)
                except (OSError, json.JSONDecodeError, ValueError, TypeError):
                    self._data = copy.deepcopy(DEFAULT_CONFIG)
            else:
                self._data = copy.deepcopy(DEFAULT_CONFIG)
                self.save()
            return self._data

    def save(self) -> bool:
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.path.with_suffix(".json.tmp")
                tmp.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
                if os.name != "nt":
                    os.chmod(tmp, 0o600)
                os.replace(tmp, self.path)
                return True
            except (OSError, TypeError, ValueError):
                return False

    def get(self, dotted_key: str, default: Any = None) -> Any:
        with self._lock:
            node: Any = self._data
            for part in dotted_key.split("."):
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            return copy.deepcopy(node) if isinstance(node, (dict, list)) else node

    def set(self, dotted_key: str, value: Any, save: bool = True) -> None:
        with self._lock:
            parts = dotted_key.split(".")
            node = self._data
            for part in parts[:-1]:
                node = node.setdefault(part, {})
                if not isinstance(node, dict):
                    raise TypeError(f"Config path '{dotted_key}' is not a mapping")
            node[parts[-1]] = value
            if save:
                self.save()

    def update(self, values: Dict[str, Any], save: bool = True) -> None:
        with self._lock:
            self._data = deep_merge(self._data, values)
            if save:
                self.save()

    def as_dict(self) -> Dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._data)


CONFIG = ConfigManager()


# ---------------------------------------------------------------------------
# Platform helpers
# ---------------------------------------------------------------------------
def is_admin() -> bool:
    """Best-effort elevation check that never raises."""
    try:
        if IS_WINDOWS:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
    except Exception:
        return False


def admin_required_message(feature: str) -> str:
    return (
        f"{feature} needs administrator privileges. "
        "Restart the application with 'Run as Administrator' to enable it."
    )


def get_hosts_path() -> Optional[Path]:
    if IS_WINDOWS:
        windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        return windir / "System32" / "drivers" / "etc" / "hosts"
    if IS_LINUX or IS_MACOS:
        return Path("/etc/hosts")
    return None


def get_startup_folders() -> list[Path]:
    folders: list[Path] = []
    if IS_WINDOWS:
        appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        programdata = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        folders.append(appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
        folders.append(programdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp")
    elif IS_LINUX:
        folders.append(Path.home() / ".config" / "autostart")
        folders.append(Path("/etc/xdg/autostart"))
    elif IS_MACOS:
        folders.append(Path.home() / "Library" / "LaunchAgents")
        folders.append(Path("/Library/LaunchAgents"))
    return [folder for folder in folders if folder.exists()]


def get_download_dirs() -> list[Path]:
    candidates = [Path.home() / "Downloads"]
    if IS_WINDOWS:
        candidates.append(Path.home() / "Desktop")
        candidates.append(Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Downloads")
    if IS_MACOS:
        candidates.append(Path.home() / "Desktop")
    seen, result = set(), []
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.exists() and resolved not in seen:
            seen.add(resolved)
            result.append(resolved)
    return result


def default_quick_scan_paths() -> list[Path]:
    home = Path.home()
    candidates = [
        Path(tempfile.gettempdir()),
        home / "Downloads",
        home / "Desktop",
        home / "Documents",
        home / "AppData" / "Roaming" if IS_WINDOWS else home / ".config",
        home / "AppData" / "Local" / "Temp" if IS_WINDOWS else Path("/var/tmp"),
    ]
    candidates.extend(get_startup_folders())
    seen, result = set(), []
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.exists() and resolved not in seen:
            seen.add(resolved)
            result.append(resolved)
    return result


def default_full_scan_roots() -> list[Path]:
    if IS_WINDOWS:
        roots = []
        for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = Path(f"{letter}:\\")
            if drive.exists():
                roots.append(drive)
        return roots
    return [Path("/")]


def default_canary_dirs() -> list[Path]:
    home = Path.home()
    candidates = [
        home / "Documents",
        home / "Desktop",
        home / "Pictures",
        home / "Music",
        home / "Videos",
    ]
    existing = [directory for directory in candidates if directory.exists()]
    return existing or [home]


def get_python_executable() -> str:
    return sys.executable or "python"


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def available_disk_space(path: Path) -> int:
    try:
        return shutil.disk_usage(str(path)).free
    except OSError:
        return 0


def platform_name() -> str:
    return f"{platform.system()} {platform.release()}"
