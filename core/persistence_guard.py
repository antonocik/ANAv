"""Persistence guard: registry Run keys, Startup folders and hosts file.

The guard keeps an in-memory baseline of startup entries and the hosts file.
New entries require an Allow/Block decision; blocked entries are removed. The
hosts file is compared against a trusted baseline and restored when tampered
with, provided the process has the necessary privileges.
"""

from __future__ import annotations

import hashlib
import logging
import shutil
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import config

LOGGER = logging.getLogger(__name__)

try:
    import winreg  # type: ignore
except Exception:  # pragma: no cover - non-Windows
    winreg = None

HOSTS_BASELINE_KV = "hosts_baseline_sha256"
PROTECTED_DOMAINS = [
    "bca.co.id", "klikbca.com", "bankmandiri.co.id", "bri.co.id", "bni.co.id",
    "cimbniaga.co.id", "permata.co.id", "danamon.co.id", "panin.co.id",
    "bit.ly", "microsoft.com", "windowsupdate.com", "virustotal.com",
    "google.com", "gmail.com", "facebook.com", "instagram.com", "whatsapp.com",
    "paypal.com", "binance.com", "tokopedia.com", "shopee.co.id", "gojek.com",
]

RUN_KEYS = [
    (winreg and winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
    (winreg and winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce"),
    (winreg and winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
    (winreg and winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce"),
    (winreg and winreg.HKEY_LOCAL_MACHINE,
     r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Wow6432Node\\Run"),
    (winreg and winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKCU\\Policies\\Run"),
    (winreg and winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM\\Policies\\Run"),
]


class PersistenceGuard:
    """Watches autorun locations for new entries."""

    def __init__(self, db, cfg=None, on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
                 quarantine=None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.on_event = on_event
        self.quarantine = quarantine
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False
        self._lock = threading.RLock()
        self._baseline: Dict[str, Dict[str, Any]] = {}
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._folder_state: Dict[str, float] = {}
        self._unavailable: set = set()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def registry_available(self) -> bool:
        return winreg is not None

    def start(self) -> bool:
        with self._lock:
            if self._running:
                return True
            self._baseline = self.snapshot()
            for entry in list(self._baseline.values()):
                if self._looks_suspicious(entry):
                    self._handle_new_entry(entry)
            self._running = True
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._poll_loop,
                                            name="PersistenceGuard", daemon=True)
            self._thread.start()
        self._emit("persistence_started", entries=len(self._baseline),
                   message=f"Startup monitoring active ({len(self._baseline)} entries)")
        return True

    def stop(self) -> None:
        with self._lock:
            if not self._running:
                return
            self._running = False
            self._stop_event.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=3)
        self._emit("persistence_stopped", message="Startup monitoring stopped")

    def _poll_loop(self) -> None:
        interval = 10.0
        while not self._stop_event.wait(interval):
            try:
                self.check_once()
            except Exception:
                LOGGER.exception("Persistence check failed")

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------
    def _registry_entries(self) -> Dict[str, Dict[str, Any]]:
        entries: Dict[str, Dict[str, Any]] = {}
        if winreg is None:
            return entries
        for hive, subkey, label in RUN_KEYS:
            if hive is None:
                continue
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, index)
                        except OSError:
                            break
                        index += 1
                        command = str(value)
                        key_id = f"{label}|{name}|{self._fingerprint(command)}"
                        entries[key_id] = {
                            "id": key_id, "name": name, "command": command,
                            "location": label, "source": "registry",
                            "hive": "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM",
                            "subkey": subkey,
                        }
            except FileNotFoundError:
                continue
            except PermissionError:
                self._unavailable.add(label)
                continue
            except OSError as exc:
                LOGGER.debug("Registry read failed for %s: %s", label, exc)
                continue
        return entries

    def _startup_entries(self) -> Dict[str, Dict[str, Any]]:
        entries: Dict[str, Dict[str, Any]] = {}
        for folder in config.get_startup_folders():
            try:
                for item in folder.iterdir():
                    if not item.is_file():
                        continue
                    try:
                        stat_result = item.stat()
                    except OSError:
                        continue
                    key_id = (f"startup|{item}|{stat_result.st_mtime_ns}|"
                              f"{stat_result.st_size}")
                    entries[key_id] = {
                        "id": key_id, "name": item.name, "command": str(item),
                        "location": str(folder), "source": "startup_folder",
                        "path": str(item),
                    }
            except (PermissionError, OSError):
                continue
        return entries

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        entries: Dict[str, Dict[str, Any]] = {}
        if self.cfg.get("persistence.monitor_registry", True):
            entries.update(self._registry_entries())
        if self.cfg.get("persistence.monitor_startup_folders", True):
            entries.update(self._startup_entries())
        return entries

    # ------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------
    @staticmethod
    def _fingerprint(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]

    def check_once(self) -> None:
        current = self.snapshot()
        new_entries = [entry for key, entry in current.items() if key not in self._baseline]
        self._baseline = current
        for entry in new_entries:
            self._handle_new_entry(entry)

    @staticmethod
    def _looks_suspicious(entry: Dict[str, Any]) -> bool:
        command = str(entry.get("command", "")).lower()
        markers = ("\\temp\\", "/tmp/", "/var/tmp/", "appdata\\local\\temp",
                   "powershell", "wscript", "cscript", "mshta", "rundll32",
                   "cmd.exe /c", ".vbs", ".jse", ".wsf", ".hta")
        if any(marker in command for marker in markers):
            return True
        if entry.get("source") == "startup_folder":
            suffix = Path(str(entry.get("path", ""))).suffix.lower()
            return suffix in (".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
                              ".bat", ".cmd", ".ps1", ".scr")
        return False

    def _handle_new_entry(self, entry: Dict[str, Any]) -> None:
        decision = self.db.get_startup_decision(entry["id"], entry["location"])
        if decision == "allow":
            return
        if decision == "block":
            self._apply_block(entry, notify=False)
            return
        entry["detected_at"] = time.time()
        self._pending[entry["id"]] = entry
        self._emit("startup_new", entry=entry, level="warning",
                   message=f"New startup entry: {entry['name']}")
        if self.cfg.get("persistence.auto_block_unknown", False):
            self._apply_block(entry, notify=True)
            self._pending.pop(entry["id"], None)

    # ------------------------------------------------------------------
    # Allow / block
    # ------------------------------------------------------------------
    def apply_decision(self, entry_id: str, decision: str) -> Tuple[bool, str]:
        entry = self._pending.get(entry_id) or self._baseline.get(entry_id)
        if not entry:
            return False, "Unknown startup entry"
        decision = decision.lower()
        if decision not in ("allow", "block"):
            return False, "Decision must be allow or block"
        self.db.set_startup_decision(entry["id"], entry["location"], decision)
        self._pending.pop(entry_id, None)
        if decision == "allow":
            return True, f"Allowed {entry['name']}"
        ok, message = self._apply_block(entry, notify=True)
        return ok, message

    def _apply_block(self, entry: Dict[str, Any], notify: bool = True) -> Tuple[bool, str]:
        if entry.get("source") == "registry":
            ok, message = self._delete_registry_value(entry)
        else:
            ok, message = self._remove_startup_file(entry)
        if notify:
            self._emit("startup_blocked" if ok else "error", entry=entry,
                       message=message)
        return ok, message

    def _delete_registry_value(self, entry: Dict[str, Any]) -> Tuple[bool, str]:
        if winreg is None:
            return False, "Registry access is only available on Windows"
        hive = winreg.HKEY_CURRENT_USER if entry["hive"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        try:
            with winreg.OpenKey(hive, entry["subkey"], 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, entry["name"])
            return True, f"Removed registry startup entry {entry['name']}"
        except PermissionError:
            return False, config.admin_required_message("Blocking HKLM startup entries")
        except FileNotFoundError:
            return True, "Entry was already removed"
        except OSError as exc:
            return False, f"Could not remove registry value: {exc}"

    def _remove_startup_file(self, entry: Dict[str, Any]) -> Tuple[bool, str]:
        path = Path(entry.get("path", ""))
        if not path.exists():
            return True, "Startup file already removed"
        if self.quarantine is not None:
            result = _StartupResult(str(path), entry.get("name", "Startup entry"))
            quarantined = self.quarantine.quarantine_file(str(path), result)
            if quarantined and quarantined.get("original_removed"):
                return True, f"Quarantined startup file {path.name}"
            if quarantined:
                LOGGER.warning("Startup file was copied to quarantine but could not be removed: %s",
                               path)
        try:
            path.unlink()
            return True, f"Removed startup file {path.name}"
        except PermissionError:
            return False, config.admin_required_message("Removing startup files")
        except OSError as exc:
            return False, f"Could not remove startup file: {exc}"

    def pending_entries(self) -> List[Dict[str, Any]]:
        return list(self._pending.values())

    def status(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "entries": len(self._baseline),
            "pending": len(self._pending),
            "registry": self.registry_available,
            "restricted": sorted(self._unavailable),
        }

    def _emit(self, event_type: str, **kwargs: Any) -> None:
        payload = {"type": event_type}
        payload.update(kwargs)
        if self.on_event:
            try:
                self.on_event(payload)
            except Exception:
                LOGGER.exception("Persistence callback failed")


class HostsShield:
    """Detects and repairs tampering with the system hosts file."""

    def __init__(self, db, cfg=None, on_event: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.on_event = on_event
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False
        self._last_hash: Optional[str] = None
        self._hosts_path = config.get_hosts_path()
        self._baseline_path = config.HOSTS_BASELINE_FILE
        self._lock = threading.RLock()
        self._status_cache: Optional[Dict[str, Any]] = None
        self._status_cache_time = 0.0
        self.last_alert: Optional[Dict[str, Any]] = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def available(self) -> bool:
        return bool(self._hosts_path and self._hosts_path.exists())

    def start(self) -> bool:
        if not self.available:
            self._emit("error", message="Hosts file not found on this platform")
            return False
        with self._lock:
            if self._running:
                return True
            self._ensure_baseline()
            self._last_hash = self._current_hash()
            initial_findings = self.analyse()
            if initial_findings:
                self._emit("hosts_modified",
                           alert={"findings": initial_findings, "level": "critical"},
                           message="Hosts file already contains suspicious entries")
            self._running = True
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._poll_loop,
                                            name="HostsShield", daemon=True)
            self._thread.start()
        self._emit("hosts_started", message="Hosts file protection active")
        return True

    def stop(self) -> None:
        with self._lock:
            if not self._running:
                return
            self._running = False
            self._stop_event.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=3)
        self._emit("hosts_stopped", message="Hosts file protection stopped")

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(5.0):
            try:
                self.check_once()
            except Exception:
                LOGGER.exception("Hosts check failed")

    # ------------------------------------------------------------------
    # Baseline and checking
    # ------------------------------------------------------------------
    def _ensure_baseline(self) -> None:
        if self._baseline_path.exists() and self._baseline_path.stat().st_size > 0:
            return
        if self._hosts_path and self._hosts_path.exists():
            try:
                shutil.copy2(self._hosts_path, self._baseline_path)
                self.db.set_value(HOSTS_BASELINE_KV, self._hash_bytes(
                    self._hosts_path.read_bytes()))
            except (OSError, PermissionError) as exc:
                LOGGER.warning("Cannot create hosts baseline: %s", exc)

    def _current_hash(self) -> Optional[str]:
        if not self._hosts_path:
            return None
        try:
            return self._hash_bytes(self._hosts_path.read_bytes())
        except (OSError, PermissionError):
            return None

    @staticmethod
    def _hash_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def check_once(self) -> Optional[Dict[str, Any]]:
        if not self.available:
            return None
        current_hash = self._current_hash()
        if current_hash is None or current_hash == self._last_hash:
            return None
        previous = self._last_hash
        self._last_hash = current_hash
        findings = self.analyse()
        alert = {
            "previous_hash": previous,
            "current_hash": current_hash,
            "findings": findings,
            "level": "critical" if findings else "warning",
        }
        self.last_alert = alert
        restored = False
        if self.cfg.get("hosts.restore_on_change", True):
            restored, message = self.restore()
            alert["restored"] = restored
            alert["restore_message"] = message
        self._emit("hosts_modified", alert=alert,
                   message=("Hosts file modified" + (" and restored" if restored else "")))
        return alert

    def analyse(self) -> List[str]:
        """Return human readable findings about suspicious hosts entries."""
        findings: List[str] = []
        if not self._hosts_path:
            return findings
        try:
            content = self._hosts_path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return findings
        protected_domains = list(PROTECTED_DOMAINS)
        protected_domains.extend(
            str(item).lower() for item in (self.cfg.get("hosts.extra_hosts", []) or []))
        for line in content.splitlines():
            stripped = line.split("#", 1)[0].strip()
            if not stripped:
                continue
            parts = stripped.split()
            if len(parts) < 2:
                continue
            ip, hosts = parts[0], [item.lower() for item in parts[1:]]
            for domain in hosts:
                for protected in protected_domains:
                    if domain == protected or domain.endswith("." + protected):
                        if ip not in ("127.0.0.1", "::1", "0.0.0.0"):
                            findings.append(
                                f"{domain} redirected to {ip} (possible DNS hijack)")
        try:
            baseline = self._baseline_path.read_text(encoding="utf-8", errors="ignore")
            baseline_lines = {line.strip() for line in baseline.splitlines() if line.strip()}
            for line in content.splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#") and stripped not in baseline_lines:
                    if not any(finding.split(" ")[0] in stripped for finding in findings):
                        findings.append(f"New hosts entry: {stripped[:120]}")
        except (OSError, PermissionError):
            pass
        return findings[:20]

    def restore(self) -> Tuple[bool, str]:
        if not self._hosts_path:
            return False, "Hosts file not available"
        if not self._baseline_path.exists():
            return False, "No trusted hosts baseline is available"
        try:
            shutil.copyfile(self._baseline_path, self._hosts_path)
            self._last_hash = self._current_hash()
            return True, "Hosts file restored from baseline"
        except PermissionError:
            return False, config.admin_required_message("Restoring the hosts file")
        except OSError as exc:
            return False, f"Hosts restore failed: {exc}"

    def accept_current(self) -> Tuple[bool, str]:
        """Treat the current hosts file as the new trusted baseline."""
        if not self._hosts_path:
            return False, "Hosts file not available"
        try:
            shutil.copy2(self._hosts_path, self._baseline_path)
            self._last_hash = self._current_hash()
            if self._last_hash:
                self.db.set_value(HOSTS_BASELINE_KV, self._last_hash)
            return True, "Current hosts file saved as trusted baseline"
        except (OSError, PermissionError) as exc:
            return False, f"Could not update baseline: {exc}"

    def status(self) -> Dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if self._status_cache is not None and now - self._status_cache_time < 2.0:
                return dict(self._status_cache)
        result = {
            "running": self._running,
            "available": self.available,
            "path": str(self._hosts_path) if self._hosts_path else "",
            "findings": self.analyse() if self.available else [],
            "last_alert": self.last_alert,
        }
        with self._lock:
            self._status_cache = dict(result)
            self._status_cache_time = time.monotonic()
        return result

    def _emit(self, event_type: str, **kwargs: Any) -> None:
        payload = {"type": event_type}
        payload.update(kwargs)
        if self.on_event:
            try:
                self.on_event(payload)
            except Exception:
                LOGGER.exception("Hosts callback failed")


class _StartupResult:
    def __init__(self, path: str, name: str):
        self.path = path
        self.threat_name = f"Startup.Blocked.{name}"
        self.verdict = "suspicious"
        self.reasons = ["Blocked startup persistence entry"]
        self.sha256 = ""
        self.score = 60
