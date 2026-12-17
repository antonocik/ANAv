"""Webcam and microphone access monitor.

Windows: reads the per-application privacy consent store, where an app that is
currently capturing has ``LastUsedTimeStop == 0``.

Linux: inspects open file descriptors for ``/dev/video*`` and
``/dev/snd/pcm*`` devices. macOS has no reliable unprivileged API, so the guard
reports itself as unavailable instead of failing.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set

import config

LOGGER = logging.getLogger(__name__)

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

try:
    import winreg  # type: ignore
except Exception:  # pragma: no cover
    winreg = None

CONSENT_ROOT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
SYSTEM_APPS = {
    "svchost.exe", "systemsettings.exe", "registry", "audiodg.exe", "dwm.exe",
    "explorer.exe", "searchapp.exe", "startmenuexperiencehost.exe",
    "shellexperiencehost.exe", "applicationframehost.exe", "runtimebroker.exe",
}


class PrivacyGuard:
    def __init__(self, db, cfg=None, on_event: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.on_event = on_event
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False
        self._lock = threading.RLock()
        self._active: Set[str] = set()
        self._last_alert: Dict[str, float] = {}
        self._latest: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def available(self) -> bool:
        return winreg is not None or (config.IS_LINUX and psutil is not None)

    def start(self) -> bool:
        if not self.available:
            self._emit("error", message="Webcam/microphone monitoring is not available on this platform")
            return False
        with self._lock:
            if self._running:
                return True
            self._running = True
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._poll_loop,
                                            name="PrivacyGuard", daemon=True)
            self._thread.start()
        self._emit("privacy_started", message="Camera and microphone monitoring active")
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
        self._emit("privacy_stopped", message="Camera and microphone monitoring stopped")

    def _poll_loop(self) -> None:
        interval = max(5, int(self.cfg.get("privacy.poll_seconds", 10)))
        while not self._stop_event.wait(interval):
            try:
                self.check_once()
            except Exception:
                LOGGER.exception("Privacy guard check failed")

    # ------------------------------------------------------------------
    # Checks
    # ------------------------------------------------------------------
    def check_once(self) -> List[Dict[str, Any]]:
        active: List[Dict[str, Any]] = []
        if winreg is not None:
            if self.cfg.get("privacy.webcam", True):
                active.extend(self._windows_consent("webcam"))
            if self.cfg.get("privacy.microphone", True):
                active.extend(self._windows_consent("microphone"))
        elif config.IS_LINUX and psutil is not None:
            active.extend(self._linux_device_users())

        self._latest = active
        current = {entry["key"] for entry in active}
        trusted = list(self.cfg.get("privacy.trusted_apps", []) or [])
        for entry in active:
            key = entry["key"]
            if self._is_trusted(entry, trusted) or entry["name"].lower() in SYSTEM_APPS:
                continue
            now = time.monotonic()
            if key not in self._active or now - self._last_alert.get(key, 0) > 300:
                self._last_alert[key] = now
                self._emit("privacy_access", entry=entry, level="warning",
                           message=f"{entry['name']} is using the {entry['device']}")
        self._active = current
        return active

    def _windows_consent(self, device: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for hive, hive_label in ((winreg.HKEY_CURRENT_USER, "HKCU"),
                                 (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            root = f"{CONSENT_ROOT}\\{device}"
            try:
                with winreg.OpenKey(hive, root, 0, winreg.KEY_READ) as key:
                    for subkey_name in self._subkeys(key):
                        entry = self._read_consent_entry(hive, f"{root}\\{subkey_name}",
                                                         subkey_name, device, hive_label)
                        if entry:
                            results.append(entry)
                        if subkey_name.lower() == "nonpackaged":
                            try:
                                with winreg.OpenKey(hive, f"{root}\\{subkey_name}", 0,
                                                    winreg.KEY_READ) as nested:
                                    for nested_name in self._subkeys(nested):
                                        nested_entry = self._read_consent_entry(
                                            hive, f"{root}\\{subkey_name}\\{nested_name}",
                                            nested_name, device, hive_label)
                                        if nested_entry:
                                            results.append(nested_entry)
                            except OSError:
                                continue
            except FileNotFoundError:
                continue
            except PermissionError:
                LOGGER.debug("Consent store access denied for %s", root)
            except OSError as exc:
                LOGGER.debug("Consent store error for %s: %s", root, exc)
        return results

    @staticmethod
    def _subkeys(key) -> List[str]:
        names = []
        index = 0
        while True:
            try:
                names.append(winreg.EnumKey(key, index))
            except OSError:
                break
            index += 1
        return names

    def _read_consent_entry(self, hive, path: str, raw_name: str, device: str,
                            hive_label: str) -> Optional[Dict[str, Any]]:
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
                try:
                    start, _ = winreg.QueryValueEx(key, "LastUsedTimeStart")
                    stop, _ = winreg.QueryValueEx(key, "LastUsedTimeStop")
                except FileNotFoundError:
                    return None
        except (OSError, PermissionError):
            return None
        try:
            start, stop = int(start or 0), int(stop or 0)
        except (TypeError, ValueError):
            return None
        if start == 0 or stop != 0:
            return None
        display = raw_name.replace("#", "\\")
        name = os.path.basename(display) or display
        return {
            "key": f"{device}|{hive_label}|{raw_name}",
            "name": name,
            "path": display,
            "device": device,
            "source": f"registry:{hive_label}",
            "started": start,
        }

    def _linux_device_users(self) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        if psutil is None:
            return results
        for process in psutil.process_iter(["pid", "name", "exe"]):
            try:
                for handle in process.open_files():
                    handle_path = getattr(handle, "path", "")
                    if handle_path.startswith("/dev/video"):
                        device = "webcam"
                    elif handle_path.startswith("/dev/snd/pcm"):
                        device = "microphone"
                    else:
                        continue
                    results.append({
                        "key": f"{device}|{process.pid}|{handle_path}",
                        "name": process.info.get("name") or f"pid {process.pid}",
                        "path": process.info.get("exe") or "",
                        "device": device,
                        "source": "open_files",
                        "pid": process.pid,
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        return results

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    @staticmethod
    def _is_trusted(entry: Dict[str, Any], trusted: List[str]) -> bool:
        """Match either the consent-store key or the display name.

        The UI stores the process name while the consent store uses an opaque
        key, so both forms must be accepted for a trust decision to take effect.
        """
        values = {str(item).strip().lower() for item in trusted if str(item).strip()}
        return (str(entry.get("key", "")).lower() in values
                or str(entry.get("name", "")).lower() in values)

    def trust(self, name: str) -> None:
        name = str(name).strip()
        if not name:
            return
        trusted = list(self.cfg.get("privacy.trusted_apps", []) or [])
        if not any(str(item).lower() == name.lower() for item in trusted):
            trusted.append(name)
            self.cfg.set("privacy.trusted_apps", trusted)

    def untrust(self, name: str) -> None:
        trusted = [item for item in (self.cfg.get("privacy.trusted_apps", []) or [])
                   if str(item).lower() != str(name).strip().lower()]
        self.cfg.set("privacy.trusted_apps", trusted)

    def status(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "available": self.available,
            "active": list(self._latest),
            "trusted": list(self.cfg.get("privacy.trusted_apps", []) or []),
        }

    def _emit(self, event_type: str, **kwargs: Any) -> None:
        payload = {"type": event_type}
        payload.update(kwargs)
        if self.on_event:
            try:
                self.on_event(payload)
            except Exception:
                LOGGER.exception("Privacy callback failed")
