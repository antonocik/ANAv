"""Anti-ransomware canary (honeypot) shield.

Hidden canary files are planted in the user's important folders. Any process
that modifies, deletes or encrypts them is treated as hostile: the shield
identifies the culprit through open file handles and (when enabled) terminates
it immediately, then raises a critical alert.

A secondary heuristic watches for mass file deletions inside the protected
folders even if the canaries themselves are untouched.
"""

from __future__ import annotations

import logging
import os
import secrets
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import config

LOGGER = logging.getLogger(__name__)

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    WATCHDOG_AVAILABLE = True
except Exception:  # pragma: no cover
    FileSystemEventHandler = object  # type: ignore
    Observer = None  # type: ignore
    WATCHDOG_AVAILABLE = False

CANARY_KV_KEY = "canary_files"
CANARY_PREFIX = config.CANARY_PREFIX
CANARY_MARKER = b"ANTIVIRUS-ULTIMATE-CANARY-DO-NOT-ENCRYPT"
MASS_DELETE_THRESHOLD = 20
MASS_DELETE_WINDOW = 5.0


class _CanaryHandler(FileSystemEventHandler):
    def __init__(self, shield: "RansomwareShield"):
        self.shield = shield

    def _handle(self, path: str, kind: str) -> None:
        self.shield._on_fs_event(path, kind)

    def on_modified(self, event) -> None:
        if not event.is_directory:
            self._handle(event.src_path, "modified")

    def on_deleted(self, event) -> None:
        if not event.is_directory:
            self._handle(event.src_path, "deleted")

    def on_moved(self, event) -> None:
        if not event.is_directory:
            self._handle(getattr(event, "src_path", ""), "moved")
            self._handle(getattr(event, "dest_path", ""), "moved")


class RansomwareShield:
    def __init__(self, db, cfg=None, on_event: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.on_event = on_event

        self._observer: Optional[Any] = None
        self._running = False
        self._lock = threading.RLock()
        self._canaries: Set[str] = set()
        self._events: deque = deque(maxlen=200)
        self._deletions: deque = deque(maxlen=200)
        self._suppress_until = 0.0
        self._last_trigger = 0.0
        self._poll_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._protected_dirs: List[str] = []
        self._integrity: Dict[str, float] = {}

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def canaries(self) -> List[str]:
        return sorted(self._canaries)

    def protected_dirs(self) -> List[str]:
        configured = self.cfg.get("ransomware.canary_dirs", []) or []
        candidates = ([Path(path).expanduser() for path in configured] if configured
                      else config.default_canary_dirs())
        result, seen = [], set()
        for candidate in candidates:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved.is_dir() and str(resolved) not in seen:
                seen.add(str(resolved))
                result.append(str(resolved))
        return result

    def start(self) -> bool:
        with self._lock:
            if self._running:
                return True
            self._protected_dirs = self.protected_dirs()
            if not self._protected_dirs:
                self._emit("error", message="No writable folders available for canary protection")
                return False
            self.deploy_canaries()
            if not self._canaries:
                self._emit("error", message="No canary file could be created")
                return False
            if WATCHDOG_AVAILABLE:
                self._observer = Observer(timeout=1)
                handler = _CanaryHandler(self)
                scheduled = 0
                for directory in self._protected_dirs:
                    try:
                        self._observer.schedule(handler, directory, recursive=True)
                        scheduled += 1
                    except (OSError, PermissionError) as exc:
                        LOGGER.warning("Cannot watch %s: %s", directory, exc)
                if scheduled:
                    self._observer.daemon = True
                    self._observer.start()
                else:
                    self._observer = None
            self._stop_event.clear()
            self._running = True
            self._poll_thread = threading.Thread(target=self._poll_loop,
                                                 name="RansomwareShield", daemon=True)
            self._poll_thread.start()
        self._emit("ransomware_shield_started",
                   canaries=len(self._canaries),
                   folders=self._protected_dirs,
                   message=f"Canary protection active in {len(self._protected_dirs)} folders")
        return True

    def stop(self) -> None:
        with self._lock:
            if not self._running:
                return
            self._running = False
            self._stop_event.set()
            observer, self._observer = self._observer, None
        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=3)
            except Exception:
                LOGGER.debug("Shield observer shutdown issue", exc_info=True)
        poll_thread, self._poll_thread = self._poll_thread, None
        if poll_thread is not None and poll_thread is not threading.current_thread():
            poll_thread.join(timeout=3)
        self.cleanup_canaries()
        self._emit("ransomware_shield_stopped", message="Canary protection stopped")

    # ------------------------------------------------------------------
    # Canary management
    # ------------------------------------------------------------------
    def deploy_canaries(self, directories: Optional[List[str]] = None) -> List[str]:
        directories = directories or self.protected_dirs()
        count = max(1, int(self.cfg.get("ransomware.canary_count", 3)))
        self._suppress_until = max(self._suppress_until, time.monotonic() + 3)
        deployed: List[str] = []
        for directory in directories:
            for stale in Path(directory).glob(f"{CANARY_PREFIX}*"):
                try:
                    stale.unlink()
                except OSError:
                    continue
                self._canaries.discard(str(stale))
                self._integrity.pop(str(stale), None)
            for index in range(count):
                path = Path(directory) / f"{CANARY_PREFIX}{uuid.uuid4().hex[:10]}.docx"
                try:
                    payload = CANARY_MARKER + b"\n" + secrets.token_bytes(4096)
                    path.write_bytes(payload)
                    self._hide_file(path)
                    deployed.append(str(path))
                    self._canaries.add(str(path))
                    self._integrity[str(path)] = path.stat().st_mtime
                except (OSError, PermissionError) as exc:
                    LOGGER.debug("Cannot deploy canary in %s: %s", directory, exc)
        self.db.set_value(CANARY_KV_KEY, sorted(self._canaries))
        return deployed

    @staticmethod
    def _hide_file(path: Path) -> None:
        if not config.IS_WINDOWS:
            return
        try:
            import ctypes

            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x02)  # type: ignore[attr-defined]
        except Exception:
            LOGGER.debug("Could not hide canary %s", path, exc_info=True)

    def cleanup_canaries(self) -> None:
        for path in list(self._canaries):
            try:
                Path(path).unlink(missing_ok=True)
            except OSError:
                pass
        self._canaries.clear()
        self._integrity.clear()
        self.db.delete_value(CANARY_KV_KEY)

    def _restore_canaries(self) -> None:
        existing = {path for path in self._canaries if os.path.isfile(path)}
        removed = self._canaries - existing
        for path in removed:
            self._integrity.pop(path, None)
        self._canaries = existing
        if removed:
            self.db.set_value(CANARY_KV_KEY, sorted(self._canaries))
        for directory in self._protected_dirs:
            has_canary = any(os.path.dirname(path) == directory for path in self._canaries)
            if not has_canary and os.path.isdir(directory):
                self.deploy_canaries([directory])

    # ------------------------------------------------------------------
    # Event handling
    # ------------------------------------------------------------------
    def _on_fs_event(self, path: str, kind: str) -> None:
        if not path or time.monotonic() < self._suppress_until:
            return
        try:
            resolved = str(Path(path).resolve())
        except OSError:
            return
        if resolved in self._canaries:
            self._record(resolved, kind)
        elif kind == "deleted":
            self._deletions.append(time.monotonic())
            self._check_mass_deletion()

    def _record(self, path: str, kind: str) -> None:
        now = time.monotonic()
        self._events.append((now, path, kind))
        window = float(self.cfg.get("ransomware.burst_window_seconds", 10))
        threshold = max(1, int(self.cfg.get("ransomware.burst_threshold", 3)))
        recent = [event for event in self._events if now - event[0] <= window]
        if len(recent) >= threshold:
            self._trigger([event[1] for event in recent], "canary_burst")
        elif kind == "deleted":
            self._check_mass_deletion()

    def _check_mass_deletion(self) -> None:
        now = time.monotonic()
        recent = [ts for ts in self._deletions if now - ts <= MASS_DELETE_WINDOW]
        self._deletions = recent
        if len(recent) >= MASS_DELETE_THRESHOLD:
            self._deletions.clear()
            self._trigger([], "mass_deletion")

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(2.0):
            try:
                for path in list(self._canaries):
                    if time.monotonic() < self._suppress_until:
                        break
                    try:
                        stat = os.stat(path)
                    except FileNotFoundError:
                        self._record(path, "deleted")
                        continue
                    except OSError:
                        continue
                    previous = self._integrity.get(path)
                    if previous is not None and abs(stat.st_mtime - previous) > 0.001:
                        self._integrity[path] = stat.st_mtime
                        self._record(path, "modified")
                self._restore_canaries()
            except Exception:
                LOGGER.exception("Canary integrity check failed")

    # ------------------------------------------------------------------
    # Response
    # ------------------------------------------------------------------
    @staticmethod
    def _matches_canary_access(open_paths: List[str], cmdline: str,
                               canaries: Set[str]) -> bool:
        """Return True only when the process touched a canary itself.

        Matching every file in a protected folder would let an unrelated
        backup, editor, or indexer be killed during an alert, so the stronger
        signal (an open canary handle or a canary path in the command line) is
        required.
        """
        normalised_canaries = {os.path.normcase(path) for path in canaries}
        for handle_path in open_paths:
            if os.path.normcase(str(handle_path)) in normalised_canaries:
                return True
        lowered = cmdline.lower()
        return any(os.path.basename(path).lower() in lowered
                   for path in normalised_canaries)

    def simulate_tamper(self) -> Tuple[bool, str]:
        """Safely modify every canary so the alert path can be tested.

        The caller's own process is excluded from the culprit search, so this
        demonstrates detection without terminating the application.
        """
        canaries = list(self._canaries)
        if not canaries:
            return False, "No canary file is deployed"
        self._suppress_until = 0.0
        tampered: List[str] = []
        for path in canaries:
            try:
                Path(path).write_bytes(os.urandom(512))
                tampered.append(path)
            except OSError as exc:
                LOGGER.warning("Could not tamper canary %s: %s", path, exc)
        if not tampered:
            return False, "No canary file could be modified"
        self._events.clear()
        self._last_trigger = 0.0
        self._trigger(tampered, "canary_burst", allow_kill=False)
        return True, f"Tampered {len(tampered)} canary file(s); an alert was raised"

    def _find_culprits(self) -> List[Dict[str, Any]]:
        if psutil is None:
            return []
        candidates: List[Dict[str, Any]] = []
        canaries = set(self._canaries)
        own_pid = os.getpid()
        for process in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            try:
                if process.pid in (0, 1, 4, own_pid):
                    continue
                info = process.info
                open_files = []
                try:
                    open_files = [getattr(handle, "path", "")
                                  for handle in process.open_files()]
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    open_files = []
                cmdline = " ".join(info.get("cmdline") or [])
                if not self._matches_canary_access(open_files, cmdline, canaries):
                    continue
                candidates.append({
                    "pid": process.pid,
                    "name": info.get("name") or "unknown",
                    "exe": info.get("exe") or "",
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        return candidates

    def _trigger(self, affected: List[str], reason: str,
                 allow_kill: bool = True) -> None:
        now = time.monotonic()
        if now - self._last_trigger < 20:
            return
        self._last_trigger = now
        culprits = self._find_culprits()
        killed: List[Dict[str, Any]] = []
        kill_enabled = (allow_kill
                        and bool(self.cfg.get("ransomware.kill_process", True))
                        and psutil is not None)
        if kill_enabled:
            for culprit in culprits:
                try:
                    process = psutil.Process(culprit["pid"])
                    process.kill()
                    killed.append(culprit)
                    LOGGER.critical("Killed suspected ransomware process %s (%s)",
                                    culprit["name"], culprit["pid"])
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError) as exc:
                    LOGGER.warning("Could not kill %s: %s", culprit, exc)

        self._suppress_until = time.monotonic() + 5
        self._events.clear()
        self.deploy_canaries()
        message = ("Ransomware behaviour detected: canary files were tampered with"
                   if reason == "canary_burst"
                   else "Mass file deletion detected in a protected folder")
        self._emit("ransomware_detected", level="critical", reason=reason,
                   affected=affected[:10], culprits=culprits, killed=killed,
                   message=message)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "canaries": len(self._canaries),
            "folders": len(self._protected_dirs),
            "watchdog": WATCHDOG_AVAILABLE,
            "psutil": psutil is not None,
        }

    def _emit(self, event_type: str, **kwargs: Any) -> None:
        payload = {"type": event_type}
        payload.update(kwargs)
        if self.on_event:
            try:
                self.on_event(payload)
            except Exception:
                LOGGER.exception("Ransomware shield callback failed")
