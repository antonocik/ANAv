"""Real-time protection using watchdog, including a browser download guard.

Watched locations are the user's Downloads/Desktop/Temp/startup folders plus
any custom paths configured in ``realtime.watch_paths``. New and modified
files are debounced, scanned on a worker thread and quarantined automatically
when malicious.
"""

from __future__ import annotations

import logging
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

import config

LOGGER = logging.getLogger(__name__)

try:  # optional dependency
    from watchdog.events import FileSystemEvent, FileSystemEventHandler
    from watchdog.observers import Observer
    WATCHDOG_AVAILABLE = True
except Exception:  # pragma: no cover - depends on environment
    FileSystemEventHandler = object  # type: ignore
    Observer = None  # type: ignore
    WATCHDOG_AVAILABLE = False

PARTIAL_SUFFIXES = (".crdownload", ".part", ".partial", ".download", ".opdownload",
                    ".tmp", ".!qb", ".!ut")
IGNORED_SUFFIXES = (".qtn", ".db-wal", ".db-shm", ".log", ".lock", ".pid")


class _Handler(FileSystemEventHandler):
    def __init__(self, monitor: "RealtimeMonitor"):
        self.monitor = monitor

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor._enqueue(event.src_path, "created")

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor._enqueue(event.src_path, "modified")

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor._enqueue(getattr(event, "dest_path", event.src_path), "moved")


class RealtimeMonitor:
    def __init__(self, db, detector, cfg=None, quarantine=None,
                 on_event: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db = db
        self.detector = detector
        self.cfg = cfg or config.CONFIG
        self.quarantine = quarantine
        self.on_event = on_event

        self._observer: Optional[Any] = None
        self._queue: "queue.Queue[tuple[str, str]]" = queue.Queue(maxsize=2000)
        self._worker: Optional[threading.Thread] = None
        self._running = False
        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._recent: Dict[str, float] = {}
        self._inflight: Set[str] = set()
        self._last_alert: Dict[str, float] = {}
        self._watched: List[str] = []

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def watched_paths(self) -> List[str]:
        return list(self._watched)

    def watch_paths(self) -> List[str]:
        paths: List[Path] = []
        for configured in self.cfg.get("realtime.watch_paths", []) or []:
            paths.append(Path(configured).expanduser())
        paths.extend(config.get_download_dirs())
        for candidate in (Path.home() / "Desktop", Path.home() / "Documents"):
            paths.append(candidate)
        import tempfile

        paths.append(Path(tempfile.gettempdir()))
        paths.extend(config.get_startup_folders())

        result, seen = [], set()
        for path in paths:
            try:
                resolved = path.resolve()
            except OSError:
                continue
            key = os.path.normcase(str(resolved))
            if resolved.is_dir() and key not in seen:
                seen.add(key)
                result.append(str(resolved))
        return result

    def start(self) -> bool:
        if not WATCHDOG_AVAILABLE:
            self._emit("error", message="watchdog is not installed; real-time protection disabled")
            return False
        with self._lock:
            if self._running:
                return True
            self._stop_event.clear()
            self._observer = Observer(timeout=1)
            watched = self.watch_paths()
            scheduled = 0
            scheduled_paths: List[str] = []
            for path in watched:
                try:
                    self._observer.schedule(_Handler(self), path, recursive=True)
                    scheduled += 1
                    scheduled_paths.append(path)
                except (OSError, PermissionError) as exc:
                    LOGGER.warning("Cannot watch %s: %s", path, exc)
            if scheduled == 0:
                self._observer = None
                self._emit("error",
                           message="No folder could be watched for real-time protection")
                return False
            self._observer.daemon = True
            self._observer.start()
            self._watched = scheduled_paths
            self._running = True
            self._worker = threading.Thread(
                target=self._worker_loop, args=(self._stop_event,),
                name="RealtimeScanner", daemon=True)
            self._worker.start()
        self._emit("realtime_started", paths=scheduled_paths,
                   message=f"Real-time protection active on {scheduled} folders")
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
                LOGGER.debug("Observer shutdown issue", exc_info=True)
        worker, self._worker = self._worker, None
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=3)
        self._emit("realtime_stopped", message="Real-time protection stopped")

    def reload(self) -> None:
        if self._running:
            self.stop()
            self.start()

    # ------------------------------------------------------------------
    # Event intake
    # ------------------------------------------------------------------
    def _enqueue(self, path: str, kind: str) -> None:
        if not path:
            return
        if kind == "modified" and not self.cfg.get("realtime.scan_on_write", True):
            return
        try:
            normalised = os.path.normcase(os.path.abspath(path))
        except (OSError, ValueError):
            return
        user_data = os.path.normcase(str(config.USER_DATA_DIR))
        if normalised == user_data or normalised.startswith(user_data + os.sep):
            return
        if self.detector.is_excluded(path):
            return
        if normalised.lower().endswith(IGNORED_SUFFIXES):
            return
        if Path(path).name.startswith(config.CANARY_PREFIX):
            return
        debounce = float(self.cfg.get("realtime.debounce_seconds", 1.5))
        now = time.monotonic()
        with self._lock:
            last = self._recent.get(normalised, 0)
            if now - last < debounce:
                return
            self._recent[normalised] = now
            if len(self._recent) > 5000:
                cutoff = now - 60
                self._recent = {k: v for k, v in self._recent.items() if v > cutoff}
        try:
            self._queue.put_nowait((path, kind))
        except queue.Full:
            LOGGER.debug("Real-time queue full, dropping %s", path)

    def _worker_loop(self, stop_event: Optional[threading.Event] = None) -> None:
        stop_event = stop_event or self._stop_event
        while not stop_event.is_set():
            try:
                path, kind = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._process(path, kind)
            except Exception:
                LOGGER.exception("Real-time scan failed for %s", path)
            finally:
                self._queue.task_done()

    def _process(self, path: str, kind: str) -> None:
        file_path = Path(path)
        try:
            if not file_path.is_file():
                return
            if file_path.name.lower().endswith(PARTIAL_SUFFIXES):
                return
            size = file_path.stat().st_size
        except OSError:
            return
        if size == 0 or size > int(self.cfg.get("realtime.max_file_size_mb", 64)) * 1024 * 1024:
            return

        key = os.path.normcase(str(file_path))
        with self._lock:
            if key in self._inflight:
                return
            self._inflight.add(key)
        try:
            result = self.detector.scan_file(str(file_path))
        finally:
            with self._lock:
                self._inflight.discard(key)

        if result.error or result.verdict == "clean":
            return

        alert_key = result.sha256 or key
        now = time.monotonic()
        with self._lock:
            if now - self._last_alert.get(alert_key, 0) < 60:
                return
            self._last_alert[alert_key] = now
            if len(self._last_alert) > 5000:
                self._last_alert = {key: ts for key, ts in self._last_alert.items()
                                    if ts > now - 3600}

        action = ""
        if (result.verdict == "malicious" and self.quarantine is not None
                and self.cfg.get("scan.auto_quarantine", True)):
            entry = self.quarantine.quarantine_file(str(file_path), result)
            if entry:
                action = "quarantined" if entry.get("original_removed") else "quarantine_partial"
        detection_id = self.db.log_detection(
            path=str(file_path), verdict=result.verdict, score=result.score,
            sha256=result.sha256, reasons=result.reasons, engine=result.engine,
            action=action, scan_id="realtime")
        is_download = False
        try:
            resolved = file_path.resolve()
            is_download = any(
                resolved.is_relative_to(folder.resolve())
                for folder in config.get_download_dirs())
        except (OSError, ValueError):
            is_download = False
        payload = result.as_dict()
        payload.update({"type": "file_threat", "action": action,
                        "detection_id": detection_id, "event": kind,
                        "download": is_download})
        self._emit_raw(payload)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _emit(self, event_type: str, **kwargs: Any) -> None:
        payload = {"type": event_type}
        payload.update(kwargs)
        self._emit_raw(payload)

    def _emit_raw(self, payload: Dict[str, Any]) -> None:
        if self.on_event:
            try:
                self.on_event(payload)
            except Exception:
                LOGGER.exception("Real-time event callback failed")
