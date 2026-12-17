"""USB / removable drive auto-scanner.

A lightweight poller detects newly mounted removable media, optionally starts
an immediate scan and blocks common USB worm vectors (``autorun.inf`` and
malicious shortcuts in the drive root).
"""

from __future__ import annotations

import logging
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import config

LOGGER = logging.getLogger(__name__)

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None


def _windows_drive_type(mountpoint: str) -> int:
    try:
        import ctypes

        return int(ctypes.windll.kernel32.GetDriveTypeW(str(mountpoint)))  # type: ignore[attr-defined]
    except Exception:
        return 0


class USBGuard:
    def __init__(self, db, detector, cfg=None, quarantine=None,
                 on_event: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db = db
        self.detector = detector
        self.cfg = cfg or config.CONFIG
        self.quarantine = quarantine
        self.on_event = on_event

        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False
        self._lock = threading.RLock()
        self._known: Dict[str, float] = {}
        self._scan_thread: Optional[threading.Thread] = None
        self._scanning = False
        self._last_scan: Optional[Dict[str, Any]] = None
        self._devices_cache: List[Dict[str, str]] = []
        self._devices_cache_time = 0.0
        self._baseline_done = False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_scanning(self) -> bool:
        return self._scanning

    @property
    def last_scan(self) -> Optional[Dict[str, Any]]:
        return self._last_scan

    def start(self) -> bool:
        if psutil is None:
            self._emit("error", message="psutil is not installed; USB guard unavailable")
            return False
        with self._lock:
            if self._running:
                return True
            self._stop_event.clear()
            self._running = True
            self._thread = threading.Thread(target=self._poll_loop,
                                            name="USBGuard", daemon=True)
            self._thread.start()
        self._emit("usb_guard_started", message="USB auto-scan active")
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
        scan_thread, self._scan_thread = self._scan_thread, None
        if scan_thread is not None and scan_thread is not threading.current_thread():
            scan_thread.join(timeout=5)
        self._emit("usb_guard_stopped", message="USB auto-scan stopped")

    # ------------------------------------------------------------------
    # Device detection
    # ------------------------------------------------------------------
    def list_removable(self) -> List[Dict[str, str]]:
        devices: List[Dict[str, str]] = []
        if psutil is None:
            return devices
        now = time.monotonic()
        with self._lock:
            if now - self._devices_cache_time < 3.0:
                return [dict(item) for item in self._devices_cache]
        try:
            partitions = psutil.disk_partitions(all=False)
        except (OSError, psutil.Error):
            return devices
        for partition in partitions:
            mountpoint = partition.mountpoint
            removable = False
            opts = (partition.opts or "").lower()
            if config.IS_WINDOWS:
                removable = _windows_drive_type(mountpoint) == 2
            else:
                removable = ("removable" in opts or mountpoint.startswith("/media/")
                             or mountpoint.startswith("/run/media/")
                             or mountpoint.startswith("/Volumes/")
                             or (partition.device.startswith("/dev/sd") and
                                 mountpoint.startswith("/mnt/")))
            if not removable:
                continue
            if not os.path.isdir(mountpoint):
                continue
            try:
                usage = shutil.disk_usage(mountpoint)
                total = usage.total
            except OSError:
                total = 0
            devices.append({
                "mountpoint": mountpoint,
                "device": partition.device,
                "fstype": partition.fstype,
                "total": str(total),
            })
        with self._lock:
            self._devices_cache = [dict(item) for item in devices]
            self._devices_cache_time = time.monotonic()
        return devices

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                devices = self.list_removable()
                current = {device["mountpoint"]: device for device in devices}
                new_mounts = [mount for mount in current if mount not in self._known]
                for mount in list(self._known):
                    if mount not in current:
                        self._known.pop(mount, None)
                        self._emit("usb_removed", mount=mount)
                for mount in new_mounts:
                    self._known[mount] = time.time()
                    if not self._baseline_done:
                        continue
                    self._on_new_device(current[mount])
                self._baseline_done = True
            except Exception:
                LOGGER.exception("USB polling error")
            self._stop_event.wait(5.0)

    def _on_new_device(self, device: Dict[str, str]) -> None:
        mount = device["mountpoint"]
        self._emit("usb_detected", mount=mount, device=device.get("device", ""),
                   message=f"Removable drive detected: {mount}")
        if self.cfg.get("usb.auto_scan", True) and not self.cfg.get("usb.prompt_before_scan", True):
            self.scan_device(mount)

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------
    def scan_device(self, mountpoint: str, async_scan: bool = True) -> bool:
        mountpoint = str(Path(mountpoint))
        if not os.path.isdir(mountpoint):
            self._emit("error", message=f"Drive not available: {mountpoint}")
            return False
        with self._lock:
            if self._scanning:
                self._emit("usb_scan_skipped", mount=mountpoint,
                           message="A USB scan is already running")
                return False
            self._scanning = True
        if async_scan:
            self._scan_thread = threading.Thread(
                target=self._scan_worker, args=(mountpoint,), name="USBScan", daemon=True)
            self._scan_thread.start()
            return True
        self._scan_worker(mountpoint)
        return True

    def _scan_worker(self, mountpoint: str) -> None:
        started = time.time()
        summary: Dict[str, Any] = {
            "mount": mountpoint, "files": 0, "threats": 0, "suspicious": 0,
            "errors": 0, "blocked": [], "duration": 0.0, "status": "completed",
        }
        try:
            self._emit("usb_scan_started", mount=mountpoint,
                       message=f"Scanning removable drive {mountpoint}")
            if self.cfg.get("usb.block_autorun", True):
                summary["blocked"].extend(self._block_usb_vectors(mountpoint))
            max_files = int(self.cfg.get("usb.max_files", 5000))
            files = list(self._iter_files(mountpoint, max_files))
            workers = max(1, min(8, int(self.cfg.get("scan.worker_threads", 8))))
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="USBScan") as pool:
                futures = {pool.submit(self.detector.scan_file, path): path for path in files}
                for index, future in enumerate(as_completed(futures), start=1):
                    try:
                        result = future.result()
                    except Exception:
                        summary["errors"] += 1
                        continue
                    summary["files"] += 1
                    if result.error:
                        summary["errors"] += 1
                    elif result.verdict == "malicious":
                        summary["threats"] += 1
                        summary["blocked"].append(self._handle_threat(result))
                    elif result.verdict == "suspicious":
                        summary["suspicious"] += 1
                    if index % 25 == 0:
                        self._emit("usb_scan_progress", mount=mountpoint,
                                   scanned=index, total=len(files))
        except Exception as exc:
            LOGGER.exception("USB scan failed")
            summary["status"] = "error"
            summary["error"] = str(exc)
        finally:
            summary["duration"] = round(time.time() - started, 2)
            summary["blocked"] = [item for item in summary["blocked"] if item]
            with self._lock:
                self._scanning = False
                self._last_scan = summary
            self._emit("usb_scan_finished", summary=summary,
                       message=(f"USB scan complete: {summary['threats']} threats, "
                                f"{summary['suspicious']} suspicious"))

    def _iter_files(self, root: str, limit: int):
        count = 0
        stack = [root]
        while stack and count < limit:
            current = stack.pop()
            try:
                with os.scandir(current) as iterator:
                    for entry in iterator:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                if self.detector.is_excluded(entry.path):
                                    continue
                                yield entry.path
                                count += 1
                                if count >= limit:
                                    return
                        except OSError:
                            continue
            except (PermissionError, OSError):
                continue

    def _block_usb_vectors(self, mountpoint: str) -> List[str]:
        blocked: List[str] = []
        root = Path(mountpoint)
        autorun = root / "autorun.inf"
        if autorun.is_file():
            content = ""
            try:
                content = autorun.read_text(encoding="latin-1", errors="ignore").lower()
            except OSError:
                content = ""
            if ("open=" in content or "shellexecute=" in content
                    or "run=" in content):
                blocked.append(self._quarantine_path(autorun, "Worm.AutorunUSB"))
            else:
                self._emit("usb_notice", mount=mountpoint,
                           message=f"autorun.inf present but no auto-run command: {autorun}")
        try:
            root_entries = [entry for entry in root.iterdir() if entry.is_file()]
        except OSError:
            return blocked
        for entry in root_entries:
            if entry.suffix.lower() != ".lnk":
                continue
            result = self.detector.scan_file(str(entry))
            if result.verdict in ("malicious", "suspicious"):
                blocked.append(self._quarantine_path(entry, result.threat_name or "Suspicious.LNK"))
        return blocked

    def _quarantine_path(self, path: Path, threat_name: str) -> str:
        if self.quarantine is None:
            try:
                path.unlink()
                return f"deleted:{path}"
            except OSError:
                return f"failed:{path}"
        entry = self.quarantine.quarantine_file(str(path), _SimpleResult(str(path), threat_name))
        if entry and entry.get("original_removed"):
            return f"quarantined:{path}"
        if entry:
            LOGGER.warning("USB file copied to quarantine but could not be removed: %s", path)
        try:
            path.unlink()
            return f"deleted:{path}"
        except OSError as exc:
            LOGGER.warning("Could not block %s: %s", path, exc)
            return f"failed:{path}"

    def _handle_threat(self, result: Any) -> str:
        if self.quarantine is None:
            return ""
        entry = self.quarantine.quarantine_file(result.path, result)
        if entry:
            return ("quarantined:" + result.path if entry.get("original_removed")
                    else "quarantine_partial:" + result.path)
        return f"detected:{result.path}"

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------
    def _emit(self, event_type: str, **kwargs: Any) -> None:
        payload = {"type": event_type}
        payload.update(kwargs)
        if self.on_event:
            try:
                self.on_event(payload)
            except Exception:
                LOGGER.exception("USB event callback failed")


class _SimpleResult:
    """Minimal duck-typed DetectionResult for the quarantine manager."""

    def __init__(self, path: str, threat_name: str):
        self.path = path
        self.threat_name = threat_name
        self.verdict = "malicious"
        self.reasons = ["USB worm vector blocked"]
        self.sha256 = ""
        self.score = 100
