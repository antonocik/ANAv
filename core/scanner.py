"""Multi-threaded scanning engine.

Supports quick, full, custom and boot/logon scans with pause, resume and stop
controls. Progress is reported through callbacks; the UI marshals those
callbacks onto the Tk main thread with a queue.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional
from xml.sax.saxutils import escape as xml_escape

import config
from database.db_manager import ScanSummary

LOGGER = logging.getLogger(__name__)

SKIP_DIR_NAMES = {
    "$recycle.bin", "system volume information", "proc", "sys", "dev", "run",
    "snap", "lost+found", "node_modules", "__pycache__", ".git", "windows\\winsxs",
    "windows\\servicing", "windows\\assembly", "windows\\installer",
}
SKIP_FILE_NAMES = {
    "pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp",
    "ntuser.dat.log1", "ntuser.dat.log2", "bootsect.bak",
}


class ScanStatus(str, Enum):
    IDLE = "idle"
    PREPARING = "preparing"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    COMPLETED = "completed"
    STOPPED = "stopped"
    ERROR = "error"


@dataclass
class ProgressInfo:
    scan_id: str
    scan_type: str
    status: str = ScanStatus.IDLE.value
    scanned: int = 0
    total: int = 0
    threats: int = 0
    suspicious: int = 0
    errors: int = 0
    current_path: str = ""
    elapsed: float = 0.0
    eta: float = 0.0
    percent: float = 0.0
    message: str = ""
    started_at: float = field(default_factory=time.time)

    def as_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["eta_text"] = format_duration(self.eta)
        data["elapsed_text"] = format_duration(self.elapsed)
        return data


def format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


class ScanEngine:
    def __init__(self, db, detector, cfg=None, quarantine=None):
        self.db = db
        self.detector = detector
        self.cfg = cfg or config.CONFIG
        self.quarantine = quarantine

        self.on_progress: Optional[Callable[[Dict[str, Any]], None]] = None
        self.on_detection: Optional[Callable[[Dict[str, Any]], None]] = None
        self.on_finished: Optional[Callable[[Dict[str, Any]], None]] = None
        self.on_log: Optional[Callable[[str], None]] = None

        self._lock = threading.RLock()
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._resume_event = threading.Event()
        self._resume_event.set()
        self._status = ScanStatus.IDLE
        self._scan_id: Optional[str] = None
        self._progress = ProgressInfo(scan_id="", scan_type="")
        self._total_files = 0
        self._counter_lock = threading.Lock()
        self._scanned = 0
        self._threats = 0
        self._suspicious = 0
        self._errors = 0
        self._last_emit = 0.0

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------
    @property
    def status(self) -> str:
        with self._lock:
            return self._status.value

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._status in (ScanStatus.PREPARING, ScanStatus.RUNNING,
                                    ScanStatus.PAUSED, ScanStatus.STOPPING)

    @property
    def current_progress(self) -> Dict[str, Any]:
        with self._lock:
            self._progress.scanned = self._scanned
            self._progress.threats = self._threats
            self._progress.suspicious = self._suspicious
            self._progress.errors = self._errors
            return self._progress.as_dict()

    def _log(self, message: str) -> None:
        LOGGER.info(message)
        if self.on_log:
            try:
                self.on_log(message)
            except Exception:
                LOGGER.exception("Scan log callback failed")

    def _emit_progress(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_emit < 0.2:
            return
        self._last_emit = now
        with self._lock:
            progress = self._progress
            progress.scanned = self._scanned
            progress.threats = self._threats
            progress.suspicious = self._suspicious
            progress.errors = self._errors
            progress.elapsed = time.time() - progress.started_at
            if self._total_files > 0:
                progress.percent = min(100.0, self._scanned * 100.0 / self._total_files)
                remaining = max(0, self._total_files - self._scanned)
                rate = self._scanned / progress.elapsed if progress.elapsed > 0 else 0
                progress.eta = remaining / rate if rate > 0 else 0.0
            data = progress.as_dict()
        if self.on_progress:
            try:
                self.on_progress(data)
            except Exception:
                LOGGER.exception("Progress callback failed")

    # ------------------------------------------------------------------
    # Controls
    # ------------------------------------------------------------------
    def start(self, scan_type: str = "quick", paths: Optional[Iterable[str]] = None,
              scan_id: Optional[str] = None) -> bool:
        with self._lock:
            if self.is_running:
                return False
            roots = self.resolve_scan_paths(scan_type, paths)
            if not roots:
                self._log("No scannable paths were found for this scan type")
                return False
            self._stop_event.clear()
            self._resume_event.set()
            self._scan_id = scan_id or uuid.uuid4().hex[:12]
            self._status = ScanStatus.PREPARING
            self._scanned = self._threats = self._suspicious = self._errors = 0
            self._last_emit = 0.0
            self._progress = ProgressInfo(
                scan_id=self._scan_id, scan_type=scan_type,
                status=self._status.value, message="Preparing file list",
            )
            self._thread = threading.Thread(
                target=self._run, args=(scan_type, roots), name="ScanEngine", daemon=True)
        self._emit_progress(force=True)
        self._thread.start()
        return True

    def pause(self) -> None:
        with self._lock:
            if self._status == ScanStatus.RUNNING:
                self._status = ScanStatus.PAUSED
                self._resume_event.clear()
                self._progress.status = self._status.value
                self._progress.message = "Paused"
        self._emit_progress(force=True)

    def resume(self) -> None:
        with self._lock:
            if self._status == ScanStatus.PAUSED:
                self._status = ScanStatus.RUNNING
                self._resume_event.set()
                self._progress.status = self._status.value
                self._progress.message = "Scanning"
        self._emit_progress(force=True)

    def toggle_pause(self) -> None:
        if self.status == ScanStatus.PAUSED.value:
            self.resume()
        else:
            self.pause()

    def stop(self) -> None:
        with self._lock:
            if self._status in (ScanStatus.RUNNING, ScanStatus.PAUSED,
                                ScanStatus.PREPARING):
                self._status = ScanStatus.STOPPING
                self._stop_event.set()
                self._resume_event.set()
                self._progress.status = self._status.value
                self._progress.message = "Stopping"
            thread = self._thread
        self._emit_progress(force=True)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)

    # ------------------------------------------------------------------
    # Path resolution
    # ------------------------------------------------------------------
    def resolve_scan_paths(self, scan_type: str,
                           paths: Optional[Iterable[str]] = None) -> List[str]:
        scan_type = (scan_type or "quick").lower()
        if scan_type == "custom":
            candidates = [Path(p).expanduser() for p in (paths or [])]
        elif scan_type == "full":
            configured = self.cfg.get("scan.full_scan_roots", []) or []
            candidates = ([Path(p) for p in configured] if configured
                          else config.default_full_scan_roots())
        elif scan_type == "boot":
            configured = self.cfg.get("scan.boot_scan_paths", []) or []
            candidates = ([Path(p) for p in configured] if configured
                          else config.default_quick_scan_paths())
        else:  # quick
            configured = self.cfg.get("scan.quick_scan_paths", []) or []
            candidates = ([Path(p) for p in configured] if configured
                          else config.default_quick_scan_paths())
        result, seen = [], set()
        for candidate in candidates:
            try:
                resolved = Path(candidate).expanduser()
                key = str(resolved.resolve())
            except (OSError, ValueError):
                continue
            if resolved.exists() and key not in seen:
                seen.add(key)
                result.append(key)
        return result

    # ------------------------------------------------------------------
    # File enumeration
    # ------------------------------------------------------------------
    def _should_skip_dir(self, name: str, path: str) -> bool:
        lowered = name.lower()
        if lowered in SKIP_DIR_NAMES:
            return True
        normalised = path.replace("\\", "/").lower()
        if any(marker.replace("\\", "/") in normalised
               for marker in SKIP_DIR_NAMES if "\\" in marker):
            return True
        if os.path.basename(path).lower() in SKIP_DIR_NAMES:
            return True
        return self.detector.is_excluded(path)

    def _iter_files(self, roots: List[str]) -> Iterable[str]:
        follow_links = bool(self.cfg.get("scan.follow_symlinks", False))
        for root in roots:
            root_path = Path(root)
            if root_path.is_file():
                yield str(root_path)
                continue
            stack = [str(root_path)]
            while stack:
                if self._stop_event.is_set():
                    return
                current = stack.pop()
                try:
                    with os.scandir(current) as iterator:
                        for entry in iterator:
                            if self._stop_event.is_set():
                                return
                            try:
                                if entry.is_symlink() and not follow_links:
                                    continue
                                if entry.is_dir(follow_symlinks=follow_links):
                                    if not self._should_skip_dir(entry.name, entry.path):
                                        stack.append(entry.path)
                                    continue
                                if not entry.is_file(follow_symlinks=follow_links):
                                    continue
                            except OSError:
                                continue
                            if entry.name.lower() in SKIP_FILE_NAMES:
                                continue
                            if self.detector.is_excluded(entry.path):
                                continue
                            yield entry.path
                except (PermissionError, OSError):
                    continue

    def _count_files(self, roots: List[str]) -> int:
        count = 0
        for _ in self._iter_files(roots):
            count += 1
            if self._stop_event.is_set():
                break
            if count % 5000 == 0:
                with self._lock:
                    self._progress.message = f"Indexing files: {count:,} found"
                self._emit_progress()
        return count

    # ------------------------------------------------------------------
    # Main scan loop
    # ------------------------------------------------------------------
    def _run(self, scan_type: str, roots: List[str]) -> None:
        started = time.time()
        summary = ScanSummary(scan_id=self._scan_id or "", scan_type=scan_type)
        executor: Optional[ThreadPoolExecutor] = None
        try:
            self._log(f"Scan started ({scan_type}) over {len(roots)} location(s)")
            total = self._count_files(roots)
            if self._stop_event.is_set():
                raise _ScanStopped()
            with self._lock:
                self._total_files = total
                self._status = ScanStatus.RUNNING
                self._progress.total = total
                self._progress.status = self._status.value
                self._progress.message = "Scanning"
            self._emit_progress(force=True)

            configured_workers = max(1, int(self.cfg.get("scan.worker_threads", 4)))
            # Keep the scan responsive on low-core laptops. Eight Python
            # threads on a two-core machine mostly fight over the disk.
            workers = min(configured_workers, max(2, os.cpu_count() or 4))
            max_pending = workers * 4
            executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="Scanner")
            pending = set()
            for path in self._iter_files(roots):
                if self._stop_event.is_set():
                    break
                while not self._resume_event.wait(timeout=0.25):
                    if self._stop_event.is_set():
                        break
                if self._stop_event.is_set():
                    break
                while len(pending) >= max_pending:
                    done, pending = wait(pending, timeout=0.25, return_when=FIRST_COMPLETED)
                    self._drain(done)
                    if self._stop_event.is_set():
                        break
                pending.add(executor.submit(self._scan_one, path, self._scan_id))
                self._emit_progress()

            while pending:
                done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
                self._drain(done)
                self._emit_progress()
                if self._stop_event.is_set():
                    for future in pending:
                        future.cancel()
                    break

            summary.files_scanned = self._scanned
            summary.threats = self._threats
            summary.suspicious = self._suspicious
            summary.errors = self._errors
            summary.duration = time.time() - started
            if self._stop_event.is_set():
                summary.status = "stopped"
                final_status = ScanStatus.STOPPED
            else:
                summary.status = "completed"
                final_status = ScanStatus.COMPLETED
            self.db.add_scan_history(summary)
        except _ScanStopped:
            summary.files_scanned = self._scanned
            summary.threats = self._threats
            summary.suspicious = self._suspicious
            summary.errors = self._errors
            summary.duration = time.time() - started
            summary.status = "stopped"
            self.db.add_scan_history(summary)
            final_status = ScanStatus.STOPPED
        except Exception as exc:
            LOGGER.exception("Scan failed")
            summary.files_scanned = self._scanned
            summary.threats = self._threats
            summary.duration = time.time() - started
            summary.status = "error"
            self.db.add_scan_history(summary)
            final_status = ScanStatus.ERROR
            self._log(f"Scan error: {exc}")
        finally:
            if executor is not None:
                executor.shutdown(wait=False, cancel_futures=True)

        with self._lock:
            self._status = final_status
            self._progress.status = final_status.value
            self._progress.scanned = self._scanned
            self._progress.threats = self._threats
            self._progress.suspicious = self._suspicious
            self._progress.errors = self._errors
            self._progress.total = max(self._total_files, self._scanned)
            self._progress.elapsed = time.time() - started
            self._progress.percent = (100.0 if final_status == ScanStatus.COMPLETED
                                      else self._progress.percent)
            self._progress.message = {
                ScanStatus.COMPLETED: "Scan complete",
                ScanStatus.STOPPED: "Scan stopped by user",
                ScanStatus.ERROR: "Scan failed",
            }.get(final_status, "")
            payload = self._progress.as_dict()
        self._emit_progress(force=True)
        self._log(f"Scan {summary.status}: {summary.files_scanned} files, "
                  f"{summary.threats} threats, {summary.suspicious} suspicious")
        if self.on_finished:
            try:
                self.on_finished(payload)
            except Exception:
                LOGGER.exception("Finished callback failed")

    def _drain(self, futures) -> None:
        for future in futures:
            try:
                future.result()
            except Exception:
                LOGGER.exception("Worker failed")

    def _scan_one(self, path: str, scan_id: Optional[str]) -> None:
        if self._stop_event.is_set():
            return
        result = self.detector.scan_file(path, scan_id=scan_id or "")
        with self._counter_lock:
            self._scanned += 1
            if result.error:
                self._errors += 1
            if result.verdict == "malicious":
                self._threats += 1
            elif result.verdict == "suspicious":
                self._suspicious += 1
        with self._lock:
            self._progress.current_path = path
        if result.error:
            LOGGER.debug("Scan error on %s: %s", path, result.error)
            return
        if result.verdict == "clean":
            return

        action = ""
        if (result.verdict == "malicious"
                and self.quarantine is not None
                and self.cfg.get("scan.auto_quarantine", True)):
            entry = self.quarantine.quarantine_file(path, result)
            if entry:
                action = "quarantined" if entry.get("original_removed") else "quarantine_failed_remove"
        detection_id = self.db.log_detection(
            path=path, verdict=result.verdict, score=result.score,
            sha256=result.sha256, reasons=result.reasons, engine=result.engine,
            action=action, scan_id=scan_id or "")
        if self.on_detection:
            payload = result.as_dict()
            payload["action"] = action
            payload["detection_id"] = detection_id
            try:
                self.on_detection(payload)
            except Exception:
                LOGGER.exception("Detection callback failed")


class _ScanStopped(Exception):
    """Internal control-flow signal for an early stop."""


# ---------------------------------------------------------------------------
# Startup / "boot" scan registration
# ---------------------------------------------------------------------------
BOOT_VALUE_NAME = "AnAVBootScan"
BOOT_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
BOOT_SCRIPT_NAME = "an-av-bootscan"
BOOT_PLIST_NAME = "com.anav.bootscan"


def boot_scan_arguments() -> List[str]:
    """Return the command that starts a logon scan.

    A frozen build has no ``main.py`` next to the executable, so the frozen
    executable itself must be invoked with ``--boot-scan``.
    """
    if getattr(sys, "frozen", False):
        return [sys.executable, "--boot-scan"]
    python = config.get_python_executable()
    if config.IS_WINDOWS:
        pythonw = str(Path(python).with_name("pythonw.exe"))
        if Path(pythonw).exists():
            python = pythonw
    return [python, str(Path(config.BASE_DIR) / "main.py"), "--boot-scan"]


def boot_scan_command() -> str:
    return " ".join(f'"{argument}"' for argument in boot_scan_arguments())


def register_boot_scan(paths: Optional[Iterable[str]] = None) -> tuple[bool, str]:
    """Register a scan that runs once at the next logon.

    This is a logon-time scan, not a pre-boot driver scan; it still catches
    malware that hides from a running session because it starts before most
    user applications.
    """
    command = boot_scan_command()
    try:
        if config.IS_WINDOWS:
            import winreg

            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, BOOT_RUN_KEY, 0,
                                    winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, BOOT_VALUE_NAME, 0, winreg.REG_SZ, command)
            return True, "Startup scan scheduled for the next logon"
        if config.IS_LINUX:
            autostart = Path.home() / ".config" / "autostart"
            autostart.mkdir(parents=True, exist_ok=True)
            desktop = autostart / f"{BOOT_SCRIPT_NAME}.desktop"
            desktop.write_text(
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=An AV Startup Scan\n"
                f"Exec={command}\n"
                "X-GNOME-Autostart-enabled=true\n"
                "Terminal=false\n",
                encoding="utf-8")
            return True, f"Startup scan registered at {desktop}"
        if config.IS_MACOS:
            agents = Path.home() / "Library" / "LaunchAgents"
            agents.mkdir(parents=True, exist_ok=True)
            plist = agents / f"{BOOT_PLIST_NAME}.plist"
            arguments = "".join(
                f"<string>{xml_escape(argument)}</string>"
                for argument in boot_scan_arguments())
            plist.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                '<plist version="1.0"><dict>'
                f'<key>Label</key><string>{BOOT_PLIST_NAME}</string>'
                f'<key>ProgramArguments</key><array>{arguments}</array>'
                '<key>RunAtLoad</key><true/>'
                '</dict></plist>\n', encoding="utf-8")
            return True, f"Startup scan registered at {plist}"
        return False, "Startup scan registration is not supported on this platform"
    except PermissionError:
        return False, config.admin_required_message("Registering a startup scan")
    except Exception as exc:
        return False, f"Could not register startup scan: {exc}"


def unregister_boot_scan() -> tuple[bool, str]:
    try:
        if config.IS_WINDOWS:
            import winreg

            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, BOOT_RUN_KEY, 0,
                                    winreg.KEY_SET_VALUE) as key:
                    winreg.DeleteValue(key, BOOT_VALUE_NAME)
            except FileNotFoundError:
                pass
            return True, "Startup scan removed"
        if config.IS_LINUX:
            desktop = Path.home() / ".config" / "autostart" / f"{BOOT_SCRIPT_NAME}.desktop"
            desktop.unlink(missing_ok=True)
            return True, "Startup scan removed"
        if config.IS_MACOS:
            plist = (Path.home() / "Library" / "LaunchAgents"
                     / f"{BOOT_PLIST_NAME}.plist")
            plist.unlink(missing_ok=True)
            return True, "Startup scan removed"
        return False, "Not supported on this platform"
    except FileNotFoundError:
        return True, "Startup scan was not registered"
    except PermissionError:
        return False, config.admin_required_message("Removing the startup scan")
    except Exception as exc:
        return False, f"Could not remove startup scan: {exc}"


def is_boot_scan_registered() -> bool:
    if config.IS_WINDOWS:
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, BOOT_RUN_KEY, 0,
                                winreg.KEY_READ) as key:
                winreg.QueryValueEx(key, BOOT_VALUE_NAME)
            return True
        except (FileNotFoundError, OSError):
            return False
    if config.IS_LINUX:
        return (Path.home() / ".config" / "autostart"
                / f"{BOOT_SCRIPT_NAME}.desktop").exists()
    if config.IS_MACOS:
        return (Path.home() / "Library" / "LaunchAgents"
                / f"{BOOT_PLIST_NAME}.plist").exists()
    return False
