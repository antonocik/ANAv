"""Local HTTP bridge that lets the VB6 front-end drive the Python engine.

Binds to 127.0.0.1 only, requires a per-session token and returns flat
``key=value`` or tab-separated text so a VB6 client can parse responses without
a JSON library. The VB6 application starts it and it exits when its parent dies.
"""

from __future__ import annotations

import argparse
import logging
import os
import secrets
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import config
from core.app_update import AppUpdater
from core.clamav import ClamAVManager
from core.network_monitor import NetworkMonitor
from core.persistence_guard import HostsShield, PersistenceGuard
from core.privacy_guard import PrivacyGuard
from core.ransomware_shield import RansomwareShield
from core.realtime import RealtimeMonitor
from core.scheduler import ScanScheduler
from core.smadav import SmadavManager
from core.tools import FileShredder, SystemCleaner
from core.usb_guard import USBGuard
from main import build_engines, setup_logging

LOGGER = logging.getLogger("antivirus.bridge")

SHIELD_DEFINITIONS = {
    "realtime": ("shields.realtime", "Real-time protection"),
    "usb_guard": ("shields.usb_guard", "USB guard"),
    "ransomware_shield": ("shields.ransomware_shield", "Ransomware shield"),
    "persistence_guard": ("shields.persistence_guard", "Persistence guard"),
    "hosts_shield": ("shields.hosts_shield", "Hosts shield"),
    "privacy_guard": ("shields.privacy_guard", "Privacy guard"),
    "network_monitor": ("shields.network_monitor", "Network monitor"),
}

MAX_BODY = 1024 * 1024


def human_bytes(value: Any) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")


def as_int(value: Any, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def clean(value: Any) -> str:
    return (str(value).replace("\t", " ").replace("\r", " ")
            .replace("\n", " ").strip())


def tsv(columns: List[str], rows: Iterable[Dict[str, Any]]) -> str:
    lines = ["\t".join(columns)]
    for row in rows:
        lines.append("\t".join(clean(row.get(column, "")) for column in columns))
    return "\n".join(lines) + "\n"


def flatten(data: Dict[str, Any], prefix: str = "") -> str:
    lines: List[str] = []
    for key, value in data.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            lines.append(flatten(value, f"{name}_").rstrip("\n"))
        elif isinstance(value, (list, tuple, set)):
            lines.append(f"{name}_count={len(value)}")
        elif isinstance(value, bool):
            lines.append(f"{name}={1 if value else 0}")
        elif value is None:
            lines.append(f"{name}=")
        elif isinstance(value, float):
            lines.append(f"{name}={value:.2f}")
        else:
            lines.append(f"{name}={clean(value)}")
    return "\n".join(line for line in lines if line) + "\n"


class BridgeService:
    def __init__(self, token: str, start_shields: bool = True,
                 start_scheduler: bool = True):
        self.token = token
        self.cfg = config.CONFIG
        self._lock = threading.RLock()
        self._events: deque = deque(maxlen=1000)
        self._next_event_id = 1
        self._progress: Dict[str, Any] = {}
        self._startup_pending: Dict[str, Dict[str, Any]] = {}
        self._stopped = False
        self._status_cache: Optional[Dict[str, Any]] = None
        self._status_cache_time = 0.0
        self._startup_thread: Optional[threading.Thread] = None
        self._junk_lock = threading.Lock()
        self._junk_scanning = False
        self._junk_items: Optional[List[Dict[str, Any]]] = None
        self._junk_error = ""

        (self.db, self.updater, self.cloud, self.detector,
         self.quarantine, self.scanner) = build_engines()
        self.app_updater = AppUpdater(self.cfg)
        self.clamav = ClamAVManager(self.db, self.cfg, detector=self.detector)
        self.smadav = SmadavManager(self.db, self.cfg)
        try:
            self.db.purge_old_logs(int(self.cfg.get("logging.keep_days", 60)))
        except Exception:
            LOGGER.debug("Log purge failed", exc_info=True)

        self.realtime = RealtimeMonitor(self.db, self.detector, self.cfg,
                                        self.quarantine,
                                        on_event=self._on_component_event)
        self.usb_guard = USBGuard(self.db, self.detector, self.cfg,
                                  self.quarantine,
                                  on_event=self._on_component_event)
        self.ransomware = RansomwareShield(self.db, self.cfg,
                                           on_event=self._on_component_event)
        self.persistence = PersistenceGuard(self.db, self.cfg,
                                            on_event=self._on_component_event,
                                            quarantine=self.quarantine)
        self.hosts_shield = HostsShield(self.db, self.cfg,
                                        on_event=self._on_component_event)
        self.privacy = PrivacyGuard(self.db, self.cfg,
                                    on_event=self._on_component_event)
        self.network = NetworkMonitor(self.db, self.cfg,
                                      on_event=self._on_component_event)
        self.scheduler = ScanScheduler(self.db, self.cfg, self.scanner, self.updater,
                                       on_event=self._on_component_event,
                                       clamav=self.clamav)
        self.tools = SimpleNamespace(shredder=FileShredder(self.cfg),
                                     cleaner=SystemCleaner(self.cfg))
        self.components = {
            "realtime": self.realtime,
            "usb_guard": self.usb_guard,
            "ransomware_shield": self.ransomware,
            "persistence_guard": self.persistence,
            "hosts_shield": self.hosts_shield,
            "privacy_guard": self.privacy,
            "network_monitor": self.network,
        }

        self.scanner.on_progress = self._on_progress
        self.scanner.on_detection = self._on_detection
        self.scanner.on_finished = self._on_finished

        if start_shields:
            # The HTTP listener must become available immediately. Starting
            # seven Windows probes first made the VB6 client sit in a blocking
            # ping and look unresponsive during engine startup.
            self._startup_thread = threading.Thread(
                target=self._start_configured_shields,
                name="BridgeShieldStartup", daemon=True)
            self._startup_thread.start()
        if start_scheduler:
            self.scheduler.start()

    def _start_configured_shields(self) -> None:
        for name, (cfg_key, label) in SHIELD_DEFINITIONS.items():
            if self._stopped:
                return
            if not self.cfg.get(cfg_key, False):
                continue
            try:
                started = self.components[name].start()
            except Exception:
                LOGGER.exception("Failed to start %s", label)
                started = False
            if not started:
                LOGGER.warning("%s did not start; marking disabled", label)
                self.cfg.set(cfg_key, False)

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        startup, self._startup_thread = self._startup_thread, None
        if startup is not None and startup is not threading.current_thread():
            startup.join(timeout=3)
        for component in (self.scanner, self.scheduler, self.realtime,
                          self.usb_guard, self.ransomware, self.persistence,
                          self.hosts_shield, self.privacy, self.network):
            try:
                if hasattr(component, "stop"):
                    component.stop()
            except Exception:
                LOGGER.exception("Failed to stop %s", type(component).__name__)
        try:
            self.db.close_all()
        except Exception:
            LOGGER.debug("Database close failed", exc_info=True)

    def _push_event(self, event_type: str, level: str = "info",
                    message: str = "", **extra: Any) -> None:
        with self._lock:
            event = {
                "id": self._next_event_id,
                "type": event_type,
                "level": level,
                "message": message,
            }
            event.update(extra)
            self._next_event_id += 1
            self._events.append(event)

    def _on_progress(self, info: Dict[str, Any]) -> None:
        with self._lock:
            self._progress = dict(info)

    def _on_detection(self, payload: Dict[str, Any]) -> None:
        threat = payload.get("threat_name") or "Suspicious file"
        verdict = str(payload.get("verdict", "suspicious"))
        level = "error" if verdict == "malicious" else "warning"
        message = f"{threat} - {payload.get('path', '')}"
        self._push_event("detection", level, message,
                         path=payload.get("path", ""), verdict=verdict,
                         score=payload.get("score", 0))

    def _on_finished(self, info: Dict[str, Any]) -> None:
        with self._lock:
            self._progress = dict(info)
        message = (f"Scan {info.get('status', 'finished')}: "
                   f"{info.get('scanned', 0)} files, {info.get('threats', 0)} threats")
        self._push_event("scan_finished", "info", message)

    def _on_component_event(self, payload: Dict[str, Any]) -> None:
        event_type = str(payload.get("type", ""))
        level = "info"
        message = str(payload.get("message", ""))
        extra: Dict[str, Any] = {}
        if event_type == "file_threat":
            level = "error" if payload.get("verdict") == "malicious" else "warning"
            message = (f"{payload.get('threat_name') or 'Suspicious file'} - "
                       f"{payload.get('path', '')}")
            extra["path"] = payload.get("path", "")
        elif event_type == "usb_detected":
            extra["mount"] = payload.get("mount", "")
        elif event_type == "usb_scan_finished":
            summary = payload.get("summary") or {}
            message = (f"USB scan: {summary.get('files', 0)} files, "
                       f"{summary.get('threats', 0)} threats")
            level = "warning" if summary.get("threats") else "success"
        elif event_type == "ransomware_detected":
            level = "critical"
            culprits = payload.get("culprits") or []
            killed = payload.get("killed") or []
            if culprits:
                message += "\nCulprits: " + ", ".join(
                    f"{item.get('name')} ({item.get('pid')})" for item in culprits[:5])
            if killed:
                message += "\nTerminated: " + ", ".join(
                    f"{item.get('name')} ({item.get('pid')})" for item in killed)
        elif event_type == "hosts_modified":
            alert = payload.get("alert") or {}
            findings = alert.get("findings") or []
            level = "critical" if findings else "warning"
            if findings:
                message += "\n" + "\n".join(findings[:5])
        elif event_type == "startup_new":
            entry = payload.get("entry") or {}
            entry_id = str(entry.get("id", ""))
            if entry_id:
                self._startup_pending[entry_id] = entry
            extra.update({
                "entry_id": entry_id,
                "entry_name": entry.get("name", ""),
                "entry_location": entry.get("location", ""),
                "entry_command": entry.get("command", ""),
            })
            level = "warning"
            message = f"New startup entry: {entry.get('name', '')}"
        elif event_type == "privacy_access":
            entry = payload.get("entry") or {}
            level = "warning"
            message = f"{entry.get('name')} is using the {entry.get('device')}"
        elif event_type == "network_blacklist":
            level = "critical"
        elif event_type == "error":
            level = "warning"
        elif event_type in ("realtime_started", "usb_guard_started",
                            "ransomware_shield_started", "persistence_started",
                            "hosts_started", "privacy_started", "network_started"):
            level = "success"
        elif event_type in ("realtime_stopped", "usb_guard_stopped",
                            "ransomware_shield_stopped", "persistence_stopped",
                            "hosts_stopped", "privacy_stopped", "network_stopped"):
            level = "warning"
        self._push_event(event_type, level, message, **extra)

    def start_clamav_update(self, force_download: bool = False) -> Tuple[bool, str]:
        if self.clamav.status().get("update_running"):
            return False, "A ClamAV update is already running"
        def runner() -> None:
            result = self.clamav.update(force_download=force_download)
            self._push_event(
                "clamav_update_finished",
                "success" if result.get("ok") else "error",
                str(result.get("message", "ClamAV update finished")))
        threading.Thread(target=runner, name="ClamAVUpdate", daemon=True).start()
        return True, "ClamAV database update started"

    def start_clamav_import(self, path: str) -> Tuple[bool, str]:
        if not path:
            return False, "No ClamAV database path supplied"
        candidate = Path(path).expanduser()
        if not candidate.is_file():
            return False, f"ClamAV database not found: {path}"
        def runner() -> None:
            result = self.clamav.import_file(candidate)
            self._push_event(
                "clamav_update_finished",
                "success" if result.get("ok") else "error",
                str(result.get("message", "ClamAV import finished")))
        threading.Thread(target=runner, name="ClamAVImport", daemon=True).start()
        return True, f"Import started for {candidate.name}"

    def start_smadav_import(self, path: str) -> Tuple[bool, str]:
        if not path:
            return False, "No Smadav hash-list path supplied"
        candidate = Path(path).expanduser()
        if not candidate.is_file():
            return False, f"Smadav hash list not found: {path}"
        def runner() -> None:
            result = self.smadav.import_hash_list(candidate)
            self._push_event(
                "smadav_import_finished",
                "success" if result.get("ok") else "error",
                str(result.get("message", "Smadav import finished")))
        threading.Thread(target=runner, name="SmadavImport", daemon=True).start()
        return True, f"Import started for {candidate.name}"

    def events_since(self, since: int) -> List[Dict[str, Any]]:
        with self._lock:
            return [event for event in self._events if event["id"] > since]

    def status(self) -> Dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if self._status_cache is not None and now - self._status_cache_time < 1.5:
                return dict(self._status_cache)
        progress = self.scanner.current_progress
        stats = self.db.detection_stats()
        last_scan = self.db.last_scan() or {}
        network = self.network.status()
        ransomware = self.ransomware.status()
        hosts = self.hosts_shield.status()
        persistence = self.persistence.status()
        privacy = self.privacy.status()
        usb_last = self.usb_guard.last_scan or {}
        clamav_status = self.clamav.status()
        smadav_status = self.smadav.status()
        with self._lock:
            event_last = self._next_event_id - 1
        result = {
            "ok": True,
            "version": config.APP_VERSION,
            "platform": "Windows" if config.IS_WINDOWS else os.name,
            "admin": config.is_admin(),
            "signatures": self.db.signature_count(),
            "clamav_hashes": self.db.signature_count("clamav"),
            "clamav_installed": bool(clamav_status.get("available")),
            "clamav_engine": clamav_status.get("engine_version", ""),
            "clamav_last_update": clamav_status.get("last_update", ""),
            "clamav_update_running": clamav_status.get("update_running", False),
            "smadav_hashes": self.db.signature_count("smadav"),
            "smadav_installed": smadav_status.get("installed", False),
            "smadav_database": smadav_status.get("database", ""),
            "smadav_definitions": smadav_status.get("definitions", 0),
            "smadav_last_import": smadav_status.get("last_import", ""),
            "quarantine": self.db.quarantine_count(),
            "threats": stats.get("total", 0),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "today": stats.get("today", 0),
            "scan_status": progress.get("status", "idle"),
            "scan_type": progress.get("scan_type", ""),
            "scan_scanned": progress.get("scanned", 0),
            "scan_total": progress.get("total", 0),
            "scan_threats": progress.get("threats", 0),
            "scan_suspicious": progress.get("suspicious", 0),
            "scan_errors": progress.get("errors", 0),
            "scan_percent": progress.get("percent", 0),
            "scan_path": progress.get("current_path", ""),
            "scan_elapsed": progress.get("elapsed_text", ""),
            "scan_eta": progress.get("eta_text", ""),
            **last_scan_fields(last_scan),
            "shield_realtime": bool(getattr(self.components["realtime"], "is_running", False)),
            "shield_usb_guard": bool(getattr(self.components["usb_guard"], "is_running", False)),
            "shield_ransomware": bool(getattr(self.components["ransomware_shield"], "is_running", False)),
            "shield_persistence": bool(getattr(self.components["persistence_guard"], "is_running", False)),
            "shield_hosts": bool(getattr(self.components["hosts_shield"], "is_running", False)),
            "shield_privacy": bool(getattr(self.components["privacy_guard"], "is_running", False)),
            "shield_network": bool(getattr(self.components["network_monitor"], "is_running", False)),
            "vt_enabled": self.cloud.enabled,
            "vt_key_set": bool(self.cloud.api_key),
            "yara_loaded": self.detector.yara_status.get("loaded", False),
            "yara_error": self.detector.yara_status.get("error", ""),
            "canaries": ransomware.get("canaries", 0),
            "canary_folders": ransomware.get("folders", 0),
            "hosts_findings": len(hosts.get("findings") or []),
            "hosts_path": hosts.get("path", ""),
            "persistence_entries": persistence.get("entries", 0),
            "persistence_pending": persistence.get("pending", 0),
            "privacy_active": len(privacy.get("active") or []),
            "usb_devices": len(self.usb_guard.list_removable()),
            "usb_last_files": usb_last.get("files", 0),
            "usb_last_threats": usb_last.get("threats", 0),
            "network_connections": network.get("connections", 0),
            "network_blacklisted": network.get("blacklisted", 0),
            "network_blacklist_entries": network.get("blacklist_entries", 0),
            "schedules": len(self.db.list_schedules()),
            "event_last": event_last,
            "db_path": str(config.DB_FILE),
            "quarantine_dir": str(config.QUARANTINE_DIR),
        }
        with self._lock:
            self._status_cache = dict(result)
            self._status_cache_time = time.monotonic()
        return result

    def settings(self) -> Dict[str, Any]:
        key = self.cloud.api_key
        hint = ("*" * max(0, len(key) - 4) + key[-4:]) if key else ""
        exclusions = self.cfg.get("scan.exclusions", []) or []
        return {
            "ok": True,
            "vt_key_set": bool(key),
            "vt_key_hint": hint,
            "vt_enabled": self.cloud.enabled,
            "threads": self.cfg.get("scan.worker_threads", 8),
            "max_mb": self.cfg.get("scan.max_file_size_mb", 256),
            "deep": self.cfg.get("scan.deep_scan", True),
            "auto_quarantine": self.cfg.get("scan.auto_quarantine", True),
            "signature_url": self.cfg.get("scheduler.signature_update_url", ""),
            "yara_url": self.cfg.get("scheduler.yara_update_url", ""),
            "clamav_url": self.cfg.get("clamav.download_url", ""),
            "clamav_auto": self.cfg.get("clamav.auto_update", False),
            "smadav_url": self.cfg.get("smadav.hash_list_url", ""),
            "smadav_auto": self.cfg.get("smadav.auto_update", False),
            "update_enabled": self.cfg.get("scheduler.signature_update_enabled", False),
            "update_hours": self.cfg.get("scheduler.signature_update_hours", 24),
            "close_to_tray": self.cfg.get("ui.close_to_tray", True),
            "show_notifications": self.cfg.get("ui.show_notifications", True),
            "start_minimized": self.cfg.get("ui.start_minimized", False),
            "exclusions": "|".join(str(item) for item in exclusions),
        }

    def save_settings(self, params: Dict[str, str]) -> Tuple[bool, str]:
        cfg = self.cfg
        if params.get("vt_key", "").strip():
            cfg.set("cloud.virustotal_api_key", params["vt_key"].strip())
        if "vt_enabled" in params:
            cfg.set("cloud.virustotal_enabled", as_bool(params["vt_enabled"]))
        if "threads" in params:
            cfg.set("scan.worker_threads", max(1, min(32, as_int(params["threads"], 8))))
        if "max_mb" in params:
            cfg.set("scan.max_file_size_mb",
                    max(1, min(4096, as_int(params["max_mb"], 256))))
        if "deep" in params:
            cfg.set("scan.deep_scan", as_bool(params["deep"]))
        if "auto_quarantine" in params:
            cfg.set("scan.auto_quarantine", as_bool(params["auto_quarantine"]))
        if "signature_url" in params:
            cfg.set("scheduler.signature_update_url", params["signature_url"].strip())
        if "yara_url" in params:
            cfg.set("scheduler.yara_update_url", params["yara_url"].strip())
        if "clamav_url" in params:
            cfg.set("clamav.download_url", params["clamav_url"].strip()
                    or "https://database.clamav.net")
        if "clamav_auto" in params:
            cfg.set("clamav.auto_update", as_bool(params["clamav_auto"]))
        if "smadav_url" in params:
            cfg.set("smadav.hash_list_url", params["smadav_url"].strip())
        if "smadav_auto" in params:
            cfg.set("smadav.auto_update", as_bool(params["smadav_auto"]))
        if "update_enabled" in params:
            cfg.set("scheduler.signature_update_enabled",
                    as_bool(params["update_enabled"]))
        if "update_hours" in params:
            cfg.set("scheduler.signature_update_hours",
                    max(1, as_int(params["update_hours"], 24)))
        if "close_to_tray" in params:
            cfg.set("ui.close_to_tray", as_bool(params["close_to_tray"]))
        if "show_notifications" in params:
            cfg.set("ui.show_notifications", as_bool(params["show_notifications"]))
        if "start_minimized" in params:
            cfg.set("ui.start_minimized", as_bool(params["start_minimized"]))
        if "exclusions" in params:
            raw = params["exclusions"].replace("|", "\n")
            cfg.set("scan.exclusions", [line.strip() for line in raw.splitlines()
                                        if line.strip()])
        self.detector.reload_config()
        if self.realtime.is_running:
            self.realtime.stop()
            self.cfg.set("shields.realtime", self.realtime.start())
        return True, "Settings saved"

    def start_scan(self, scan_type: str,
                   paths: Optional[List[str]] = None) -> Tuple[bool, str]:
        if self.scanner.is_running:
            return False, "A scan is already running"
        started = self.scanner.start(scan_type=scan_type, paths=paths)
        if started:
            return True, f"{scan_type.capitalize()} scan started"
        return False, "No scannable paths were found"

    def set_shield(self, name: str, enabled: bool) -> Tuple[bool, str]:
        definition = SHIELD_DEFINITIONS.get(name)
        if not definition:
            return False, "Unknown shield"
        cfg_key, label = definition
        component = self.components[name]
        if enabled:
            try:
                started = component.start()
            except Exception as exc:
                LOGGER.exception("Failed to start %s", label)
                return False, f"Could not start {label}: {exc}"
            if not started:
                self.cfg.set(cfg_key, False)
                return False, f"{label} could not start"
            self.cfg.set(cfg_key, True)
            return True, f"{label} enabled"
        try:
            component.stop()
        except Exception:
            LOGGER.exception("Failed to stop %s", label)
        self.cfg.set(cfg_key, False)
        return True, f"{label} disabled"

    def simulate_tamper(self) -> Tuple[bool, str]:
        return self.ransomware.simulate_tamper()

    def usb_scan(self, mount: str) -> Tuple[bool, str]:
        if not mount:
            return False, "No mount point supplied"
        if self.usb_guard.scan_device(mount):
            return True, f"USB scan started for {mount}"
        return False, "USB scan could not start"

    def shred(self, path: str, passes: int) -> Tuple[bool, str]:
        result = self.tools.shredder.shred_file(path, passes)
        return bool(result.get("ok")), str(result.get("message", ""))

    def junk_status(self, start: bool = False, force: bool = False) -> Dict[str, Any]:
        with self._junk_lock:
            should_start = start and not self._junk_scanning and (
                force or self._junk_items is None)
            if should_start:
                self._junk_scanning = True
                self._junk_error = ""
                if force:
                    self._junk_items = None
                threading.Thread(target=self._run_junk_scan,
                                 name="JunkScan", daemon=True).start()
            return {
                "scanning": self._junk_scanning,
                "items": [dict(item) for item in (self._junk_items or [])],
                "error": self._junk_error,
            }

    def _run_junk_scan(self) -> None:
        items: List[Dict[str, Any]] = []
        error = ""
        try:
            items = list(self.tools.cleaner.scan().get("items", []))
        except Exception as exc:
            error = str(exc)
            LOGGER.exception("Junk scan failed")
        finally:
            with self._junk_lock:
                self._junk_items = items
                self._junk_error = error
                self._junk_scanning = False

    def junk_clean(self, labels: Optional[List[str]]) -> Tuple[bool, str]:
        result = self.tools.cleaner.clean(labels)
        with self._junk_lock:
            self._junk_items = None
            self._junk_error = ""
        return True, (f"Removed {result.get('removed', 0)} files "
                      f"({result.get('bytes_text', '0 B')}), "
                      f"{result.get('failed', 0)} skipped")

    def add_schedule(self, params: Dict[str, str]) -> Tuple[bool, str]:
        name = params.get("name", "").strip() or "Scheduled scan"
        scan_type = params.get("type", "quick").lower()
        frequency = params.get("freq", "daily").lower()
        run_time = params.get("time", "02:00").strip()
        weekday = as_int(params.get("weekday", 0), 0)
        try:
            time.strptime(run_time, "%H:%M")
        except ValueError:
            return False, "Time must use HH:MM"
        if scan_type not in ("quick", "full", "custom", "boot"):
            return False, "Invalid scan type"
        if frequency not in ("daily", "weekly", "monthly"):
            return False, "Invalid frequency"
        if not 0 <= weekday <= 6:
            return False, "Weekday must be between 0 (Monday) and 6 (Sunday)"
        raw_paths = params.get("paths", "")
        paths = [item.strip() for item in
                 raw_paths.replace("\n", "|").split("|") if item.strip()] or None
        if scan_type == "custom" and not paths:
            return False, "Custom schedules require at least one path"
        self.db.add_schedule(name=name, scan_type=scan_type, frequency=frequency,
                             run_time=run_time, weekday=weekday, paths=paths,
                             enabled=True)
        return True, f"Schedule '{name}' added"

    def add_whitelist(self, path: str) -> Tuple[bool, str]:
        if not path:
            return False, "No file supplied"
        try:
            sha256, _md5, _size = self.detector.hash_file(path)
        except (OSError, PermissionError) as exc:
            return False, f"Could not read file: {exc}"
        resolved = str(Path(path).resolve())
        if self.db.add_whitelist(file_hash=sha256, path=resolved, reason="user"):
            return True, f"Whitelisted {Path(path).name}"
        return False, "Could not save whitelist entry"

    def remove_whitelist(self, entry_id: int) -> Tuple[bool, str]:
        self.db.remove_whitelist(entry_id)
        return True, "Whitelist entry removed"

    def startup_decision(self, entry_id: str, decision: str) -> Tuple[bool, str]:
        if decision not in ("allow", "block"):
            return False, "Decision must be allow or block"
        ok, message = self.persistence.apply_decision(entry_id, decision)
        with self._lock:
            self._startup_pending.pop(entry_id, None)
        return ok, message


def pretty_time(value: Any) -> str:
    text = str(value or "")
    if "T" in text:
        text = text.replace("T", " ").replace("Z", "")
    return text[:19]


def last_scan_fields(last_scan: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Map the SQLite scan-history row to the flat bridge status keys."""
    last_scan = last_scan or {}
    return {
        "last_scan_type": last_scan.get("scan_type", ""),
        "last_scan_status": last_scan.get("status", ""),
        "last_scan_files": last_scan.get("files", last_scan.get("files_scanned", 0)),
        "last_scan_threats": last_scan.get("threats", 0),
        "last_scan_time": last_scan.get("ts", last_scan.get("started_at", "")),
    }



def detection_rows(service: BridgeService, limit: int = 200) -> List[Dict[str, Any]]:
    rows = []
    for entry in service.db.list_detections(limit=limit):
        reasons = entry.get("reasons") or []
        rows.append({
            "time": pretty_time(entry.get("ts")),
            "verdict": str(entry.get("verdict", "")).upper(),
            "score": entry.get("score", 0),
            "threat": str(reasons[0]) if reasons else str(entry.get("engine", "")),
            "path": entry.get("path", ""),
            "action": entry.get("action", "") or "-",
            "engine": entry.get("engine", ""),
        })
    return rows


def quarantine_rows(service: BridgeService) -> List[Dict[str, Any]]:
    rows = []
    for entry in service.quarantine.list_entries():
        rows.append({
            "id": entry.get("id", ""),
            "threat": entry.get("threat_name", ""),
            "size": human_bytes(entry.get("size", 0)),
            "created": pretty_time(entry.get("created_at")),
            "original_path": entry.get("original_path", ""),
            "state": "present" if entry.get("exists") else "missing",
        })
    return rows


def network_rows(service: BridgeService, limit: int = 300) -> List[Dict[str, Any]]:
    rows = []
    for entry in service.network.get_connections(limit=limit):
        flag = "BLACKLISTED" if entry.get("blacklisted") else (
            "odd port" if entry.get("suspicious_port") else "")
        rows.append({
            "pid": entry.get("pid", 0),
            "process": entry.get("process", ""),
            "remote": entry.get("remote", ""),
            "local": entry.get("local", ""),
            "state": entry.get("status", ""),
            "flag": flag,
        })
    return rows


def schedule_rows(service: BridgeService) -> List[Dict[str, Any]]:
    rows = []
    for entry in service.db.list_schedules():
        rows.append({
            "id": entry.get("id", ""),
            "name": entry.get("name", ""),
            "type": str(entry.get("scan_type", "")).capitalize(),
            "frequency": str(entry.get("frequency", "")).capitalize(),
            "time": entry.get("run_time", ""),
            "enabled": "yes" if entry.get("enabled") else "no",
            "last_run": pretty_time(entry.get("last_run")) or "never",
        })
    return rows


def whitelist_rows(service: BridgeService) -> List[Dict[str, Any]]:
    rows = []
    for entry in service.db.list_whitelist():
        rows.append({
            "id": entry.get("id", ""),
            "hash": entry.get("hash", "") or "-",
            "path": entry.get("path", "") or "-",
            "reason": entry.get("reason", ""),
        })
    return rows


def event_rows(service: BridgeService, since: int) -> List[Dict[str, Any]]:
    rows = []
    for event in service.events_since(since):
        rows.append({
            "id": event.get("id", 0),
            "type": event.get("type", ""),
            "level": event.get("level", "info"),
            "message": event.get("message", ""),
            "entry_id": event.get("entry_id", ""),
            "entry_name": event.get("entry_name", ""),
            "entry_location": event.get("entry_location", ""),
            "entry_command": event.get("entry_command", ""),
            "mount": event.get("mount", ""),
        })
    return rows


class BridgeHandler(BaseHTTPRequestHandler):
    service: BridgeService
    server_version = "AnAVBridge/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        LOGGER.debug("%s - %s", self.address_string(), fmt % args)

    def _send(self, text: str, status: int = 200,
              content_type: str = "text/plain; charset=utf-8") -> None:
        payload = text.encode("utf-8", "replace")
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _ok(self, success: bool, message: str) -> None:
        self._send(f"ok={1 if success else 0}\nmessage={clean(message)}\n")

    def _authorized(self) -> bool:
        provided = self.headers.get("X-AV-Token", "")
        if not provided or not secrets.compare_digest(provided, self.service.token):
            self._send("ok=0\nmessage=unauthorized\n", 401)
            return False
        return True

    def _params(self, query: str, body: str) -> Dict[str, str]:
        values: Dict[str, List[str]] = {}
        for source in (query, body):
            if not source:
                continue
            for key, items in parse_qs(source, keep_blank_values=True).items():
                values.setdefault(key, []).extend(items)
        return {key: items[0] for key, items in values.items()}

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _handle(self, method: str) -> None:
        if not self._authorized():
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        body = ""
        if method == "POST":
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                length = 0
            if length < 0 or length > MAX_BODY:
                self._send("ok=0\nmessage=request too large\n", 413)
                return
            if length:
                body = self.rfile.read(length).decode("utf-8", "replace")
        params = self._params(parsed.query, body)
        service = self.service
        try:
            if path == "/api/ping.txt":
                self._send(f"ok=1\nversion={config.APP_VERSION}\npid={os.getpid()}\n")
            elif path == "/api/app/update/check":
                self._send(flatten(service.app_updater.check()))
            elif path == "/api/status.txt":
                self._send(flatten(service.status()))
            elif path == "/api/settings.txt":
                self._send(flatten(service.settings()))
            elif path == "/api/events.txt":
                since = as_int(params.get("since", 0), 0)
                self._send(tsv(["id", "type", "level", "message", "entry_id",
                                "entry_name", "entry_location", "entry_command",
                                "mount"], event_rows(service, since)))
            elif path == "/api/detections.txt":
                limit = max(1, min(1000, as_int(params.get("limit", 200), 200)))
                self._send(tsv(["time", "verdict", "score", "threat", "path",
                                "action", "engine"], detection_rows(service, limit)))
            elif path == "/api/quarantine.txt":
                self._send(tsv(["id", "threat", "size", "created", "original_path",
                                "state"], quarantine_rows(service)))
            elif path == "/api/network.txt":
                limit = max(1, min(1000, as_int(params.get("limit", 300), 300)))
                self._send(tsv(["pid", "process", "remote", "local", "state", "flag"],
                               network_rows(service, limit)))
            elif path == "/api/schedules.txt":
                self._send(tsv(["id", "name", "type", "frequency", "time", "enabled",
                                "last_run"], schedule_rows(service)))
            elif path == "/api/whitelist.txt":
                self._send(tsv(["id", "hash", "path", "reason"],
                               whitelist_rows(service)))
            elif path == "/api/clamav.txt":
                self._send(flatten(service.clamav.status()))
            elif path == "/api/smadav.txt":
                self._send(flatten(service.smadav.status()))
            elif path == "/api/tools/junk.txt":
                junk = service.junk_status(start=as_bool(params.get("start", 0)),
                                           force=as_bool(params.get("force", 0)))
                rows = [{"label": item.get("label", ""),
                         "path": item.get("path", ""),
                         "files": item.get("files", 0),
                         "size": item.get("bytes_text", "0 B"),
                         "available": "yes" if item.get("available") else "no"}
                        for item in junk.get("items", [])]
                prefix = (f"scanning={1 if junk.get('scanning') else 0}\n"
                          f"error={clean(junk.get('error', ''))}\n")
                self._send(prefix + tsv(
                    ["label", "path", "files", "size", "available"], rows))
            else:
                self._handle_post(path, params, method)
        except Exception as exc:
            LOGGER.exception("Bridge request failed: %s %s", method, path)
            self._send(f"ok=0\nmessage={clean(exc)}\n", 500)

    def _handle_post(self, path: str, params: Dict[str, str],
                     method: str) -> None:
        service = self.service
        if method != "POST":
            self._send("ok=0\nmessage=not found\n", 404)
            return
        if path == "/api/scan/start":
            scan_type = params.get("type", "quick").lower()
            if scan_type not in ("quick", "full", "custom", "boot"):
                self._ok(False, "Invalid scan type")
                return
            raw_paths = params.get("paths", "")
            paths = [item.strip() for item in
                     raw_paths.replace("\n", "|").split("|") if item.strip()] or None
            if scan_type == "custom" and not paths:
                self._ok(False, "Custom scan requires at least one path")
                return
            self._ok(*service.start_scan(scan_type, paths))
        elif path == "/api/scan/pause":
            service.scanner.pause()
            self._ok(True, "Scan paused")
        elif path == "/api/scan/resume":
            service.scanner.resume()
            self._ok(True, "Scan resumed")
        elif path == "/api/scan/stop":
            service.scanner.stop()
            self._ok(True, "Scan stopping")
        elif path == "/api/quarantine/restore":
            self._ok(*service.quarantine.restore(as_int(params.get("id", 0), 0)))
        elif path == "/api/quarantine/delete":
            self._ok(*service.quarantine.delete_forever(
                as_int(params.get("id", 0), 0)))
        elif path == "/api/shields/toggle":
            self._ok(*service.set_shield(params.get("name", ""),
                                         as_bool(params.get("enabled", 0))))
        elif path == "/api/shields/reload_realtime":
            if service.realtime.is_running:
                service.realtime.stop()
            if service.realtime.start():
                service.cfg.set("shields.realtime", True)
                self._ok(True, "Real-time protection reloaded")
            else:
                service.cfg.set("shields.realtime", False)
                self._ok(False, "Real-time protection could not be started")
        elif path == "/api/shields/redeploy_canaries":
            deployed = service.ransomware.deploy_canaries()
            self._ok(bool(deployed), f"Deployed {len(deployed)} canary files")
        elif path == "/api/shields/simulate_tamper":
            self._ok(*service.simulate_tamper())
        elif path == "/api/shields/hosts_restore":
            self._ok(*service.hosts_shield.restore())
        elif path == "/api/shields/hosts_accept":
            self._ok(*service.hosts_shield.accept_current())
        elif path == "/api/shields/privacy_trust":
            name = params.get("name", "").strip()
            if not name:
                self._ok(False, "Process name is required")
            else:
                service.privacy.trust(name)
                self._ok(True, f"{name} trusted")
        elif path == "/api/usb/scan":
            self._ok(*service.usb_scan(params.get("mount", "")))
        elif path == "/api/network/kill":
            self._ok(*service.network.kill_process(
                as_int(params.get("pid", 0), 0)))
        elif path == "/api/network/reload":
            count = service.network.load_blacklist()
            service.network.snapshot()
            self._ok(True, f"Loaded {count} blacklist entries")
        elif path == "/api/smadav/import":
            self._ok(*service.start_smadav_import(params.get("path", "")))
        elif path == "/api/schedules/add":
            self._ok(*service.add_schedule(params))
        elif path == "/api/schedules/delete":
            service.db.delete_schedule(as_int(params.get("id", 0), 0))
            self._ok(True, "Schedule deleted")
        elif path == "/api/schedules/run":
            ok = service.scheduler.run_now(as_int(params.get("id", 0), 0))
            self._ok(ok, "Scheduled scan started" if ok else "Could not start scan")
        elif path == "/api/tools/shred":
            passes = max(1, min(7, as_int(params.get("passes", 3), 3)))
            self._ok(*service.shred(params.get("path", ""), passes))
        elif path == "/api/tools/junk_clean":
            labels = [item.strip() for item in
                      params.get("labels", "").split("|") if item.strip()] or None
            self._ok(*service.junk_clean(labels))
        elif path == "/api/update/signatures":
            result = service.updater.update_signatures(params.get("source") or None)
            self._ok(bool(result.get("ok")), str(result.get("message", "")))
        elif path == "/api/update/yara":
            result = service.updater.update_yara(params.get("source") or None)
            self._ok(bool(result.get("ok")), str(result.get("message", "")))
        elif path == "/api/update/clamav":
            self._ok(*service.start_clamav_update(
                as_bool(params.get("force", 0))))
        elif path == "/api/clamav/import":
            self._ok(*service.start_clamav_import(params.get("path", "")))
        elif path == "/api/clamav/purge":
            removed = service.clamav.purge_imported()
            self._ok(True, f"Removed {removed} ClamAV hashes")
        elif path == "/api/virustotal/test":
            result = service.cloud.test_connection()
            self._ok(bool(result.get("ok")), str(result.get("message", "")))
        elif path == "/api/settings/save":
            self._ok(*service.save_settings(params))
        elif path == "/api/whitelist/add":
            self._ok(*service.add_whitelist(params.get("path", "")))
        elif path == "/api/whitelist/remove":
            self._ok(*service.remove_whitelist(as_int(params.get("id", 0), 0)))
        elif path == "/api/startup/decision":
            self._ok(*service.startup_decision(params.get("id", ""),
                                               params.get("decision", "")))
        elif path == "/api/shutdown":
            self._send("ok=1\nmessage=Bridge shutting down\n")
            threading.Thread(target=self.server.shutdown, daemon=True).start()
        else:
            self._send("ok=0\nmessage=not found\n", 404)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return True
    try:
        import psutil
        return psutil.pid_exists(pid)
    except ImportError:
        if os.name == "nt":
            return True
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


def _watch_parent(pid: int, service: BridgeService,
                  server: ThreadingHTTPServer) -> None:
    while True:
        time.sleep(2)
        if not _pid_alive(pid):
            LOGGER.info("Parent process %s exited; stopping bridge", pid)
            try:
                service.stop()
            finally:
                try:
                    server.shutdown()
                except Exception:
                    pass
                os._exit(0)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="An AV local bridge")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--token", default="")
    parser.add_argument("--parent-pid", type=int, default=0)
    parser.add_argument("--no-shields", action="store_true")
    parser.add_argument("--no-scheduler", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    setup_logging(args.verbose)
    token = args.token.strip() or secrets.token_urlsafe(32)
    LOGGER.info("Starting bridge on 127.0.0.1:%s (parent pid %s)",
                args.port, args.parent_pid or "-")
    try:
        service = BridgeService(token, start_shields=not args.no_shields,
                                start_scheduler=not args.no_scheduler)
    except Exception as exc:
        LOGGER.exception("Could not initialise bridge service")
        print(f"BRIDGE_ERROR message={exc}", flush=True)
        return 1
    BridgeHandler.service = service
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), BridgeHandler)
    except OSError as exc:
        print(f"BRIDGE_ERROR port={args.port} message={exc}", flush=True)
        service.stop()
        return 1
    server.daemon_threads = True
    print(f"BRIDGE_READY port={args.port} token={token} pid={os.getpid()}",
          flush=True)
    if args.parent_pid:
        threading.Thread(target=_watch_parent,
                         args=(args.parent_pid, service, server),
                         name="ParentWatchdog", daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        service.stop()
        try:
            server.server_close()
        except Exception:
            pass
    LOGGER.info("Bridge stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
