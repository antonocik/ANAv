"""Network connection monitor with IP blacklist matching.

Polls ``psutil.net_connections`` and maps each socket to its owning process.
Connections whose remote address matches ``data/ip_blacklist.txt`` raise an
alert; the latest snapshot is exposed for the Network page.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import config

LOGGER = logging.getLogger(__name__)

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None

SUSPICIOUS_PORTS = {4444, 4445, 1337, 31337, 6667, 6697, 9001, 9050, 5900, 23}


class NetworkMonitor:
    def __init__(self, db, cfg=None, on_event: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.on_event = on_event
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False
        self._lock = threading.RLock()
        self._connections: List[Dict[str, Any]] = []
        self._blacklist: List[Any] = []
        self._blacklist_raw: List[str] = []
        self._process_cache: Dict[int, Tuple[float, str, str]] = {}
        self._last_alert: Dict[str, float] = {}
        self._last_access_alert = 0.0
        self._last_scan = 0.0
        self.load_blacklist()

    # ------------------------------------------------------------------
    # Blacklist
    # ------------------------------------------------------------------
    def blacklist_path(self) -> Path:
        configured = self.cfg.get("network.blacklist_file") or str(config.DEFAULT_IP_BLACKLIST)
        return Path(configured).expanduser()

    def load_blacklist(self) -> int:
        path = self.blacklist_path()
        entries: List[Any] = []
        raw: List[str] = []
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError) as exc:
            LOGGER.warning("Cannot read IP blacklist %s: %s", path, exc)
            self._blacklist, self._blacklist_raw = [], []
            return 0
        for line in content.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                entries.append(ipaddress.ip_network(line, strict=False))
                raw.append(line)
            except ValueError:
                LOGGER.debug("Invalid blacklist entry: %s", line)
        with self._lock:
            self._blacklist = entries
            self._blacklist_raw = raw
        return len(entries)

    @property
    def blacklist_entries(self) -> List[str]:
        return list(self._blacklist_raw)

    def is_blacklisted(self, ip: Optional[str]) -> bool:
        if not ip:
            return False
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        for network in self._blacklist:
            try:
                if address.version == network.version and address in network:
                    return True
            except TypeError:
                continue
        return False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> bool:
        if psutil is None:
            self._emit("error", message="psutil is not installed; network monitor unavailable")
            return False
        with self._lock:
            if self._running:
                return True
            self._running = True
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._poll_loop,
                                            name="NetworkMonitor", daemon=True)
            self._thread.start()
        self._emit("network_started", message="Network monitoring active")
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
        self._emit("network_stopped", message="Network monitoring stopped")

    def _poll_loop(self) -> None:
        interval = max(8, int(self.cfg.get("network.poll_seconds", 10)))
        while not self._stop_event.wait(interval):
            try:
                self.snapshot()
            except Exception:
                LOGGER.exception("Network monitor error")

    # ------------------------------------------------------------------
    # Snapshot
    # ------------------------------------------------------------------
    def snapshot(self) -> List[Dict[str, Any]]:
        if psutil is None:
            return []
        include_system = bool(self.cfg.get("network.show_system_processes", False))
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            now = time.monotonic()
            if now - self._last_access_alert > 300:
                self._last_access_alert = now
                self._emit("error", message=config.admin_required_message(
                    "Full network connection listing"))
            connections = []
        except (OSError, psutil.Error) as exc:
            LOGGER.debug("net_connections failed: %s", exc)
            connections = []

        results: List[Dict[str, Any]] = []
        for connection in connections:
            if not connection.raddr:
                continue
            remote_ip, remote_port = connection.raddr[0], connection.raddr[1]
            pid = connection.pid or 0
            name, exe = self._process_info(pid)
            if pid in (0, 4) and not include_system:
                continue
            blacklisted = self.is_blacklisted(remote_ip)
            suspicious_port = remote_port in SUSPICIOUS_PORTS
            results.append({
                "pid": pid,
                "process": name,
                "exe": exe,
                "local": f"{connection.laddr[0]}:{connection.laddr[1]}" if connection.laddr else "",
                "remote": f"{remote_ip}:{remote_port}",
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "status": connection.status,
                "family": str(connection.family),
                "blacklisted": blacklisted,
                "suspicious_port": suspicious_port,
            })

        results.sort(key=lambda item: (not item["blacklisted"], item["process"].lower()))
        with self._lock:
            self._connections = results
            self._last_scan = time.time()

        if self.cfg.get("network.alert_on_blacklist", True):
            for entry in results:
                if entry["blacklisted"]:
                    self._alert(entry)
        return results

    def _process_info(self, pid: int) -> Tuple[str, str]:
        if not pid:
            return "System", ""
        now = time.monotonic()
        with self._lock:
            cached = self._process_cache.get(pid)
            if cached is not None and now - cached[0] < 15.0:
                return cached[1], cached[2]
        try:
            process = psutil.Process(pid)
            name, exe = process.name(), process.exe()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            name, exe = f"pid {pid}", ""
        with self._lock:
            if len(self._process_cache) > 1000:
                cutoff = now - 60.0
                self._process_cache = {
                    key: value for key, value in self._process_cache.items()
                    if value[0] >= cutoff
                }
            self._process_cache[pid] = (now, name, exe)
        return name, exe

    def _alert(self, entry: Dict[str, Any]) -> None:
        key = f"{entry['remote_ip']}|{entry['pid']}"
        now = time.monotonic()
        with self._lock:
            if now - self._last_alert.get(key, 0) < 300:
                return
            self._last_alert[key] = now
        self._emit("network_blacklist", entry=entry, level="critical",
                   message=(f"{entry['process']} (pid {entry['pid']}) connected to "
                            f"blacklisted IP {entry['remote_ip']}"))

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------
    def get_connections(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._connections[:limit])

    def kill_process(self, pid: int) -> Tuple[bool, str]:
        if psutil is None:
            return False, "psutil is not available"
        if pid <= 0 or pid in (1, 4, os.getpid()):
            return False, "Refusing to terminate a protected process"
        try:
            process = psutil.Process(pid)
            name = process.name()
            process.kill()
            return True, f"Terminated {name} (pid {pid})"
        except psutil.NoSuchProcess:
            return False, "Process already exited"
        except (psutil.AccessDenied, PermissionError):
            return False, config.admin_required_message("Terminating this process")
        except psutil.Error as exc:
            return False, str(exc)
        except OSError as exc:
            return False, str(exc)

    def status(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "available": psutil is not None,
            "connections": len(self._connections),
            "blacklisted": sum(1 for item in self._connections if item.get("blacklisted")),
            "blacklist_entries": len(self._blacklist_raw),
            "last_scan": self._last_scan,
        }

    def _emit(self, event_type: str, **kwargs: Any) -> None:
        payload = {"type": event_type}
        payload.update(kwargs)
        if self.on_event:
            try:
                self.on_event(payload)
            except Exception:
                LOGGER.exception("Network callback failed")
