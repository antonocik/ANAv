"""Automatic scan scheduling and signature update cadence.

Schedules live in SQLite. A background thread checks every
``scheduler.check_interval_seconds`` and starts a scan through the shared
:class:`~core.scanner.ScanEngine` when a schedule is due. Signature updates are
also driven from here so everything runs without the GUI being open.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Optional

import config

LOGGER = logging.getLogger(__name__)

LAST_UPDATE_KV = "last_signature_update"


class ScanScheduler:
    def __init__(self, db, cfg, scan_engine, updater=None,
                 on_event: Optional[Callable[[Dict[str, Any]], None]] = None,
                 clamav=None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.scan_engine = scan_engine
        self.updater = updater
        self.clamav = clamav
        self.on_event = on_event
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False
        self._last_check = 0.0

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> bool:
        if not self.cfg.get("scheduler.enabled", True):
            return False
        if self._running:
            return True
        self._ensure_default_schedule()
        self._running = True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="ScanScheduler", daemon=True)
        self._thread.start()
        self._emit("scheduler_started", message="Automatic scan scheduler active")
        return True

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        self._stop_event.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=3)
        self._emit("scheduler_stopped", message="Automatic scan scheduler stopped")

    def _ensure_default_schedule(self) -> None:
        if self.db.list_schedules():
            return
        self.db.add_schedule(
            name="Daily quick scan", scan_type="quick", frequency="daily",
            run_time="02:00", enabled=True)
        LOGGER.info("Created default daily quick scan schedule at 02:00")

    # ------------------------------------------------------------------
    # Loop
    # ------------------------------------------------------------------
    def _loop(self) -> None:
        interval = max(10, int(self.cfg.get("scheduler.check_interval_seconds", 30)))
        while not self._stop_event.wait(interval):
            try:
                self.check_once()
            except Exception:
                LOGGER.exception("Scheduler check failed")

    def check_once(self, now: Optional[datetime] = None) -> Optional[int]:
        now = now or datetime.now()
        self._last_check = time.time()
        for schedule in self.db.list_schedules():
            if not schedule.get("enabled"):
                continue
            if not self._is_due(schedule, now):
                continue
            if self.scan_engine.is_running:
                LOGGER.info("Scheduled scan skipped, another scan is running")
                return None
            started = self.scan_engine.start(
                scan_type=schedule.get("scan_type", "quick"),
                paths=schedule.get("paths") or None,
            )
            if started:
                self.db.mark_schedule_run(int(schedule["id"]))
                self._emit("scheduled_scan_started", schedule=schedule,
                           message=f"Scheduled scan started: {schedule['name']}")
                return int(schedule["id"])
            return None
        self._maybe_update_signatures(now)
        self._maybe_update_clamav(now)
        self._maybe_update_smadav(now)
        return None

    def _is_due(self, schedule: Dict[str, Any], now: datetime) -> bool:
        run_time = str(schedule.get("run_time") or "02:00")
        try:
            hour, minute = [int(part) for part in run_time.split(":", 1)]
        except (ValueError, AttributeError):
            hour, minute = 2, 0
        today_target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if now < today_target:
            return False
        last_run_raw = schedule.get("last_run")
        last_run: Optional[datetime] = None
        if last_run_raw:
            try:
                last_run = datetime.fromisoformat(str(last_run_raw).replace("Z", "+00:00"))
                if last_run.tzinfo is not None:
                    last_run = last_run.astimezone().replace(tzinfo=None)
            except ValueError:
                last_run = None
        if last_run and last_run.date() == now.date():
            return False
        frequency = str(schedule.get("frequency", "daily")).lower()
        if frequency == "weekly":
            weekday = int(schedule.get("weekday", 0))
            if now.weekday() != weekday:
                return False
            return not last_run or (now - last_run) >= timedelta(days=6)
        if frequency == "monthly":
            if now.day != 1:
                return False
            return (not last_run
                    or (last_run.year, last_run.month) != (now.year, now.month))
        # daily
        return not last_run or last_run.date() < now.date()

    # ------------------------------------------------------------------
    # Signature updates
    # ------------------------------------------------------------------
    def _maybe_update_signatures(self, now: datetime) -> None:
        if not self.updater or not self.cfg.get("scheduler.signature_update_enabled", False):
            return
        hours = max(1, int(self.cfg.get("scheduler.signature_update_hours", 24)))
        last = self.db.get_value(LAST_UPDATE_KV)
        if last:
            try:
                last_dt = datetime.fromisoformat(str(last))
                if now - last_dt < timedelta(hours=hours):
                    return
            except ValueError:
                pass
        self._emit("signature_update_started", message="Updating signatures in the background")
        result = self.updater.update_all()
        self._emit("signature_update_finished", result=result,
                   message=result.get("message", "Signature update finished"))

    def _maybe_update_clamav(self, now: datetime) -> None:
        if (not self.clamav
                or not self.cfg.get("clamav.auto_update", False)):
            return
        hours = max(1, int(self.cfg.get("clamav.update_hours", 24)))
        last = (self.db.get_value("last_clamav_attempt")
                or self.db.get_value("last_clamav_update"))
        if last:
            try:
                last_dt = datetime.fromisoformat(str(last))
                if now - last_dt < timedelta(hours=hours):
                    return
            except ValueError:
                pass
        self.db.set_value("last_clamav_attempt", now.isoformat())
        self._emit("clamav_update_started",
                   message="Updating the ClamAV database in the background")
        threading.Thread(target=self._run_clamav_update,
                         name="ScheduledClamAVUpdate", daemon=True).start()

    def _run_clamav_update(self) -> None:
        result = self.clamav.update()
        self._emit("clamav_update_finished", result=result,
                   message=result.get("message", "ClamAV update finished"))

    def _maybe_update_smadav(self, now: datetime) -> None:
        if (not self.updater
                or not self.cfg.get("smadav.auto_update", False)
                or not self.cfg.get("smadav.hash_list_url", "")):
            return
        hours = max(1, int(self.cfg.get("scheduler.signature_update_hours", 24)))
        last = self.db.get_value("last_smadav_attempt")
        if last:
            try:
                if now - datetime.fromisoformat(str(last)) < timedelta(hours=hours):
                    return
            except ValueError:
                pass
        self.db.set_value("last_smadav_attempt", now.isoformat())
        self._emit("smadav_update_started",
                   message="Updating Smadav hash list in the background")
        threading.Thread(target=self._run_smadav_update,
                         name="ScheduledSmadavUpdate", daemon=True).start()

    def _run_smadav_update(self) -> None:
        result = self.updater.update_smadav()
        self._emit("smadav_update_finished", result=result,
                   message=result.get("message", "Smadav update finished"))

    def run_now(self, schedule_id: int) -> bool:
        schedules = {int(item["id"]): item for item in self.db.list_schedules()}
        schedule = schedules.get(int(schedule_id))
        if not schedule:
            return False
        started = self.scan_engine.start(
            scan_type=schedule.get("scan_type", "quick"),
            paths=schedule.get("paths") or None)
        if started:
            self.db.mark_schedule_run(int(schedule_id))
        return started

    def status(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "schedules": len(self.db.list_schedules()),
            "last_check": self._last_check,
            "updater": bool(self.updater),
        }

    def _emit(self, event_type: str, **kwargs: Any) -> None:
        payload = {"type": event_type}
        payload.update(kwargs)
        if self.on_event:
            try:
                self.on_event(payload)
            except Exception:
                LOGGER.exception("Scheduler callback failed")
