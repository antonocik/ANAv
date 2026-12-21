from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import threading
from collections import Counter, deque
from datetime import datetime, timedelta

from .config import settings
from .engine.engine import SentinelEngine
from .models import Detection, Event, utcnow


class Store:
    def __init__(self, engine: SentinelEngine | None = None) -> None:
        self.engine = engine or SentinelEngine()
        self.events: deque[Event] = deque(maxlen=settings.event_buffer)
        self.detections: deque[Detection] = deque(maxlen=settings.detection_buffer)
        self._by_id: dict[str, Detection] = {}
        self._lock = threading.RLock()
        self._db: sqlite3.Connection | None = None
        self._db_lock = threading.Lock()
        self._db_note: str | None = None
        self.started_at = utcnow()
        self._open_db()
        self._restore_blocks()

    # ---------------------------------------------------------------- database
    def _candidate_paths(self) -> list[str]:
        """Path yang dicoba berurutan sampai ada yang bisa ditulis.

        Path pertama adalah konfigurasi; sisanya cadangan supaya proses tetap
        hidup di folder read-only (mis. Program Files) atau disk penuh.
        """
        fallback_dir = os.path.join(tempfile.gettempdir(), "anav-sentinel")
        candidates = [settings.database_path, os.path.join(fallback_dir, "sentinel.db")]
        unique: list[str] = []
        for path in candidates:
            if path and path not in unique:
                unique.append(path)
        return unique

    def _open_db(self) -> None:
        problems: list[str] = []
        for path in self._candidate_paths():
            try:
                directory = os.path.dirname(path)
                if directory:
                    os.makedirs(directory, exist_ok=True)
                connection = sqlite3.connect(path, check_same_thread=False)
                connection.execute("PRAGMA journal_mode=WAL")
                with connection:
                    connection.execute(
                        "CREATE TABLE IF NOT EXISTS detections (id TEXT PRIMARY KEY, ts TEXT, ip TEXT,"
                        " method TEXT, path TEXT, status INTEGER, risk REAL, verdict TEXT,"
                        " rules TEXT, blocked INTEGER, label TEXT)"
                    )
                    connection.execute(
                        "CREATE TABLE IF NOT EXISTS blocks (ip TEXT PRIMARY KEY, reason TEXT,"
                        " source TEXT, created_at TEXT, expires_at TEXT)"
                    )
                    connection.execute(
                        "CREATE TABLE IF NOT EXISTS feedback (id INTEGER PRIMARY KEY AUTOINCREMENT,"
                        " detection_id TEXT, label TEXT, ts TEXT)"
                    )
            except (OSError, sqlite3.Error) as error:
                problems.append(f"{path}: {error}")
                continue
            self._db = connection
            if problems:
                self._db_note = ("database utama tidak bisa dipakai, memakai cadangan di "
                                 f"{path} ({'; '.join(problems)})")
                print(f"[sentinel] {self._db_note}", file=sys.stderr)
            return

        self._db = None
        self._db_note = "tidak ada path database yang bisa ditulis: " + "; ".join(problems)
        print(f"[sentinel] {self._db_note} — berjalan tanpa persistensi", file=sys.stderr)

    def _persist_detection(self, detection: Detection) -> None:
        if not self._db or detection.risk < settings.risk_alert_threshold:
            return
        rules = json.dumps([hit.model_dump() for hit in detection.rules])
        with self._db_lock, self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO detections VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (detection.id, detection.ts.isoformat(), detection.event.ip,
                 detection.event.method, detection.event.path, detection.event.status,
                 detection.risk, detection.verdict, rules, int(detection.blocked),
                 detection.label),
            )

    def sync_blocks(self) -> None:
        if not self._db:
            return
        active = self.engine.responder.active()
        with self._db_lock, self._db:
            self._db.execute("DELETE FROM blocks")
            self._db.executemany(
                "INSERT OR REPLACE INTO blocks VALUES (?,?,?,?,?)",
                [(b.ip, b.reason, b.source, b.created_at.isoformat(),
                  b.expires_at.isoformat() if b.expires_at else None) for b in active],
            )

    def _restore_blocks(self) -> None:
        if not self._db:
            return
        try:
            rows = self._db.execute(
                "SELECT ip, reason, source, created_at, expires_at FROM blocks"
            ).fetchall()
        except sqlite3.Error:
            return
        for ip, reason, source, _created, expires in rows:
            remaining = settings.auto_block_minutes
            if expires:
                try:
                    expiry = datetime.fromisoformat(expires)
                except ValueError:
                    expiry = None
                if expiry is not None:
                    if expiry <= utcnow():
                        continue
                    remaining = max(1, int((expiry - utcnow()).total_seconds() // 60))
            self.engine.responder.block(ip, reason, source=source or "analyst",
                                        minutes=remaining)

    def record_feedback(self, detection_id: str, label: str) -> None:
        if not self._db:
            return
        with self._db_lock, self._db:
            self._db.execute(
                "INSERT INTO feedback (detection_id, label, ts) VALUES (?,?,?)",
                (detection_id, label, utcnow().isoformat()),
            )

    # ------------------------------------------------------------------ ingest
    def ingest(self, event: Event) -> Detection:
        detection = self.engine.analyze(event)
        with self._lock:
            self.events.append(event)
            if detection.risk >= settings.risk_alert_threshold:
                if self.detections.maxlen and len(self.detections) == self.detections.maxlen:
                    self._by_id.pop(self.detections[0].id, None)
                self.detections.append(detection)
                self._by_id[detection.id] = detection
        self._persist_detection(detection)
        if detection.blocked:
            self.sync_blocks()
        return detection

    # ----------------------------------------------------------------- queries
    def get_detection(self, detection_id: str) -> Detection | None:
        with self._lock:
            return self._by_id.get(detection_id)

    def recent_detections(self, limit: int = 50, min_risk: float = 0.0) -> list[Detection]:
        with self._lock:
            items = [d for d in reversed(self.detections) if d.risk >= min_risk]
        return items[:limit]

    def recent_events(self, limit: int = 50) -> list[Event]:
        with self._lock:
            return list(self.events)[-limit:][::-1]

    def timeline(self, minutes: int = 30) -> list[dict]:
        now = utcnow()
        buckets = {
            (now - timedelta(minutes=offset)).strftime("%H:%M"): {"events": 0, "threats": 0}
            for offset in range(minutes - 1, -1, -1)
        }
        with self._lock:
            events = list(self.events)
            detections = list(self.detections)
        for event in events:
            key = event.ts.strftime("%H:%M")
            if key in buckets:
                buckets[key]["events"] += 1
        for detection in detections:
            key = detection.ts.strftime("%H:%M")
            if key in buckets:
                buckets[key]["threats"] += 1
        return [{"minute": key, **value} for key, value in buckets.items()]

    def snapshot(self) -> dict:
        stats = self.engine.stats()
        with self._lock:
            detections = list(self.detections)
            events_count = len(self.events)
        severity = Counter(d.verdict for d in detections)
        attackers: dict[str, dict] = {}
        for detection in detections:
            entry = attackers.setdefault(detection.event.ip, {
                "ip": detection.event.ip,
                "hits": 0,
                "max_risk": 0.0,
                "last_seen": detection.ts.isoformat(),
                "top_rule": detection.rules[0].name if detection.rules else "-",
            })
            entry["hits"] += 1
            entry["max_risk"] = max(entry["max_risk"], detection.risk)
            entry["last_seen"] = detection.ts.isoformat()
        techniques = sorted({code for d in detections for hit in d.rules for code in hit.mitre})
        return {
            "uptime_seconds": int((utcnow() - self.started_at).total_seconds()),
            "events_total": stats["events"],
            "events_buffered": events_count,
            "threats_total": stats["threats"],
            "auto_blocks": stats["auto_blocks"],
            "blocked_ips": len(self.engine.responder.active()),
            "categories": stats["categories"],
            "verdicts": dict(severity),
            "timeline": self.timeline(30),
            "top_attackers": sorted(attackers.values(), key=lambda a: a["max_risk"],
                                    reverse=True)[:5],
            "mitre_techniques": techniques,
            "model": stats["model"],
            "baseline": stats["baseline"],
            "rules_fired": stats["rules_fired"],
            "protection": self.protection_state(stats, severity),
        }

    def protection_state(self, stats: dict, severity: Counter) -> dict:
        active = len(self.engine.responder.active())
        critical = severity.get("critical", 0) + severity.get("high", 0)
        if critical and not settings.auto_block_enabled:
            status = "attention"
        elif active:
            status = "defending"
        else:
            status = "protected"
        return {
            "status": status,
            "auto_block_enabled": settings.auto_block_enabled,
            "alert_threshold": settings.risk_alert_threshold,
            "block_threshold": settings.risk_block_threshold,
            "model_accuracy": stats["model"]["holdout_accuracy"],
        }
