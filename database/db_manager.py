"""SQLite persistence layer.

All database access goes through :class:`DatabaseManager`. Connections are
created lazily per thread (``sqlite3`` objects are not thread-safe) and writes
are serialised with a re-entrant lock so the GUI, scanner threads and watchers
can share a single manager instance.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import config

LOGGER = logging.getLogger(__name__)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


SCHEMA = """
CREATE TABLE IF NOT EXISTS signatures (
    hash        TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'malicious',
    source      TEXT NOT NULL DEFAULT 'local',
    added_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hash        TEXT,
    path        TEXT,
    reason      TEXT,
    added_at    TEXT NOT NULL,
    UNIQUE(hash, path)
);

CREATE TABLE IF NOT EXISTS vt_cache (
    hash        TEXT PRIMARY KEY,
    status      TEXT NOT NULL,
    positives   INTEGER NOT NULL DEFAULT 0,
    total       INTEGER NOT NULL DEFAULT 0,
    threat_name TEXT,
    permalink   TEXT,
    raw_json    TEXT,
    checked_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS detections (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    path        TEXT NOT NULL,
    sha256      TEXT,
    verdict     TEXT NOT NULL,
    score       INTEGER NOT NULL DEFAULT 0,
    reasons     TEXT,
    engine      TEXT,
    action      TEXT,
    scan_id     TEXT
);

CREATE TABLE IF NOT EXISTS quarantine (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    original_path TEXT NOT NULL,
    q_path        TEXT NOT NULL,
    sha256        TEXT,
    size          INTEGER NOT NULL DEFAULT 0,
    threat_name   TEXT,
    verdict       TEXT,
    reasons       TEXT,
    created_at    TEXT NOT NULL,
    restored_at   TEXT
);

CREATE TABLE IF NOT EXISTS schedules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    scan_type   TEXT NOT NULL DEFAULT 'quick',
    frequency   TEXT NOT NULL DEFAULT 'daily',
    run_time    TEXT NOT NULL DEFAULT '02:00',
    weekday     INTEGER NOT NULL DEFAULT 0,
    paths       TEXT,
    enabled     INTEGER NOT NULL DEFAULT 1,
    last_run    TEXT
);

CREATE TABLE IF NOT EXISTS startup_approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    entry       TEXT NOT NULL,
    location    TEXT NOT NULL,
    decision    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    UNIQUE(entry, location)
);

CREATE TABLE IF NOT EXISTS scan_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    scan_type   TEXT NOT NULL,
    files       INTEGER NOT NULL DEFAULT 0,
    threats     INTEGER NOT NULL DEFAULT 0,
    duration    REAL NOT NULL DEFAULT 0,
    status      TEXT NOT NULL DEFAULT 'completed',
    detail      TEXT
);

CREATE TABLE IF NOT EXISTS kv (
    key     TEXT PRIMARY KEY,
    value   TEXT
);

CREATE INDEX IF NOT EXISTS idx_detections_ts ON detections(ts DESC);
CREATE INDEX IF NOT EXISTS idx_detections_verdict ON detections(verdict);
CREATE INDEX IF NOT EXISTS idx_signatures_source ON signatures(source);
CREATE INDEX IF NOT EXISTS idx_quarantine_created ON quarantine(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_history_ts ON scan_history(ts DESC);
"""


@dataclass
class ScanSummary:
    scan_id: str
    scan_type: str
    files_scanned: int = 0
    threats: int = 0
    suspicious: int = 0
    errors: int = 0
    duration: float = 0.0
    status: str = "completed"
    started_at: str = field(default_factory=utc_now_iso)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "scan_type": self.scan_type,
            "files_scanned": self.files_scanned,
            "threats": self.threats,
            "suspicious": self.suspicious,
            "errors": self.errors,
            "duration": round(self.duration, 2),
            "status": self.status,
            "started_at": self.started_at,
        }


class DatabaseManager:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path) if db_path else config.DB_FILE
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._connections: set = set()
        self._connections_lock = threading.Lock()
        self._cache: Dict[tuple, tuple[float, Any]] = {}
        self._cache_lock = threading.Lock()
        self._init_schema()

    # ------------------------------------------------------------------
    # Connection handling
    # ------------------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.db_path), timeout=30, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            if os.name != "nt":
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass
            self._local.conn = conn
            with self._connections_lock:
                self._connections.add(conn)
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
            self._local.conn = None
            with self._connections_lock:
                self._connections.discard(conn)

    def close_all(self) -> None:
        """Close every per-thread connection; call only after workers stop."""
        with self._connections_lock:
            connections = list(self._connections)
            self._connections.clear()
        for conn in connections:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        self._local.conn = None

    def _init_schema(self) -> None:
        with self._write_lock:
            conn = self._connect()
            conn.executescript(SCHEMA)
            conn.commit()

    def _execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._write_lock:
            conn = self._connect()
            cur = conn.execute(sql, tuple(params))
            conn.commit()
        self._invalidate_cache()
        return cur

    def _query(self, sql: str, params: Iterable[Any] = ()) -> List[sqlite3.Row]:
        conn = self._connect()
        return conn.execute(sql, tuple(params)).fetchall()

    def _cached(self, key: tuple, ttl: float, producer):
        now = time.monotonic()
        with self._cache_lock:
            item = self._cache.get(key)
            if item is not None and now - item[0] <= ttl:
                return item[1]
        value = producer()
        with self._cache_lock:
            self._cache[key] = (time.monotonic(), value)
        return value

    def _invalidate_cache(self, prefix: Optional[str] = None) -> None:
        with self._cache_lock:
            if prefix is None:
                self._cache.clear()
            else:
                for key in [item for item in self._cache if str(item[0]).startswith(prefix)]:
                    self._cache.pop(key, None)

    # ------------------------------------------------------------------
    # Signatures
    # ------------------------------------------------------------------
    def add_signature(self, file_hash: str, name: str, severity: str = "malicious",
                      source: str = "local") -> bool:
        file_hash = (file_hash or "").strip().lower()
        if (len(file_hash) not in (32, 40, 64)
                or any(char not in "0123456789abcdef" for char in file_hash)):
            return False
        try:
            self._execute(
                "INSERT INTO signatures(hash, name, severity, source, added_at) "
                "VALUES(?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET "
                "name=excluded.name, severity=excluded.severity, source=excluded.source",
                (file_hash, name, severity, source, utc_now_iso()),
            )
            return True
        except sqlite3.Error as exc:
            LOGGER.error("add_signature failed: %s", exc)
            return False

    def add_signatures(self, entries: Iterable[Dict[str, Any]], source: str = "import") -> int:
        count = 0
        with self._write_lock:
            conn = self._connect()
            try:
                for entry in entries:
                    file_hash = str(entry.get("hash", "")).strip().lower()
                    if (len(file_hash) not in (32, 40, 64)
                            or any(char not in "0123456789abcdef" for char in file_hash)):
                        continue
                    conn.execute(
                        "INSERT INTO signatures(hash, name, severity, source, added_at) "
                        "VALUES(?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET "
                        "name=excluded.name, severity=excluded.severity, source=excluded.source",
                        (file_hash, str(entry.get("name", "Unknown")),
                         str(entry.get("severity", "malicious")), source, utc_now_iso()),
                    )
                    count += 1
                conn.commit()
            except sqlite3.Error as exc:
                conn.rollback()
                LOGGER.error("add_signatures failed: %s", exc)
                return 0
        self._invalidate_cache()
        return count

    def import_clamav_hashes(self, entries: Iterable[Dict[str, Any]],
                             source: str = "clamav", batch_size: int = 5000) -> int:
        """Bulk-import ClamAV MD5/SHA1 hash signatures.

        ClamAV databases contain hundreds of thousands of entries. Committing
        in bounded batches keeps the WAL small and avoids holding a write lock
        for the whole import.
        """
        accepted = 0
        batch: List[tuple] = []
        now = utc_now_iso()
        with self._write_lock:
            conn = self._connect()
            try:
                for entry in entries:
                    file_hash = str(entry.get("hash", "")).strip().lower()
                    if (len(file_hash) not in (32, 40, 64)
                            or any(char not in "0123456789abcdef" for char in file_hash)):
                        continue
                    name = str(entry.get("name") or "ClamAV detection")[:240]
                    batch.append((file_hash, name, "malicious", source, now))
                    accepted += 1
                    if len(batch) >= batch_size:
                        conn.executemany(
                            "INSERT INTO signatures(hash, name, severity, source, added_at) "
                            "VALUES(?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET "
                            "name=excluded.name, severity=excluded.severity, "
                            "source=excluded.source",
                            batch)
                        conn.commit()
                        batch.clear()
                if batch:
                    conn.executemany(
                        "INSERT INTO signatures(hash, name, severity, source, added_at) "
                        "VALUES(?,?,?,?,?) ON CONFLICT(hash) DO UPDATE SET "
                        "name=excluded.name, severity=excluded.severity, "
                        "source=excluded.source",
                        batch)
                    conn.commit()
            except sqlite3.Error as exc:
                conn.rollback()
                LOGGER.error("ClamAV signature import failed: %s", exc)
                return 0
        self._invalidate_cache()
        return accepted

    def lookup_signature(self, file_hash: str) -> Optional[Dict[str, Any]]:
        file_hash = (file_hash or "").strip().lower()
        rows = self._query("SELECT * FROM signatures WHERE hash=?", (file_hash,))
        return dict(rows[0]) if rows else None

    def signature_count(self, source: Optional[str] = None) -> int:
        def query() -> int:
            if source:
                rows = self._query("SELECT COUNT(*) AS c FROM signatures WHERE source=?",
                                   (source,))
            else:
                rows = self._query("SELECT COUNT(*) AS c FROM signatures")
            return int(rows[0]["c"]) if rows else 0

        return int(self._cached(("signature_count", source or "*"), 10.0, query))

    def signature_sources(self) -> List[Dict[str, Any]]:
        def query() -> List[Dict[str, Any]]:
            rows = self._query(
                "SELECT source, COUNT(*) AS count FROM signatures GROUP BY source "
                "ORDER BY count DESC")
            return [dict(row) for row in rows]

        return [dict(item) for item in self._cached(("signature_sources",), 10.0, query)]

    def delete_signatures_by_source(self, source: str) -> int:
        cur = self._execute("DELETE FROM signatures WHERE source=?", (source,))
        return int(cur.rowcount or 0)

    def signature_sources(self) -> List[Dict[str, Any]]:
        rows = self._query(
            "SELECT source, COUNT(*) AS count FROM signatures GROUP BY source "
            "ORDER BY count DESC")
        return [dict(row) for row in rows]

    def delete_signatures_by_source(self, source: str) -> int:
        cur = self._execute("DELETE FROM signatures WHERE source=?", (source,))
        return int(cur.rowcount or 0)

    def list_signatures(self, limit: int = 500, offset: int = 0) -> List[Dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM signatures ORDER BY added_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [dict(row) for row in rows]

    def delete_signature(self, file_hash: str) -> None:
        self._execute("DELETE FROM signatures WHERE hash=?", (file_hash.lower(),))

    def import_signatures_file(self, path: Path, source: str = "file") -> int:
        """Import hashes from a JSON file (``{"signatures": [...]}`` or list)."""
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            LOGGER.error("Cannot read signature file %s: %s", path, exc)
            return 0
        if isinstance(raw, dict):
            entries = raw.get("signatures") or raw.get("hashes") or []
        elif isinstance(raw, list):
            entries = raw
        else:
            entries = []
        if not isinstance(entries, list):
            return 0
        normalised = []
        for entry in entries:
            if isinstance(entry, str):
                normalised.append({"hash": entry, "name": "Imported signature"})
            elif isinstance(entry, dict):
                file_hash = entry.get("hash") or entry.get("sha256") or entry.get("md5")
                if file_hash:
                    normalised.append({
                        "hash": file_hash,
                        "name": entry.get("name") or entry.get("threat") or "Imported signature",
                        "severity": entry.get("severity", "malicious"),
                    })
        return self.add_signatures(normalised, source=source)

    # ------------------------------------------------------------------
    # Whitelist
    # ------------------------------------------------------------------
    def add_whitelist(self, file_hash: Optional[str] = None, path: Optional[str] = None,
                      reason: str = "user") -> bool:
        if not file_hash and not path:
            return False
        try:
            self._execute(
                "INSERT INTO whitelist(hash, path, reason, added_at) VALUES(?,?,?,?) "
                "ON CONFLICT(hash, path) DO UPDATE SET reason=excluded.reason",
                ((file_hash or "").lower() or None, path, reason, utc_now_iso()),
            )
            return True
        except sqlite3.Error as exc:
            LOGGER.error("add_whitelist failed: %s", exc)
            return False

    def is_whitelisted(self, file_hash: Optional[str] = None,
                       path: Optional[str] = None) -> bool:
        if file_hash:
            rows = self._query("SELECT 1 FROM whitelist WHERE hash=? LIMIT 1",
                               (file_hash.lower(),))
            if rows:
                return True
        if path:
            rows = self._query("SELECT 1 FROM whitelist WHERE path=? LIMIT 1", (path,))
            if rows:
                return True
        return False

    def list_whitelist(self) -> List[Dict[str, Any]]:
        return [dict(row) for row in self._query("SELECT * FROM whitelist ORDER BY id DESC")]

    def remove_whitelist(self, entry_id: int) -> None:
        self._execute("DELETE FROM whitelist WHERE id=?", (entry_id,))

    # ------------------------------------------------------------------
    # VirusTotal cache
    # ------------------------------------------------------------------
    def cache_vt_result(self, file_hash: str, status: str, positives: int = 0,
                        total: int = 0, threat_name: str = "",
                        permalink: str = "", raw: Optional[Dict[str, Any]] = None) -> None:
        self._execute(
            "INSERT INTO vt_cache(hash, status, positives, total, threat_name, permalink, "
            "raw_json, checked_at) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(hash) DO UPDATE SET status=excluded.status, "
            "positives=excluded.positives, total=excluded.total, "
            "threat_name=excluded.threat_name, permalink=excluded.permalink, "
            "raw_json=excluded.raw_json, checked_at=excluded.checked_at",
            (file_hash.lower(), status, positives, total, threat_name, permalink,
             json.dumps(raw) if raw else None, time.time()),
        )

    def get_cached_vt_result(self, file_hash: str, ttl_days: int = 7) -> Optional[Dict[str, Any]]:
        rows = self._query("SELECT * FROM vt_cache WHERE hash=?", (file_hash.lower(),))
        if not rows:
            return None
        entry = dict(rows[0])
        if ttl_days > 0 and time.time() - float(entry["checked_at"]) > ttl_days * 86400:
            return None
        if entry.get("raw_json"):
            try:
                entry["raw"] = json.loads(entry["raw_json"])
            except json.JSONDecodeError:
                entry["raw"] = None
        return entry

    # ------------------------------------------------------------------
    # Detections / logs
    # ------------------------------------------------------------------
    def log_detection(self, path: str, verdict: str, score: int = 0,
                      sha256: str = "", reasons: Optional[List[str]] = None,
                      engine: str = "", action: str = "", scan_id: str = "") -> int:
        cur = self._execute(
            "INSERT INTO detections(ts, path, sha256, verdict, score, reasons, engine, "
            "action, scan_id) VALUES(?,?,?,?,?,?,?,?,?)",
            (utc_now_iso(), path, sha256, verdict, int(score),
             json.dumps(reasons or []), engine, action, scan_id),
        )
        return int(cur.lastrowid or 0)

    def update_detection_action(self, detection_id: int, action: str) -> None:
        self._execute("UPDATE detections SET action=? WHERE id=?", (action, detection_id))

    def list_detections(self, limit: int = 200, verdict: Optional[str] = None) -> List[Dict[str, Any]]:
        if verdict:
            rows = self._query(
                "SELECT * FROM detections WHERE verdict=? ORDER BY id DESC LIMIT ?",
                (verdict, limit),
            )
        else:
            rows = self._query("SELECT * FROM detections ORDER BY id DESC LIMIT ?", (limit,))
        result = []
        for row in rows:
            entry = dict(row)
            try:
                entry["reasons"] = json.loads(entry.get("reasons") or "[]")
            except json.JSONDecodeError:
                entry["reasons"] = []
            result.append(entry)
        return result

    def detection_stats(self) -> Dict[str, int]:
        def query() -> Dict[str, int]:
            stats = {"total": 0, "malicious": 0, "suspicious": 0, "clean": 0, "today": 0}
            for row in self._query(
                    "SELECT verdict, COUNT(*) AS c FROM detections GROUP BY verdict"):
                key = str(row["verdict"]).lower()
                stats[key] = int(row["c"])
                stats["total"] += int(row["c"])
            today = datetime.now(timezone.utc).date().isoformat()
            rows = self._query("SELECT COUNT(*) AS c FROM detections WHERE ts LIKE ?",
                               (f"{today}%",))
            stats["today"] = int(rows[0]["c"]) if rows else 0
            return stats

        return dict(self._cached(("detection_stats",), 3.0, query))

    def clear_detections(self) -> None:
        self._execute("DELETE FROM detections")

    # ------------------------------------------------------------------
    # Quarantine
    # ------------------------------------------------------------------
    def add_quarantine(self, original_path: str, q_path: str, sha256: str,
                       size: int, threat_name: str, verdict: str = "malicious",
                       reasons: Optional[List[str]] = None) -> int:
        cur = self._execute(
            "INSERT INTO quarantine(original_path, q_path, sha256, size, threat_name, "
            "verdict, reasons, created_at) VALUES(?,?,?,?,?,?,?,?)",
            (original_path, q_path, sha256, int(size), threat_name, verdict,
             json.dumps(reasons or []), utc_now_iso()),
        )
        return int(cur.lastrowid or 0)

    def list_quarantine(self, include_restored: bool = False) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM quarantine"
        if not include_restored:
            sql += " WHERE restored_at IS NULL"
        sql += " ORDER BY id DESC"
        result = []
        for row in self._query(sql):
            entry = dict(row)
            try:
                entry["reasons"] = json.loads(entry.get("reasons") or "[]")
            except json.JSONDecodeError:
                entry["reasons"] = []
            result.append(entry)
        return result

    def get_quarantine(self, entry_id: int) -> Optional[Dict[str, Any]]:
        rows = self._query("SELECT * FROM quarantine WHERE id=?", (entry_id,))
        return dict(rows[0]) if rows else None

    def mark_quarantine_restored(self, entry_id: int) -> None:
        self._execute("UPDATE quarantine SET restored_at=? WHERE id=?",
                      (utc_now_iso(), entry_id))

    def remove_quarantine_record(self, entry_id: int) -> None:
        self._execute("DELETE FROM quarantine WHERE id=?", (entry_id,))

    def quarantine_count(self) -> int:
        def query() -> int:
            rows = self._query(
                "SELECT COUNT(*) AS c FROM quarantine WHERE restored_at IS NULL")
            return int(rows[0]["c"]) if rows else 0

        return int(self._cached(("quarantine_count",), 3.0, query))

    # ------------------------------------------------------------------
    # Schedules
    # ------------------------------------------------------------------
    def add_schedule(self, name: str, scan_type: str = "quick", frequency: str = "daily",
                     run_time: str = "02:00", weekday: int = 0,
                     paths: Optional[List[str]] = None, enabled: bool = True) -> int:
        cur = self._execute(
            "INSERT INTO schedules(name, scan_type, frequency, run_time, weekday, paths, "
            "enabled) VALUES(?,?,?,?,?,?,?)",
            (name, scan_type, frequency, run_time, int(weekday),
             json.dumps(paths or []), 1 if enabled else 0),
        )
        return int(cur.lastrowid or 0)

    def update_schedule(self, schedule_id: int, **fields: Any) -> None:
        allowed = {"name", "scan_type", "frequency", "run_time", "weekday", "paths", "enabled"}
        updates, params = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "paths":
                value = json.dumps(value or [])
            if key == "enabled":
                value = 1 if value else 0
            updates.append(f"{key}=?")
            params.append(value)
        if not updates:
            return
        params.append(schedule_id)
        self._execute(f"UPDATE schedules SET {', '.join(updates)} WHERE id=?", params)

    def list_schedules(self) -> List[Dict[str, Any]]:
        result = []
        for row in self._query("SELECT * FROM schedules ORDER BY id"):
            entry = dict(row)
            try:
                entry["paths"] = json.loads(entry.get("paths") or "[]")
            except json.JSONDecodeError:
                entry["paths"] = []
            entry["enabled"] = bool(entry.get("enabled"))
            result.append(entry)
        return result

    def delete_schedule(self, schedule_id: int) -> None:
        self._execute("DELETE FROM schedules WHERE id=?", (schedule_id,))

    def mark_schedule_run(self, schedule_id: int, when: Optional[str] = None) -> None:
        self._execute("UPDATE schedules SET last_run=? WHERE id=?",
                      (when or utc_now_iso(), schedule_id))

    # ------------------------------------------------------------------
    # Startup approvals
    # ------------------------------------------------------------------
    def set_startup_decision(self, entry: str, location: str, decision: str) -> None:
        self._execute(
            "INSERT INTO startup_approvals(entry, location, decision, created_at) "
            "VALUES(?,?,?,?) ON CONFLICT(entry, location) DO UPDATE SET "
            "decision=excluded.decision, created_at=excluded.created_at",
            (entry, location, decision, utc_now_iso()),
        )

    def get_startup_decision(self, entry: str, location: str) -> Optional[str]:
        rows = self._query(
            "SELECT decision FROM startup_approvals WHERE entry=? AND location=?",
            (entry, location),
        )
        return str(rows[0]["decision"]) if rows else None

    def list_startup_decisions(self) -> List[Dict[str, Any]]:
        return [dict(row) for row in self._query(
            "SELECT * FROM startup_approvals ORDER BY id DESC")]

    # ------------------------------------------------------------------
    # Scan history
    # ------------------------------------------------------------------
    def add_scan_history(self, summary: ScanSummary) -> int:
        cur = self._execute(
            "INSERT INTO scan_history(ts, scan_type, files, threats, duration, status, detail) "
            "VALUES(?,?,?,?,?,?,?)",
            (summary.started_at, summary.scan_type, summary.files_scanned,
             summary.threats, round(summary.duration, 2), summary.status,
             json.dumps(summary.as_dict())),
        )
        return int(cur.lastrowid or 0)

    def list_scan_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        return [dict(row) for row in self._query(
            "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?", (limit,))]

    def last_scan(self) -> Optional[Dict[str, Any]]:
        rows = self._query("SELECT * FROM scan_history ORDER BY id DESC LIMIT 1")
        return dict(rows[0]) if rows else None

    # ------------------------------------------------------------------
    # Key/value helpers
    # ------------------------------------------------------------------
    def set_value(self, key: str, value: Any) -> None:
        self._execute(
            "INSERT INTO kv(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )

    def get_value(self, key: str, default: Any = None) -> Any:
        rows = self._query("SELECT value FROM kv WHERE key=?", (key,))
        if not rows:
            return default
        try:
            return json.loads(rows[0]["value"])
        except (TypeError, json.JSONDecodeError):
            return default

    def delete_value(self, key: str) -> None:
        self._execute("DELETE FROM kv WHERE key=?", (key,))

    # ------------------------------------------------------------------
    # Maintenance
    # ------------------------------------------------------------------
    def purge_old_logs(self, keep_days: int = 60) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, keep_days))).isoformat()
        cur = self._execute("DELETE FROM detections WHERE ts < ?", (cutoff,))
        self._execute("DELETE FROM scan_history WHERE ts < ?", (cutoff,))
        return int(cur.rowcount or 0)

    def vacuum(self) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.commit()
                conn.execute("VACUUM")
                conn.commit()
            except sqlite3.Error as exc:
                LOGGER.warning("Database vacuum failed: %s", exc)
