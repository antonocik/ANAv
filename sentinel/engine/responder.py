from __future__ import annotations

import threading
from collections import deque
from datetime import timedelta

from ..config import settings
from ..models import BlockEntry, utcnow


class Responder:
    """Playbook respons otomatis: blokir, catat audit, dan bisa dibatalkan analis."""

    def __init__(self) -> None:
        self._blocks: dict[str, BlockEntry] = {}
        self._audit: deque = deque(maxlen=500)
        self._lock = threading.Lock()

    def _prune(self) -> None:
        now = utcnow()
        expired = [ip for ip, entry in self._blocks.items()
                   if entry.expires_at and entry.expires_at <= now]
        for ip in expired:
            entry = self._blocks.pop(ip)
            self._audit.append({
                "ts": now.isoformat(),
                "action": "expire",
                "ip": ip,
                "reason": entry.reason,
            })

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            self._prune()
            return ip in self._blocks

    def block(self, ip: str, reason: str, source: str = "analyst",
              minutes: int | None = None, detection_id: str | None = None) -> BlockEntry:
        with self._lock:
            self._prune()
            if source == "auto" and len(self._blocks) >= settings.max_auto_blocks:
                oldest_auto = next(
                    (ip_ for ip_, e in self._blocks.items() if e.source == "auto"), None
                )
                if oldest_auto:
                    self._blocks.pop(oldest_auto, None)
            duration = minutes if minutes is not None else settings.auto_block_minutes
            entry = BlockEntry(
                ip=ip,
                reason=reason,
                source=source,
                created_at=utcnow(),
                expires_at=utcnow() + timedelta(minutes=duration) if duration else None,
                detection_id=detection_id,
            )
            self._blocks[ip] = entry
            self._audit.append({
                "ts": entry.created_at.isoformat(),
                "action": "block",
                "ip": ip,
                "reason": reason,
                "source": source,
            })
            return entry

    def unblock(self, ip: str) -> bool:
        with self._lock:
            removed = self._blocks.pop(ip, None)
            if removed:
                self._audit.append({
                    "ts": utcnow().isoformat(),
                    "action": "unblock",
                    "ip": ip,
                    "reason": removed.reason,
                    "source": removed.source,
                })
            return removed is not None

    def active(self) -> list[BlockEntry]:
        with self._lock:
            self._prune()
            return sorted(self._blocks.values(), key=lambda e: e.created_at, reverse=True)

    def audit_log(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(self._audit)[-limit:][::-1]
