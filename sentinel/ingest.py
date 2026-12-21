from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from .models import Event

try:  # akselerator opsional, dibangun dari sentinel-core/
    from anav_core import parse_lines as _rust_parse_lines
except ImportError:  # pragma: no cover - jalur murni Python
    _rust_parse_lines = None

RUST_AVAILABLE = _rust_parse_lines is not None

COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>[^"]*?) '
    r'HTTP/[\d.]+" (?P<status>\d{3}) (?P<bytes>\S+)(?: "[^"]*" "(?P<ua>[^"]*)")?'
)

AUTH_FAIL = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(?:Failed|Invalid user) (?:\w+ )?(?:for )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)

SUDO = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}) \S+ sudo:\s+(?P<user>\S+) : "
    r".*COMMAND=(?P<cmd>.+)$"
)


def _ts(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(timezone.utc)
    cleaned = raw.strip()
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S"):
        try:
            parsed = datetime.strptime(cleaned, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        parsed = datetime.strptime(
            f"{datetime.now(timezone.utc).year} {cleaned}", "%Y %b %d %H:%M:%S"
        )
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)
    return datetime.now(timezone.utc)


def parse_line(line: str, source: str = "log") -> Event | None:
    line = line.strip()
    if not line:
        return None

    if line.startswith("{"):
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            return Event(
                ip=str(data.get("ip") or data.get("remote_addr") or data.get("src_ip") or "0.0.0.0"),
                method=str(data.get("method") or data.get("request_method") or "GET").upper(),
                path=str(data.get("path") or data.get("uri") or data.get("url") or "/"),
                status=int(data.get("status") or data.get("status_code") or 200),
                bytes_out=int(data.get("bytes_out") or data.get("body_bytes_sent") or 0),
                bytes_in=int(data.get("bytes_in") or data.get("request_length") or 0),
                user_agent=str(data.get("user_agent") or data.get("http_user_agent") or ""),
                body=str(data.get("body") or ""),
                user=data.get("user"),
                country=data.get("country"),
                service=data.get("service", "web"),
                source=source,
            )

    match = COMBINED.match(line)
    if match:
        raw_bytes = match.group("bytes")
        return Event(
            ts=_ts(match.group("ts")),
            ip=match.group("ip"),
            method=match.group("method"),
            path=match.group("path"),
            status=int(match.group("status")),
            bytes_out=int(raw_bytes) if raw_bytes.isdigit() else 0,
            user_agent=match.group("ua") or "",
            source=source,
        )

    match = AUTH_FAIL.match(line)
    if match:
        return Event(
            ts=_ts(match.group("ts")),
            ip=match.group("ip"),
            method="POST",
            path="/login",
            status=401,
            user=match.group("user"),
            service="auth",
            source=source,
        )

    match = SUDO.match(line)
    if match:
        return Event(
            ts=_ts(match.group("ts")),
            ip="127.0.0.1",
            method="POST",
            path=f"/sudo?cmd={match.group('cmd')[:120]}",
            status=200,
            user=match.group("user"),
            service="auth",
            source=source,
        )

    if " " in line:
        parts = line.split()
        if re.fullmatch(r"[\d.]+", parts[0]):
            return Event(ip=parts[0], path=parts[1] if len(parts) > 1 else "/",
                         source=source)
    return None


def _event_from_record(record: dict, source: str) -> Event | None:
    """Ubah satu record dari anav_core menjadi Event, dengan aturan yang sama
    seperti `parse_line`."""
    kind = record.get("kind")
    if kind == "http":
        return Event(
            ts=_ts(record.get("ts")),
            ip=record["ip"],
            method=record["method"],
            path=record["path"],
            status=int(record.get("status") or 0),
            bytes_out=int(record.get("bytes_out") or 0),
            user_agent=record.get("user_agent") or "",
            source=source,
        )
    if kind == "auth":
        return Event(
            ts=_ts(record.get("ts")),
            ip=record["ip"],
            method="POST",
            path="/login",
            status=401,
            user=record.get("user"),
            service="auth",
            source=source,
        )
    if kind == "sudo":
        return Event(
            ts=_ts(record.get("ts")),
            ip="127.0.0.1",
            method="POST",
            path=f"/sudo?cmd={record.get('cmd', '')[:120]}",
            status=200,
            user=record.get("user"),
            service="auth",
            source=source,
        )
    if kind == "plain":
        return Event(ip=record["ip"], path=record.get("path") or "/", source=source)
    if kind == "json":
        # JSON punya banyak alias kunci; biarkan satu implementasi Python
        # menanganinya supaya tidak ada dua sumber kebenaran.
        return parse_line(record.get("raw", ""), source)
    return None


def parse_lines(text: str, source: str = "log") -> tuple[list[Event], int]:
    if _rust_parse_lines is not None:
        records, skipped = _rust_parse_lines(text, source)
        events: list[Event] = []
        for record in records:
            event = _event_from_record(record, source)
            if event is None:
                skipped += 1
            else:
                events.append(event)
        return events, skipped

    events = []
    skipped = 0
    for line in text.splitlines():
        event = parse_line(line, source)
        if event is None:
            if line.strip():
                skipped += 1
        else:
            events.append(event)
    return events, skipped
