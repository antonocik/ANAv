"""Smadav database integration.

Smadav ships its definitions in ``Smadav.loov``. The container is encrypted with
a length-derived XOR keystream and contains a compiled database for Smadav's own
engine; it is not a list of SHA-256 file hashes. An AV can inspect the metadata
for status and diagnostics, but those records cannot be turned into hash
signatures without Smadav's engine.

This module therefore provides two safe paths:

* read ``.loov`` metadata (record counts, names, database size) for the
  Database page and diagnostics. The container format follows the public
  documentation in the MIT-licensed ``antonocik/loovx`` project.
* import a Smadav-compatible hash list (JSON, CSV or TXT) into the local
  signature database with ``source="smadav"``. Hash lists are supplied by the
  user; no Smadav definitions are bundled or redistributed.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import config

LOGGER = logging.getLogger(__name__)

SMADAV_SOURCE = "smadav"
LAST_IMPORT_KV = "last_smadav_import"
MAX_LIST_BYTES = 50 * 1024 * 1024
MAX_LOOV_BYTES = 256 * 1024 * 1024
HASH_LENGTHS = (32, 40, 64)
HEX_DIGITS = frozenset("0123456789abcdef")

LOOV_MAGIC = b"loov!"
LOOV_HEADER_SIZE = 0x20
LOOV_DELIMITER_MAX = 0x08
LOOV_TAIL_ARRAYS = 5

LOOV_NOTE = (
    "Smadav.loov is an encrypted, compiled definition database for Smadav's "
    "own engine. It does not contain SHA-256 file hashes, so An AV cannot use "
    "it as a signature list. Import a Smadav hash-list export (JSON, CSV or "
    "TXT) or keep Smadav installed as a companion scanner."
)


class SmadavError(ValueError):
    """Raised when a Smadav file cannot be read or imported."""


# ---------------------------------------------------------------------------
# .loov container reader
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class LoovHeader:
    records: int
    array_a: int
    array_b: int
    labels: int
    string_table: int
    hash_records: int
    blobs: int
    index: int
    tail: Tuple[int, ...]

    @classmethod
    def parse(cls, data: bytes) -> "LoovHeader":
        if len(data) < LOOV_HEADER_SIZE:
            raise SmadavError("Truncated .loov header")
        if data[:len(LOOV_MAGIC)] != LOOV_MAGIC:
            raise SmadavError("Not a .loov database: magic is missing")
        values = [
            int.from_bytes(data[offset:offset + 2], "big")
            for offset in range(0x05, 0x20, 2)
        ]
        return cls(
            records=values[0],
            array_a=values[1],
            array_b=values[2],
            labels=values[3],
            string_table=values[4],
            hash_records=values[5],
            blobs=values[6],
            index=values[7],
            tail=tuple(values[8:8 + LOOV_TAIL_ARRAYS]),
        )


def loov_key(size: int) -> int:
    key = size & 0xFF
    return key or 0xF1


def decrypt_loov(data: bytes) -> bytes:
    """Return a decrypted copy of a ``.loov`` container."""
    LoovHeader.parse(data)
    key = loov_key(len(data))
    buffer = bytearray(data)
    for offset in range(LOOV_HEADER_SIZE, len(buffer)):
        buffer[offset] ^= (offset & 0xFF) ^ key
    return bytes(buffer)


class _Cursor:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = LOOV_HEADER_SIZE

    def take(self, count: int) -> bytes:
        end = self.pos + count
        if count < 0 or end > len(self.data):
            raise SmadavError(
                f"Truncated .loov database at offset 0x{self.pos:x}")
        chunk = self.data[self.pos:end]
        self.pos = end
        return chunk

    def dword(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def dwords(self, count: int) -> List[int]:
        return [self.dword() for _ in range(count)]

    def record(self) -> Tuple[bytes, int]:
        start = self.pos
        while True:
            if self.pos >= len(self.data):
                raise SmadavError(
                    f"Truncated .loov record at offset 0x{start:x}")
            value = self.data[self.pos]
            self.pos += 1
            if value <= LOOV_DELIMITER_MAX:
                return self.data[start:self.pos - 1], value

    def records(self, count: int) -> List[Tuple[bytes, int]]:
        return [self.record() for _ in range(count)]

    def hashes(self, count: int) -> List[Dict[str, Any]]:
        records = []
        for _ in range(count):
            name, kind = self.record()
            value = int.from_bytes(self.take(3), "big")
            digest = self.take(32)
            records.append({
                "name": name.decode("utf-8", "replace"),
                "class": kind,
                "value": value,
                "digest": digest.hex(),
            })
        return records

    def blobs(self, count: int) -> List[bytes]:
        result = []
        for _ in range(count):
            length = self.take(1)[0]
            result.append(self.take(length))
        return result

    def extra(self) -> Optional[Dict[str, Any]]:
        start = self.pos
        if len(self.data) < start + 3:
            return None
        count = int.from_bytes(self.data[start:start + 3], "big")
        needed = 3 + count * 8
        if len(self.data) < start + needed:
            return None
        first = start + 3
        second = first + count * 4
        values_a = [
            int.from_bytes(self.data[first + index * 4:first + index * 4 + 4], "big")
            for index in range(count)
        ]
        values_b = [
            int.from_bytes(self.data[second + index * 4:second + index * 4 + 4], "big")
            for index in range(count)
        ]
        self.pos = start + needed
        return {"count": count, "values_a": values_a, "values_b": values_b}


def _name_tokens(data: bytes, min_length: int = 4,
                 limit: int = 5000) -> List[str]:
    """Return NUL-delimited printable tokens used by Smadav's string area."""
    tokens: List[str] = []
    start = 0
    run = 0
    for index, value in enumerate(data):
        printable = 33 <= value <= 126 or value == 32
        if printable:
            if run == 0:
                start = index
            run += 1
            continue
        if (run >= min_length and value == 0 and start > 0
                and data[start - 1] == 0):
            tokens.append(data[start:start + run].decode("utf-8", "replace"))
            if len(tokens) >= limit:
                break
        run = 0
    return tokens


def parse_loov(data: bytes) -> Dict[str, Any]:
    """Parse a decrypted or encrypted ``.loov`` container."""
    if len(data) > MAX_LOOV_BYTES:
        raise SmadavError(".loov database exceeds the 256 MB limit")
    if len(data) < LOOV_HEADER_SIZE:
        raise SmadavError("Truncated .loov database")
    header = LoovHeader.parse(data)
    decrypted = decrypt_loov(data)
    cursor = _Cursor(decrypted)
    records = cursor.records(header.records)
    offsets_a = cursor.dwords(header.records)
    offsets_b = cursor.dwords(header.records)
    array_a = cursor.dwords(header.array_a)
    array_b = cursor.dwords(header.array_b)
    labels = cursor.records(header.labels)
    strings = [
        cursor.records(header.string_table),
        cursor.records(header.string_table),
    ]
    hashes = cursor.hashes(header.hash_records)
    blobs = cursor.blobs(header.blobs)
    index = cursor.dwords(header.index)
    tail = [cursor.dwords(count) for count in header.tail]
    extra = cursor.extra()
    classes = Counter(kind for _text, kind in records)
    return {
        "header": asdict(header),
        "record_count": len(records),
        "record_classes": {str(key): value for key, value in sorted(classes.items())},
        "offsets_a": len(offsets_a),
        "offsets_b": len(offsets_b),
        "array_a": len(array_a),
        "array_b": len(array_b),
        "labels": len(labels),
        "string_records": len(strings[0]) + len(strings[1]),
        "hash_records": hashes,
        "blob_count": len(blobs),
        "index": len(index),
        "tail": [len(item) for item in tail],
        "extra": extra,
        "names": _name_tokens(decrypted),
        "consumed": cursor.pos,
        "data_area": max(0, len(decrypted) - cursor.pos),
        "size": len(decrypted),
    }


def parse_loov_file(path: Path) -> Dict[str, Any]:
    target = Path(path)
    try:
        if target.stat().st_size > MAX_LOOV_BYTES:
            raise SmadavError(".loov database exceeds the 256 MB limit")
        data = target.read_bytes()
    except OSError as exc:
        raise SmadavError(f"Cannot read {target}: {exc}") from exc
    return parse_loov(data)


# ---------------------------------------------------------------------------
# Hash-list import
# ---------------------------------------------------------------------------
def _valid_hash(value: Any) -> Optional[str]:
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) in HASH_LENGTHS and all(char in HEX_DIGITS for char in text):
        return text
    return None


def _entry_from_mapping(entry: Dict[str, Any]) -> Optional[Dict[str, str]]:
    file_hash = None
    for key in ("hash", "sha256", "sha1", "md5", "digest"):
        if entry.get(key):
            file_hash = _valid_hash(entry[key])
            if file_hash:
                break
    if not file_hash:
        return None
    name = (entry.get("name") or entry.get("threat")
            or entry.get("threat_name") or entry.get("signature")
            or entry.get("label") or "Smadav signature")
    name = str(name).strip()[:240] or "Smadav signature"
    severity = str(entry.get("severity") or "malicious").strip().lower()
    if severity not in ("malicious", "suspicious", "clean"):
        severity = "malicious"
    return {"hash": file_hash, "name": name, "severity": severity}


def _normalise_entries(entries: Iterable[Any]) -> Tuple[List[Dict[str, str]], int]:
    normalised: List[Dict[str, str]] = []
    skipped = 0
    seen = set()
    for entry in entries:
        if isinstance(entry, str):
            candidate = {"hash": entry, "name": "Smadav signature"}
        elif isinstance(entry, dict):
            candidate = entry
        else:
            skipped += 1
            continue
        parsed = _entry_from_mapping(candidate)
        if not parsed:
            skipped += 1
            continue
        if parsed["hash"] in seen:
            skipped += 1
            continue
        seen.add(parsed["hash"])
        normalised.append(parsed)
    return normalised, skipped


def _parse_json(text: str) -> List[Any]:
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SmadavError(f"Invalid JSON hash list: {exc}") from exc
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        for key in ("signatures", "hashes", "entries"):
            if key in raw:
                value = raw[key]
                if isinstance(value, dict):
                    return [{"hash": item, "name": name}
                            for item, name in value.items()]
                if isinstance(value, list):
                    return value
                raise SmadavError(f"'{key}' must be a list or object")
        # A plain {hash: name} object is also accepted.
        return [{"hash": item, "name": name} for item, name in raw.items()]
    raise SmadavError("JSON hash list must be a list or object")


def _parse_csv(text: str) -> List[Any]:
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rows = list(csv.reader(io.StringIO(text), dialect))
    if not rows:
        return []
    header = [cell.strip().lower() for cell in rows[0]]
    known = {"hash", "sha256", "sha1", "md5", "digest",
             "name", "threat", "threat_name", "signature", "severity"}
    has_header = any(cell in known for cell in header)
    hash_column = 0
    name_column = 1
    severity_column = 2
    if has_header:
        for index, cell in enumerate(header):
            if cell in ("hash", "sha256", "sha1", "md5", "digest"):
                hash_column = index
            elif cell in ("name", "threat", "threat_name", "signature"):
                name_column = index
            elif cell == "severity":
                severity_column = index
    entries = []
    for row in (rows[1:] if has_header else rows):
        if not row or not any(cell.strip() for cell in row):
            continue
        entries.append({
            "hash": row[hash_column] if len(row) > hash_column else "",
            "name": row[name_column] if len(row) > name_column else "Smadav signature",
            "severity": row[severity_column] if len(row) > severity_column else "malicious",
        })
    return entries


def _parse_text(text: str) -> List[Any]:
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        if "\t" in line:
            parts = line.split("\t", 2)
        elif "|" in line:
            parts = line.split("|", 2)
        elif ";" in line:
            parts = line.split(";", 2)
        elif "," in line:
            parts = line.split(",", 2)
        else:
            parts = line.split(None, 1)
        entries.append({
            "hash": parts[0].strip(),
            "name": parts[1].strip() if len(parts) > 1 else "Smadav signature",
            "severity": parts[2].strip() if len(parts) > 2 else "malicious",
        })
    return entries


def parse_hash_list(text: str, suffix: str = "") -> Tuple[List[Dict[str, str]], int]:
    suffix = suffix.lower()
    stripped = text.lstrip()
    if suffix == ".json" or stripped.startswith(("{", "[")):
        entries = _parse_json(text)
    elif suffix == ".csv":
        entries = _parse_csv(text)
    elif suffix in (".txt", ".hash", ".md5", ".sha1", ".sha256", ".list"):
        entries = _parse_text(text)
    elif "," in text[:4096] or "\t" in text[:4096]:
        entries = _parse_csv(text)
    else:
        entries = _parse_text(text)
    return _normalise_entries(entries)


def _looks_like_loov(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(len(LOOV_MAGIC)) == LOOV_MAGIC
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------
class SmadavManager:
    """Locate Smadav, report its metadata and import user-provided hash lists."""

    def __init__(self, db, cfg=None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self._metadata_cache: Optional[Dict[str, Any]] = None
        self._metadata_key: Optional[Tuple[str, float, int]] = None

    def _candidate_dirs(self) -> List[Path]:
        if not config.IS_WINDOWS:
            return []
        roots: List[Path] = []
        for variable in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
            value = os.environ.get(variable)
            if value:
                roots.append(Path(value) / "Smadav")
        roots.extend([Path(r"C:\Smadav"),
                      Path(r"C:\Program Files\Smadav"),
                      Path(r"C:\Program Files (x86)\Smadav")])
        unique: List[Path] = []
        seen = set()
        for root in roots:
            key = str(root).lower()
            if key not in seen:
                seen.add(key)
                unique.append(root)
        return unique

    def find_installation(self) -> Dict[str, str]:
        for directory in self._candidate_dirs():
            try:
                if not directory.is_dir():
                    continue
                entries = {item.name.lower(): item for item in directory.iterdir()}
            except OSError:
                continue
            loov = entries.get("smadav.loov")
            exe = entries.get("smδrtp.exe") or entries.get("smartp.exe")
            if loov or exe:
                return {
                    "directory": str(directory),
                    "loov": str(loov) if loov else "",
                    "executable": str(exe) if exe else "",
                }
        return {}

    def read_metadata(self, path: Path) -> Dict[str, Any]:
        target = Path(path)
        try:
            stat = target.stat()
        except OSError as exc:
            raise SmadavError(f"Cannot stat {target}: {exc}") from exc
        key = (str(target), stat.st_mtime, stat.st_size)
        if self._metadata_cache is not None and self._metadata_key == key:
            return dict(self._metadata_cache)
        metadata = parse_loov_file(target)
        metadata["modified"] = datetime.fromtimestamp(stat.st_mtime).isoformat()
        self._metadata_cache = dict(metadata)
        self._metadata_key = key
        return metadata

    def status(self) -> Dict[str, Any]:
        info = self.find_installation()
        metadata: Dict[str, Any] = {}
        error = ""
        if info.get("loov"):
            try:
                metadata = self.read_metadata(Path(info["loov"]))
            except (OSError, SmadavError) as exc:
                error = str(exc)
                LOGGER.warning("Cannot read Smadav database: %s", exc)
        return {
            "installed": bool(info),
            "directory": info.get("directory", ""),
            "database": info.get("loov", ""),
            "executable": info.get("executable", ""),
            "definitions": int(metadata.get("record_count", 0)),
            "names": len(metadata.get("names", [])),
            "hash_records": len(metadata.get("hash_records", [])),
            "modified": metadata.get("modified", ""),
            "size": int(metadata.get("size", 0)),
            "data_area": int(metadata.get("data_area", 0)),
            "imported": self.db.signature_count(SMADAV_SOURCE),
            "last_import": self.db.get_value(LAST_IMPORT_KV) or "",
            "error": error,
            "note": LOOV_NOTE,
        }

    def import_hash_list(self, path: Path) -> Dict[str, Any]:
        target = Path(path).expanduser()
        if not target.is_file():
            return {"ok": False, "imported": 0, "skipped": 0,
                    "message": f"Smadav hash list not found: {target}"}
        if target.suffix.lower() == ".loov" or _looks_like_loov(target):
            return {"ok": False, "imported": 0, "skipped": 0,
                    "message": LOOV_NOTE}
        try:
            if target.stat().st_size > MAX_LIST_BYTES:
                raise SmadavError("Smadav hash list exceeds the 50 MB limit")
            text = target.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError, SmadavError) as exc:
            return {"ok": False, "imported": 0, "skipped": 0,
                    "message": f"Cannot read Smadav hash list: {exc}"}
        try:
            entries, skipped = parse_hash_list(text, target.suffix)
        except SmadavError as exc:
            return {"ok": False, "imported": 0, "skipped": 0,
                    "message": str(exc)}
        if not entries:
            return {"ok": False, "imported": 0, "skipped": skipped,
                    "message": "No valid SHA-256, SHA-1 or MD5 hashes were found"}
        imported = self.db.add_signatures(entries, source=SMADAV_SOURCE)
        if imported <= 0:
            return {"ok": False, "imported": 0, "skipped": skipped,
                    "message": "The signature database rejected the Smadav hashes"}
        self.db.set_value(LAST_IMPORT_KV, datetime.now().isoformat())
        return {
            "ok": True,
            "imported": imported,
            "skipped": skipped,
            "source": str(target),
            "message": (f"Imported {imported:,} Smadav hash signatures"
                        + (f" ({skipped:,} skipped)" if skipped else "")),
        }

    def purge_imported(self) -> int:
        removed = self.db.delete_signatures_by_source(SMADAV_SOURCE)
        if removed:
            self.db.set_value(LAST_IMPORT_KV, "")
        return removed
