"""Encrypted quarantine vault.

Files are stored as ``AVQ1`` containers:

    magic (4) | nonce (16) | ciphertext (n) | HMAC-SHA256 tag (32)

The ciphertext is produced with a SHA-256 counter-mode keystream keyed by a
random per-installation secret stored in the local database. This provides
confidentiality at rest without a native crypto dependency, and the HMAC makes
tampering detectable. Files are never executed from the vault.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import config

LOGGER = logging.getLogger(__name__)

MAGIC_ENCRYPTED = b"AVQ1"
MAGIC_STORED = b"AVQ0"
MAGIC = MAGIC_ENCRYPTED
NONCE_SIZE = 16
TAG_SIZE = 32
CHUNK = 1024 * 1024
KEY_KV_NAME = "quarantine_key"


class QuarantineError(Exception):
    pass


class QuarantineManager:
    def __init__(self, db, cfg=None, vault_dir: Optional[Path] = None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.vault_dir = Path(vault_dir or config.QUARANTINE_DIR)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self._key_cache: Optional[bytes] = None
        self._key_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Key management
    # ------------------------------------------------------------------
    def _key(self) -> bytes:
        if self._key_cache:
            return self._key_cache
        with self._key_lock:
            if self._key_cache:
                return self._key_cache
            stored = self.db.get_value(KEY_KV_NAME)
            if not stored:
                stored = secrets.token_hex(32)
                self.db.set_value(KEY_KV_NAME, stored)
            try:
                self._key_cache = bytes.fromhex(stored)
            except (TypeError, ValueError):
                self._key_cache = secrets.token_bytes(32)
                self.db.set_value(KEY_KV_NAME, self._key_cache.hex())
            return self._key_cache

    @staticmethod
    def _keystream(key: bytes, nonce: bytes, start_block: int, blocks: int) -> bytes:
        return b"".join(
            hashlib.sha256(key + nonce + (start_block + index).to_bytes(8, "big")).digest()
            for index in range(blocks))

    def _xor(self, data: bytes, key: bytes, nonce: bytes, offset: int = 0) -> bytes:
        if not data:
            return b""
        block_size = 32
        start_block, skip = divmod(offset, block_size)
        needed = skip + len(data)
        stream = self._keystream(key, nonce, start_block,
                                 (needed + block_size - 1) // block_size)[skip:needed]
        return bytes(a ^ b for a, b in zip(data, stream))

    # ------------------------------------------------------------------
    # Quarantine
    # ------------------------------------------------------------------
    def is_quarantined_path(self, path: str) -> bool:
        try:
            return Path(path).resolve().is_relative_to(self.vault_dir.resolve())
        except (OSError, ValueError):
            return False

    def quarantine_file(self, path: str, result: Any) -> Optional[Dict[str, Any]]:
        source = Path(path)
        if self.is_quarantined_path(str(source)):
            return None
        try:
            if not source.is_file():
                return None
            size = source.stat().st_size
        except OSError as exc:
            LOGGER.error("Cannot stat %s for quarantine: %s", path, exc)
            return None

        container = self.vault_dir / f"{uuid.uuid4().hex}.qtn"
        sha256 = str(getattr(result, "sha256", "") or "")
        if not sha256:
            try:
                sha256 = self._sha256_file(source)
            except OSError:
                sha256 = ""
        encrypt = bool(self.cfg.get("quarantine.encrypt", True))
        try:
            self._write_container(source, container, encrypt)
        except (OSError, QuarantineError) as exc:
            LOGGER.error("Quarantine failed for %s: %s", path, exc)
            try:
                container.unlink(missing_ok=True)
            except OSError:
                pass
            return None

        original_removed = True
        try:
            os.remove(str(source))
        except (OSError, PermissionError) as exc:
            original_removed = False
            LOGGER.warning("Quarantined copy stored but original could not be removed: %s", exc)

        threat_name = str(getattr(result, "threat_name", "") or "Suspicious file")
        verdict = str(getattr(result, "verdict", "malicious") or "malicious")
        reasons = list(getattr(result, "reasons", []) or [])
        try:
            entry_id = self.db.add_quarantine(
                original_path=str(source), q_path=str(container), sha256=sha256,
                size=size, threat_name=threat_name, verdict=verdict, reasons=reasons)
        except Exception as exc:
            LOGGER.error("Failed to record quarantine entry: %s", exc)
            entry_id = 0
            if original_removed and not source.exists():
                try:
                    self._decrypt_container(container, source)
                except (OSError, QuarantineError) as restore_exc:
                    LOGGER.error("Could not restore unrecorded quarantine file: %s",
                                 restore_exc)
            if source.exists():
                try:
                    container.unlink(missing_ok=True)
                except OSError:
                    pass
            return None

        return {
            "id": entry_id,
            "original_path": str(source),
            "q_path": str(container),
            "sha256": sha256,
            "size": size,
            "threat_name": threat_name,
            "verdict": verdict,
            "reasons": reasons,
            "original_removed": original_removed,
            "encrypted": encrypt,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _write_container(self, source: Path, container: Path, encrypt: bool) -> None:
        key = self._key()
        nonce = secrets.token_bytes(NONCE_SIZE)
        magic = MAGIC_ENCRYPTED if encrypt else MAGIC_STORED
        mac = hmac.new(key, digestmod=hashlib.sha256)
        with source.open("rb") as src, container.open("wb") as dst:
            dst.write(magic)
            dst.write(nonce)
            mac.update(magic + nonce)
            offset = 0
            while True:
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                payload = self._xor(chunk, key, nonce, offset) if encrypt else chunk
                dst.write(payload)
                mac.update(payload)
                offset += len(chunk)
            dst.write(mac.digest())
            dst.flush()
            os.fsync(dst.fileno())
        if os.name != "nt":
            try:
                os.chmod(container, 0o600)
            except OSError:
                pass

    def _decrypt_container(self, container: Path, destination: Path,
                           expected_sha256: str = "") -> str:
        key = self._key()
        with container.open("rb") as src:
            magic = src.read(len(MAGIC))
            if magic not in (MAGIC_ENCRYPTED, MAGIC_STORED):
                raise QuarantineError("Unrecognised quarantine container")
            encrypted = magic == MAGIC_ENCRYPTED
            nonce = src.read(NONCE_SIZE)
            if len(nonce) != NONCE_SIZE:
                raise QuarantineError("Truncated quarantine header")
            total = container.stat().st_size
            cipher_length = total - len(magic) - NONCE_SIZE - TAG_SIZE
            if cipher_length < 0:
                raise QuarantineError("Truncated quarantine container")
            mac = hmac.new(key, digestmod=hashlib.sha256)
            mac.update(magic + nonce)
            digest = hashlib.sha256()
            remaining = cipher_length
            offset = 0
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(
                f".{destination.name}.{uuid.uuid4().hex}.restore")
            try:
                with temporary.open("wb") as dst:
                    while remaining > 0:
                        chunk = src.read(min(CHUNK, remaining))
                        if not chunk:
                            raise QuarantineError("Unexpected end of quarantine file")
                        mac.update(chunk)
                        plain = self._xor(chunk, key, nonce, offset) if encrypted else chunk
                        dst.write(plain)
                        digest.update(plain)
                        offset += len(chunk)
                        remaining -= len(chunk)
                    dst.flush()
                    os.fsync(dst.fileno())
                stored_tag = src.read(TAG_SIZE)
                if not hmac.compare_digest(stored_tag, mac.digest()):
                    raise QuarantineError("Integrity check failed (container modified)")
                restored_hash = digest.hexdigest()
                if expected_sha256 and restored_hash != expected_sha256.strip().lower():
                    raise QuarantineError("Restored file hash mismatch")
                os.replace(temporary, destination)
            except Exception:
                temporary.unlink(missing_ok=True)
                raise
            return digest.hexdigest()

    # ------------------------------------------------------------------
    # Restore / delete
    # ------------------------------------------------------------------
    def restore(self, entry_id: int, target_path: Optional[str] = None,
                overwrite: bool = False) -> Tuple[bool, str]:
        record = self.db.get_quarantine(entry_id)
        if not record:
            return False, "Quarantine entry not found"
        container = Path(record["q_path"])
        if not self.is_quarantined_path(str(container)):
            return False, "Quarantine container path is outside the vault"
        if not container.exists():
            return False, "Quarantine container is missing from disk"
        destination = Path(target_path or record["original_path"])
        if destination.exists() and not overwrite:
            return False, f"Target already exists: {destination}"

        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return False, f"Cannot create target directory: {exc}"

        expected = str(record.get("sha256") or "")
        try:
            self._decrypt_container(container, destination, expected_sha256=expected)
        except (OSError, QuarantineError) as exc:
            return False, f"Restore failed: {exc}"

        self.db.mark_quarantine_restored(entry_id)
        try:
            container.unlink(missing_ok=True)
        except OSError as exc:
            LOGGER.warning("Restored file but could not delete container: %s", exc)
        return True, f"Restored to {destination}"

    def delete_forever(self, entry_id: int) -> Tuple[bool, str]:
        record = self.db.get_quarantine(entry_id)
        if not record:
            return False, "Quarantine entry not found"
        container = Path(record["q_path"])
        if not self.is_quarantined_path(str(container)):
            return False, "Quarantine container path is outside the vault"
        try:
            if container.exists():
                self._overwrite_then_remove(container)
        except OSError as exc:
            return False, f"Could not delete quarantine file: {exc}"
        self.db.remove_quarantine_record(entry_id)
        return True, "File permanently deleted"

    @staticmethod
    def _overwrite_then_remove(path: Path) -> None:
        try:
            size = path.stat().st_size
            with path.open("r+b") as handle:
                remaining = size
                while remaining > 0:
                    block = min(CHUNK, remaining)
                    handle.write(b"\x00" * block)
                    remaining -= block
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            pass
        path.unlink(missing_ok=True)

    def list_entries(self) -> List[Dict[str, Any]]:
        entries = self.db.list_quarantine()
        for entry in entries:
            entry["exists"] = Path(entry.get("q_path", "")).exists()
        return entries

    def purge_old(self, keep_days: Optional[int] = None) -> int:
        days = keep_days if keep_days is not None else int(
            self.cfg.get("quarantine.keep_days", 30))
        if days <= 0:
            return 0
        cutoff = time.time() - days * 86400
        removed = 0
        for entry in self.db.list_quarantine():
            try:
                created = datetime.strptime(
                    entry["created_at"], "%Y-%m-%dT%H:%M:%SZ"
                ).replace(tzinfo=timezone.utc).timestamp()
            except (KeyError, ValueError):
                continue
            if created < cutoff:
                ok, _ = self.delete_forever(int(entry["id"]))
                removed += 1 if ok else 0
        return removed
