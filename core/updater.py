"""Signature and YARA rule updates from local files or HTTPS URLs.

Downloads are size-limited, validated before being applied and written
atomically. A failed YARA compile leaves the previous rule set untouched.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import config

LOGGER = logging.getLogger(__name__)

MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
LAST_SIGNATURE_UPDATE_KV = "last_signature_update"
LAST_YARA_UPDATE_KV = "last_yara_update"


class SignatureUpdater:
    def __init__(self, db, cfg=None, detector=None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.detector = detector

    # ------------------------------------------------------------------
    # Seeding
    # ------------------------------------------------------------------
    def import_bundled(self) -> int:
        """Load the bundled seed database when the local DB is empty."""
        if self.db.signature_count() > 0:
            return 0
        if not config.DEFAULT_SIGNATURES_FILE.exists():
            return 0
        count = self.db.import_signatures_file(config.DEFAULT_SIGNATURES_FILE,
                                               source="bundled")
        LOGGER.info("Imported %s bundled signatures", count)
        return count

    # ------------------------------------------------------------------
    # Fetching
    # ------------------------------------------------------------------
    def _fetch(self, source: str, suffix: str) -> Path:
        parsed = urlparse(source)
        if parsed.scheme in ("http", "https"):
            loopback = {"127.0.0.1", "::1", "localhost"}
            if parsed.scheme == "http" and (parsed.hostname or "").lower() not in loopback:
                raise ValueError("Refusing insecure HTTP update source; use HTTPS")
            import requests

            response = requests.get(source, timeout=30, stream=True,
                                    headers={"User-Agent": f"AnAV/{config.APP_VERSION}"})
            response.raise_for_status()
            final = urlparse(response.url)
            if final.scheme == "http" and (final.hostname or "").lower() not in loopback:
                raise ValueError("Update redirect downgraded to insecure HTTP")
            handle = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
            written = 0
            try:
                with handle:
                    for chunk in response.iter_content(chunk_size=256 * 1024):
                        if not chunk:
                            continue
                        written += len(chunk)
                        if written > MAX_DOWNLOAD_BYTES:
                            raise ValueError("Update file exceeds the size limit")
                        handle.write(chunk)
            except Exception:
                Path(handle.name).unlink(missing_ok=True)
                raise
            return Path(handle.name)
        local = Path(source).expanduser()
        if not local.is_file():
            raise FileNotFoundError(f"Update source not found: {source}")
        if local.stat().st_size > MAX_DOWNLOAD_BYTES:
            raise ValueError("Update file exceeds the size limit")
        fd, temporary_name = tempfile.mkstemp(suffix=suffix)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            shutil.copy2(local, temporary)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        return temporary

    # ------------------------------------------------------------------
    # Signatures
    # ------------------------------------------------------------------
    def update_signatures(self, source: Optional[str] = None) -> Dict[str, Any]:
        source = (source or self.cfg.get("scheduler.signature_update_url")
                  or str(config.DEFAULT_SIGNATURES_FILE))
        started = time.time()
        temporary: Optional[Path] = None
        try:
            temporary = self._fetch(source, ".json")
            raw = json.loads(temporary.read_text(encoding="utf-8"))
            entries = raw.get("signatures", raw) if isinstance(raw, dict) else raw
            if not isinstance(entries, list) or not entries:
                raise ValueError("Signature file contains no entries")
            imported = self.db.import_signatures_file(temporary, source=f"update:{source}")
            if imported == 0:
                raise ValueError("No valid signatures were found in the update")
            self.db.set_value(LAST_SIGNATURE_UPDATE_KV, datetime.now().isoformat())
            return {
                "ok": True, "imported": imported, "source": source,
                "message": f"Imported {imported} signatures from {source}",
                "duration": round(time.time() - started, 2),
            }
        except Exception as exc:
            LOGGER.error("Signature update failed: %s", exc)
            return {"ok": False, "imported": 0, "source": source,
                    "message": f"Signature update failed: {exc}"}
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # Smadav
    # ------------------------------------------------------------------
    def update_smadav(self, source: Optional[str] = None) -> Dict[str, Any]:
        """Import a Smadav-compatible hash list from a local path or URL."""
        from core.smadav import SmadavManager

        source = (source or self.cfg.get("smadav.hash_list_url") or "").strip()
        if not source:
            return {"ok": False, "imported": 0,
                    "message": "No Smadav hash-list source is configured"}
        suffix = Path(urlparse(source).path).suffix or ".json"
        temporary: Optional[Path] = None
        try:
            temporary = self._fetch(source, suffix)
            result = SmadavManager(self.db, self.cfg).import_hash_list(temporary)
            result.setdefault("source", source)
            return result
        except Exception as exc:
            LOGGER.error("Smadav hash-list import failed: %s", exc)
            return {"ok": False, "imported": 0, "source": source,
                    "message": f"Smadav import failed: {exc}"}
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # YARA
    # ------------------------------------------------------------------
    def update_yara(self, source: Optional[str] = None) -> Dict[str, Any]:
        source = (source or self.cfg.get("scheduler.yara_update_url")
                  or str(config.DEFAULT_YARA_RULES))
        started = time.time()
        temporary: Optional[Path] = None
        try:
            temporary = self._fetch(source, ".yar")
            content = temporary.read_text(encoding="utf-8", errors="strict")
            if "rule " not in content:
                raise ValueError("Downloaded file does not look like a YARA rule set")
            try:
                import yara  # type: ignore
            except Exception:
                yara = None
            if yara is not None:
                try:
                    yara.compile(source=content)
                except Exception as exc:
                    raise ValueError(f"YARA compilation failed: {exc}") from exc
            target = config.YARA_RULES_FILE
            if target.exists():
                backup = target.with_suffix(".yar.bak")
                try:
                    shutil.copy2(target, backup)
                except OSError:
                    pass
            staging = target.with_name(target.name + ".new")
            try:
                shutil.copy2(temporary, staging)
                os.replace(staging, target)
            finally:
                staging.unlink(missing_ok=True)
            if self.detector is not None:
                self.detector.load_yara(force=True)
            self.db.set_value(LAST_YARA_UPDATE_KV, datetime.now().isoformat())
            return {
                "ok": True, "source": source,
                "message": f"YARA rules updated from {source}",
                "duration": round(time.time() - started, 2),
            }
        except Exception as exc:
            LOGGER.error("YARA update failed: %s", exc)
            return {"ok": False, "source": source,
                    "message": f"YARA update failed: {exc}"}
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # Combined
    # ------------------------------------------------------------------
    def update_all(self) -> Dict[str, Any]:
        signature_result = self.update_signatures()
        yara_result = self.update_yara()
        smadav_result: Optional[Dict[str, Any]] = None
        if self.cfg.get("smadav.hash_list_url", ""):
            smadav_result = self.update_smadav()
        results = [result for result in (signature_result, yara_result, smadav_result)
                   if result is not None]
        ok = any(result.get("ok") for result in results)
        messages = [result.get("message", "") for result in results
                    if result.get("message")]
        return {
            "ok": bool(ok),
            "signatures": signature_result,
            "yara": yara_result,
            "smadav": smadav_result,
            "message": "; ".join(messages) if messages else "Nothing to update",
        }

    def status(self) -> Dict[str, Any]:
        return {
            "signature_count": self.db.signature_count(),
            "last_signature_update": self.db.get_value(LAST_SIGNATURE_UPDATE_KV),
            "last_yara_update": self.db.get_value(LAST_YARA_UPDATE_KV),
            "yara_file": str(config.YARA_RULES_FILE),
            "signature_update_enabled": bool(
                self.cfg.get("scheduler.signature_update_enabled", False)),
            "signature_update_url": self.cfg.get("scheduler.signature_update_url", ""),
        }
