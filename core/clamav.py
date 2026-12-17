"""ClamAV database integration.

ClamAV publishes its signature databases as signed ``.cvd``/``.cld``
archives.  This module supports both integration paths:

* If ``freshclam`` is installed, it is used to update the official databases.
* Otherwise the official ``main.cvd`` and ``daily.cvd`` files are downloaded
  directly over HTTPS.

Hash signatures (MD5 and SHA1) from the archives are imported into the local
SQLite signature database, so the existing multi-threaded scanner can use the
ClamAV intelligence without spawning one ``clamscan`` process per file.  A
ClamAV installation is optional; the download/import path works on its own.
"""

from __future__ import annotations

import gzip
import logging
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional
from urllib.parse import urlparse

import config

LOGGER = logging.getLogger(__name__)

CLAMAV_SOURCE = "clamav"
LAST_UPDATE_KV = "last_clamav_update"
MAX_DOWNLOAD_BYTES = 600 * 1024 * 1024
CVD_HEADER_SIZE = 512
CVD_MAGIC = b"ClamAV-VDB:"
HASH_SUFFIXES = {
    ".hdb": "md5", ".mdb": "md5", ".hdu": "md5",
    ".hsb": "sha1", ".msb": "sha1", ".hsu": "sha1",
}
DATABASE_SUFFIXES = (".cvd", ".cld", ".hdb", ".mdb", ".hdu", ".hsb",
                     ".msb", ".hsu")
OFFICIAL_FILES = ("main.cvd", "daily.cvd")


class ClamAVManager:
    """Update, import and report on ClamAV signature databases."""

    def __init__(self, db, cfg=None, detector=None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.detector = detector
        self._update_lock = threading.Lock()
        self._update_running = False
        self._last_error = ""
        self._engine_version_cache = ""
        self._engine_version_checked = 0.0
        self._status_cache: Optional[Dict[str, Any]] = None
        self._status_cache_time = 0.0
        self._status_lock = threading.Lock()
        self.database_dir = Path(
            self.cfg.get("clamav.database_dir") or config.CLAMAV_DIR)
        try:
            self.database_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            LOGGER.warning("ClamAV database directory is not writable: %s",
                           self.database_dir)

    # ------------------------------------------------------------------
    # Engine discovery
    # ------------------------------------------------------------------
    def _find_binary(self, name: str) -> Optional[str]:
        configured = str(self.cfg.get(f"clamav.{name}_path", "") or "").strip()
        if configured:
            candidate = Path(configured).expanduser()
            if candidate.is_file():
                return str(candidate)
        found = shutil.which(name)
        if found:
            return found
        if config.IS_WINDOWS:
            names = (f"{name}.exe", name)
            roots = [
                Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
                Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
                Path(r"C:\ClamAV"),
                Path(r"C:\Program Files\ClamAV"),
                Path(r"C:\Program Files (x86)\ClamAV"),
            ]
            for root in roots:
                for binary_name in names:
                    candidate = root / binary_name
                    if candidate.is_file():
                        return str(candidate)
        return None

    @property
    def freshclam_path(self) -> Optional[str]:
        return self._find_binary("freshclam")

    @property
    def clamscan_path(self) -> Optional[str]:
        return self._find_binary("clamscan")

    def engine_version(self) -> str:
        now = time.monotonic()
        if self._engine_version_checked and now - self._engine_version_checked < 60:
            return self._engine_version_cache
        binary = self.clamscan_path
        if not binary:
            self._engine_version_cache = ""
            self._engine_version_checked = now
            return ""
        try:
            completed = subprocess.run(
                [binary, "--version"], capture_output=True, text=True,
                timeout=8, check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                if config.IS_WINDOWS else 0)
            output = (completed.stdout or completed.stderr or "").strip()
            self._engine_version_cache = output.splitlines()[0] if output else ""
        except (OSError, subprocess.SubprocessError):
            self._engine_version_cache = ""
        self._engine_version_checked = now
        return self._engine_version_cache

    # ------------------------------------------------------------------
    # Status
    # ------------------------------------------------------------------
    def database_files(self) -> List[Dict[str, Any]]:
        files: List[Dict[str, Any]] = []
        try:
            entries = sorted(self.database_dir.iterdir(), key=lambda item: item.name.lower())
        except OSError:
            return files
        for entry in entries:
            if not entry.is_file() or entry.suffix.lower() not in DATABASE_SUFFIXES:
                continue
            try:
                size = entry.stat().st_size
            except OSError:
                size = 0
            files.append({"name": entry.name, "size": size,
                          "path": str(entry)})
        return files

    def status(self) -> Dict[str, Any]:
        now = time.monotonic()
        with self._status_lock:
            if self._status_cache is not None and now - self._status_cache_time < 3.0:
                return dict(self._status_cache)
        files = self.database_files()
        freshclam = self.freshclam_path
        clamscan = self.clamscan_path
        result = {
            "available": bool(freshclam or clamscan),
            "freshclam": freshclam or "",
            "clamscan": clamscan or "",
            "engine_version": self.engine_version(),
            "database_dir": str(self.database_dir),
            "database_files": files,
            "database_file_count": len(files),
            "imported": self.db.signature_count(CLAMAV_SOURCE),
            "last_update": self.db.get_value(LAST_UPDATE_KV) or "",
            "update_running": self._update_running,
            "error": self._last_error,
            "source": CLAMAV_SOURCE,
        }
        with self._status_lock:
            self._status_cache = dict(result)
            self._status_cache_time = time.monotonic()
        return result

    # ------------------------------------------------------------------
    # Hash import
    # ------------------------------------------------------------------
    @staticmethod
    def _iter_hash_entries(handle: Iterable[str], hash_kind: str) -> Iterator[Dict[str, str]]:
        expected = 32 if hash_kind == "md5" else 40
        for raw_line in handle:
            line = str(raw_line).strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":", 2)
            if len(parts) < 3:
                continue
            file_hash, _size, name = parts
            file_hash = file_hash.strip().lower()
            if (len(file_hash) != expected
                    or any(char not in "0123456789abcdef" for char in file_hash)):
                continue
            yield {"hash": file_hash,
                   "name": (name.strip() or "ClamAV detection")[:240],
                   "severity": "malicious"}

    def _import_stream(self, handle: Iterable[str], suffix: str,
                       source_name: str = "") -> int:
        hash_kind = HASH_SUFFIXES.get(suffix.lower())
        if not hash_kind:
            return 0
        imported = self.db.import_clamav_hashes(
            self._iter_hash_entries(handle, hash_kind), source=CLAMAV_SOURCE)
        if imported:
            LOGGER.info("Imported %s ClamAV hashes from %s", imported,
                        source_name or suffix)
        return imported

    def import_hash_file(self, path: Path) -> Dict[str, Any]:
        path = Path(path)
        suffix = path.suffix.lower()
        if suffix not in HASH_SUFFIXES:
            return {"ok": False, "imported": 0,
                    "message": f"Unsupported ClamAV hash file: {path.name}"}
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                imported = self._import_stream(handle, suffix, path.name)
        except (OSError, PermissionError) as exc:
            return {"ok": False, "imported": 0,
                    "message": f"Could not read {path.name}: {exc}"}
        self._touch_update()
        return {"ok": imported > 0, "imported": imported,
                "message": f"Imported {imported:,} hashes from {path.name}"}

    def _store_database(self, source: Path) -> Path:
        source = Path(source)
        try:
            if source.resolve().parent == self.database_dir.resolve():
                return source
        except OSError:
            pass
        self.database_dir.mkdir(parents=True, exist_ok=True)
        target = self.database_dir / source.name
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{source.name}.", suffix=".part", dir=self.database_dir)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            shutil.copy2(source, temporary)
            os.replace(temporary, target)
            return target
        except Exception:
            temporary.unlink(missing_ok=True)
            raise

    def import_cvd(self, path: Path) -> Dict[str, Any]:
        """Import hash signatures from a ClamAV ``.cvd``/``.cld`` archive."""
        path = Path(path)
        if path.suffix.lower() not in (".cvd", ".cld"):
            return {"ok": False, "imported": 0,
                    "message": f"Not a ClamAV CVD archive: {path.name}"}
        try:
            stored = self._store_database(path)
        except (OSError, PermissionError) as exc:
            return {"ok": False, "imported": 0,
                    "message": f"Could not store {path.name}: {exc}"}
        imported = 0
        try:
            with stored.open("rb") as raw:
                header = raw.read(CVD_HEADER_SIZE)
                if not header.startswith(CVD_MAGIC):
                    raise ValueError("missing ClamAV CVD header")
                raw.seek(CVD_HEADER_SIZE)
                with gzip.GzipFile(fileobj=raw) as archive:
                    with tarfile.open(fileobj=archive, mode="r|") as tar:
                        for member in tar:
                            if not member.isfile():
                                continue
                            member_name = Path(member.name).name
                            suffix = Path(member_name).suffix.lower()
                            if suffix not in HASH_SUFFIXES:
                                continue
                            extracted = tar.extractfile(member)
                            if extracted is None:
                                continue
                            with extracted:
                                text = (line.decode("utf-8", "replace")
                                        for line in extracted)
                                imported += self._import_stream(
                                    text, suffix, f"{stored.name}:{member_name}")
        except (OSError, EOFError, ValueError, tarfile.TarError,
                gzip.BadGzipFile) as exc:
            self._last_error = str(exc)
            LOGGER.error("ClamAV CVD import failed for %s: %s", stored, exc)
            return {"ok": False, "imported": imported,
                    "message": f"Could not import {stored.name}: {exc}"}
        self._last_error = ""
        self._touch_update()
        return {"ok": imported > 0, "imported": imported,
                "message": (f"Imported {imported:,} ClamAV hashes from "
                            f"{stored.name}") if imported else
                           f"No hash signatures found in {stored.name}"}

    def import_file(self, path: Path) -> Dict[str, Any]:
        path = Path(path)
        if path.suffix.lower() in (".cvd", ".cld"):
            return self.import_cvd(path)
        return self.import_hash_file(path)

    def import_directory(self, directory: Optional[Path] = None) -> Dict[str, Any]:
        directory = Path(directory) if directory else self.database_dir
        if not directory.is_dir():
            return {"ok": False, "imported": 0,
                    "message": f"ClamAV database folder not found: {directory}"}
        files = sorted(
            [entry for entry in directory.iterdir()
             if entry.is_file() and entry.suffix.lower() in DATABASE_SUFFIXES],
            key=lambda entry: (entry.suffix.lower() not in (".cvd", ".cld"),
                               entry.name.lower()))
        if not files:
            return {"ok": False, "imported": 0,
                    "message": f"No ClamAV database files found in {directory}"}
        imported = 0
        errors: List[str] = []
        for entry in files:
            result = self.import_file(entry)
            imported += int(result.get("imported", 0))
            if not result.get("ok") and result.get("message"):
                errors.append(str(result["message"]))
        if imported:
            self._touch_update()
        return {
            "ok": imported > 0,
            "imported": imported,
            "files": len(files),
            "message": (f"Imported {imported:,} ClamAV hashes from "
                        f"{len(files)} file(s)") if imported else
                       (errors[0] if errors else "No ClamAV hashes imported"),
        }

    # ------------------------------------------------------------------
    # Download / freshclam
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_https(source: str) -> str:
        parsed = urlparse(source)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("ClamAV update URL must use HTTPS")
        if parsed.scheme == "http" and (parsed.hostname or "").lower() not in (
                "127.0.0.1", "::1", "localhost"):
            raise ValueError("Refusing insecure HTTP ClamAV update source")
        return source

    def _download(self, url: str, target: Path) -> Path:
        self._validate_https(url)
        import requests

        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".part", dir=target.parent)
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            with requests.get(
                    url, stream=True, timeout=(20, 120),
                    headers={"User-Agent": f"ClamAV/1.0 (AnAV/{config.APP_VERSION})"}
            ) as response:
                response.raise_for_status()
                final = urlparse(response.url)
                if final.scheme == "http" and (final.hostname or "").lower() not in (
                        "127.0.0.1", "::1", "localhost"):
                    raise ValueError("ClamAV download redirected to insecure HTTP")
                expected = int(response.headers.get("Content-Length", "0") or "0")
                if expected > MAX_DOWNLOAD_BYTES:
                    raise ValueError("ClamAV database exceeds the download limit")
                written = 0
                with temporary.open("wb") as handle:
                    for chunk in response.iter_content(chunk_size=512 * 1024):
                        if not chunk:
                            continue
                        written += len(chunk)
                        if written > MAX_DOWNLOAD_BYTES:
                            raise ValueError("ClamAV database exceeds the download limit")
                        handle.write(chunk)
            with temporary.open("rb") as handle:
                if not handle.read(len(CVD_MAGIC)).startswith(CVD_MAGIC):
                    raise ValueError(f"{target.name} is not a ClamAV CVD archive")
            os.replace(temporary, target)
            return target
        except Exception:
            temporary.unlink(missing_ok=True)
            raise

    def download_official(self) -> Dict[str, Any]:
        base = str(self.cfg.get("clamav.download_url")
                   or "https://database.clamav.net").rstrip("/")
        downloaded: List[str] = []
        imported = 0
        errors: List[str] = []
        for name in OFFICIAL_FILES:
            url = f"{base}/{name}"
            try:
                target = self._download(url, self.database_dir / name)
                downloaded.append(target.name)
                result = self.import_cvd(target)
                imported += int(result.get("imported", 0))
                if not result.get("ok"):
                    errors.append(str(result.get("message", name)))
            except Exception as exc:
                errors.append(f"{name}: {exc}")
                LOGGER.warning("ClamAV download failed for %s: %s", url, exc)
        if imported:
            self._touch_update()
        message = (f"Downloaded {', '.join(downloaded)} and imported "
                   f"{imported:,} hashes") if imported else (
            errors[0] if errors else "No ClamAV database was downloaded")
        return {"ok": imported > 0, "imported": imported,
                "downloaded": downloaded, "message": message,
                "errors": errors}

    def _run_freshclam(self) -> Dict[str, Any]:
        binary = self.freshclam_path
        if not binary:
            return {"ok": False, "imported": 0,
                    "message": "freshclam is not installed"}
        self.database_dir.mkdir(parents=True, exist_ok=True)
        command = [binary, f"--datadir={self.database_dir}", "--stdout"]
        try:
            completed = subprocess.run(
                command, capture_output=True, text=True, timeout=900, check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                if config.IS_WINDOWS else 0)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "imported": 0,
                    "message": f"freshclam failed to start: {exc}"}
        output = ((completed.stdout or "") + "\n" +
                  (completed.stderr or "")).strip()
        if completed.returncode not in (0, 1):
            return {"ok": False, "imported": 0,
                    "message": f"freshclam exited with code {completed.returncode}",
                    "output": output[-2000:]}
        result = self.import_directory(self.database_dir)
        if result.get("ok"):
            result["message"] = (f"freshclam update complete; imported "
                                 f"{int(result.get('imported', 0)):,} hashes")
        else:
            result["message"] = ("freshclam completed but no CVD/hash files "
                                 "could be imported; " + str(result.get("message", "")))
        result["output"] = output[-2000:]
        return result

    # ------------------------------------------------------------------
    # Public update / purge
    # ------------------------------------------------------------------
    def update(self, force_download: bool = False) -> Dict[str, Any]:
        if not self._update_lock.acquire(blocking=False):
            return {"ok": False, "imported": 0,
                    "message": "A ClamAV database update is already running"}
        self._update_running = True
        self._status_cache = None
        started = time.time()
        try:
            prefer_freshclam = bool(self.cfg.get("clamav.prefer_freshclam", True))
            if self.freshclam_path and prefer_freshclam and not force_download:
                result = self._run_freshclam()
            else:
                result = self.download_official()
            result["duration"] = round(time.time() - started, 2)
            if result.get("ok"):
                self._last_error = ""
            else:
                self._last_error = str(result.get("message", "ClamAV update failed"))
            return result
        except Exception as exc:
            LOGGER.exception("ClamAV update failed")
            self._last_error = str(exc)
            return {"ok": False, "imported": 0,
                    "message": f"ClamAV update failed: {exc}",
                    "duration": round(time.time() - started, 2)}
        finally:
            self._update_running = False
            self._status_cache = None
            self._update_lock.release()

    def purge_imported(self) -> int:
        removed = self.db.delete_signatures_by_source(CLAMAV_SOURCE)
        self.db.delete_value(LAST_UPDATE_KV)
        return removed

    def _touch_update(self) -> None:
        self._status_cache = None
        try:
            self.db.set_value(LAST_UPDATE_KV, datetime.now().isoformat(timespec="seconds"))
        except Exception:
            LOGGER.debug("Could not persist ClamAV update time", exc_info=True)
