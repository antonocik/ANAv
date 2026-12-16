"""VirusTotal API v3 client with local SQLite caching and rate limiting.

The client only needs a hash for reputation lookups, so unknown files are never
uploaded unless the user explicitly enables ``cloud.vt_upload_unknown`` *and*
the file has already been classified as suspicious locally.
"""

from __future__ import annotations

import collections
import hashlib
import logging
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

import requests

import config

LOGGER = logging.getLogger(__name__)

API_BASE = "https://www.virustotal.com/api/v3"


class CloudLookup:
    def __init__(self, db, cfg=None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self._lock = threading.RLock()
        self._http_lock = threading.Lock()
        self._request_times: collections.deque = collections.deque()
        self._blocked_until = 0.0
        self._session = requests.Session()
        self._session.headers.update({"Accept": "application/json",
                                      "User-Agent": f"AnAV/{config.APP_VERSION}"})
        self.last_error: Optional[str] = None

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------
    @property
    def api_key(self) -> str:
        return str(self.cfg.get("cloud.virustotal_api_key", "") or "").strip()

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("cloud.virustotal_enabled", False) and self.api_key)

    def set_api_key(self, key: str, enable: bool = True) -> None:
        self.cfg.set("cloud.virustotal_api_key", key.strip())
        self.cfg.set("cloud.virustotal_enabled", bool(enable and key.strip()))
        self._session.headers.pop("x-apikey", None)

    # ------------------------------------------------------------------
    # Rate limiting
    # ------------------------------------------------------------------
    def _throttle(self) -> None:
        per_minute = max(1, int(self.cfg.get("cloud.requests_per_minute", 4)))
        while True:
            with self._lock:
                now = time.monotonic()
                if now < self._blocked_until:
                    wait = self._blocked_until - now
                else:
                    while self._request_times and now - self._request_times[0] > 60:
                        self._request_times.popleft()
                    if len(self._request_times) < per_minute:
                        self._request_times.append(now)
                        return
                    wait = 60 - (now - self._request_times[0]) + 0.1
            time.sleep(min(max(wait, 0.2), 65))

    def _headers(self) -> Dict[str, str]:
        return {"x-apikey": self.api_key}

    # ------------------------------------------------------------------
    # Lookups
    # ------------------------------------------------------------------
    def lookup_hash(self, sha256: str, force: bool = False,
                    allow_disabled: bool = False) -> Optional[Dict[str, Any]]:
        sha256 = (sha256 or "").strip().lower()
        if len(sha256) != 64:
            return None
        ttl = int(self.cfg.get("cloud.cache_ttl_days", 7))
        if not force:
            cached = self.db.get_cached_vt_result(sha256, ttl_days=ttl)
            if cached:
                report = {
                    "status": cached.get("status", "unknown"),
                    "positives": int(cached.get("positives", 0)),
                    "total": int(cached.get("total", 0)),
                    "threat_name": cached.get("threat_name") or "",
                    "permalink": cached.get("permalink") or f"https://www.virustotal.com/gui/file/{sha256}",
                    "cached": True,
                    "checked_at": cached.get("checked_at"),
                }
                return report
        if not allow_disabled and not self.enabled:
            return None
        if not self.api_key:
            self.last_error = "VirusTotal API key is not configured"
            return None

        timeout = int(self.cfg.get("cloud.timeout_seconds", 15))
        self._throttle()
        try:
            with self._http_lock:
                response = self._session.get(
                    f"{API_BASE}/files/{sha256}",
                    headers=self._headers(),
                    timeout=timeout,
                )
        except requests.RequestException as exc:
            self.last_error = f"Network error: {exc}"
            LOGGER.warning("VirusTotal lookup failed: %s", exc)
            return None

        if response.status_code == 404:
            report = {
                "status": "not_found", "positives": 0, "total": 0,
                "threat_name": "", "permalink": f"https://www.virustotal.com/gui/file/{sha256}",
                "cached": False, "checked_at": time.time(),
            }
            self.db.cache_vt_result(sha256, "not_found")
            return report
        if response.status_code == 401:
            self.last_error = "VirusTotal rejected the API key (401)"
            return None
        if response.status_code == 429:
            with self._lock:
                self._blocked_until = time.monotonic() + 60
            self.last_error = "VirusTotal rate limit reached, retry in a minute"
            return None
        if response.status_code >= 400:
            self.last_error = f"VirusTotal HTTP {response.status_code}"
            return None

        try:
            payload = response.json()
        except ValueError:
            self.last_error = "Invalid JSON from VirusTotal"
            return None

        attributes = (payload.get("data") or {}).get("attributes") or {}
        stats = attributes.get("last_analysis_stats") or {}
        positives = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        total = sum(int(value or 0) for value in stats.values()) or 0
        threat_name = ""
        results = attributes.get("last_analysis_results") or {}
        for result in results.values():
            if result.get("category") in ("malicious", "suspicious") and result.get("result"):
                threat_name = str(result["result"])
                break
        permalink = f"https://www.virustotal.com/gui/file/{sha256}"
        report = {
            "status": "found",
            "positives": positives,
            "total": total,
            "threat_name": threat_name,
            "permalink": permalink,
            "cached": False,
            "checked_at": time.time(),
            "reputation": attributes.get("reputation"),
            "names": attributes.get("names", [])[:5],
        }
        self.db.cache_vt_result(sha256, "found", positives, total, threat_name,
                                permalink, raw={"stats": stats})
        return report

    def upload_file(self, path: str, expected_sha256: str = "") -> Optional[Dict[str, Any]]:
        """Upload a suspicious file for analysis (explicit opt-in only).

        ``expected_sha256`` guards against the file being swapped between the
        local verdict and the upload, so only the analysed bytes leave the host.
        """
        if not self.enabled:
            return None
        file_path = Path(path)
        try:
            size = file_path.stat().st_size
        except OSError as exc:
            self.last_error = str(exc)
            return None
        if size > 32 * 1024 * 1024:
            self.last_error = "File exceeds VirusTotal's 32 MB upload limit"
            return None
        timeout = int(self.cfg.get("cloud.timeout_seconds", 15))
        self._throttle()
        try:
            with file_path.open("rb") as handle:
                if expected_sha256:
                    hasher = hashlib.sha256()
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        hasher.update(chunk)
                    if hasher.hexdigest() != expected_sha256.strip().lower():
                        self.last_error = "File changed before upload; upload cancelled"
                        return None
                    handle.seek(0)
                with self._http_lock:
                    response = self._session.post(
                        f"{API_BASE}/files",
                        headers=self._headers(),
                        files={"file": (file_path.name, handle)},
                        timeout=max(timeout, 60),
                    )
        except (OSError, requests.RequestException) as exc:
            self.last_error = f"Upload failed: {exc}"
            return None
        if response.status_code not in (200, 201):
            self.last_error = f"VirusTotal upload HTTP {response.status_code}"
            return None
        try:
            analysis_id = response.json()["data"]["id"]
        except (ValueError, KeyError):
            self.last_error = "Unexpected upload response"
            return None
        return self._poll_analysis(analysis_id, timeout=timeout)

    def _poll_analysis(self, analysis_id: str, timeout: int = 15,
                       attempts: int = 6) -> Optional[Dict[str, Any]]:
        for attempt in range(attempts):
            time.sleep(min(5 * (attempt + 1), 15))
            try:
                with self._http_lock:
                    response = self._session.get(
                        f"{API_BASE}/analyses/{analysis_id}",
                        headers=self._headers(), timeout=timeout)
            except requests.RequestException as exc:
                self.last_error = f"Polling failed: {exc}"
                return None
            if response.status_code != 200:
                self.last_error = f"Analysis poll HTTP {response.status_code}"
                return None
            try:
                data = response.json().get("data", {})
            except ValueError:
                return None
            attributes = data.get("attributes") or {}
            if attributes.get("status") == "completed":
                stats = attributes.get("stats") or {}
                positives = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
                total = sum(int(value or 0) for value in stats.values()) or 0
                return {"status": "completed", "positives": positives, "total": total,
                        "analysis_id": analysis_id, "cached": False}
        self.last_error = "Analysis is still queued at VirusTotal"
        return {"status": "queued", "analysis_id": analysis_id}

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------
    def test_connection(self) -> Dict[str, Any]:
        if not self.api_key:
            return {"ok": False, "message": "No API key configured"}
        report = self.lookup_hash(
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            force=True, allow_disabled=True,
        )
        if report is None:
            return {"ok": False, "message": self.last_error or "Lookup failed"}
        if report.get("status") == "found":
            return {"ok": True,
                    "message": f"Connected. {report.get('positives', 0)} engines flagged "
                               f"the EICAR test file."}
        return {"ok": True, "message": "Connected to VirusTotal API"}
