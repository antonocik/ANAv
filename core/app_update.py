"""Application update checks and verified installer downloads.

The signature updater refreshes detection data. This module handles the
application itself: it reads the public GitHub release feed, compares versions,
and downloads the Windows installer only after its SHA-256 checksum matches the
release's ``SHA256SUMS.txt`` asset.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlparse

import config

LOGGER = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"
DEFAULT_REPOSITORY = "antonocik/ANAv"
MAX_INSTALLER_BYTES = 300 * 1024 * 1024
INSTALLER_RE = re.compile(r"^AnAV-Setup-.*\.exe$", re.IGNORECASE)
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def version_key(value: Any) -> Tuple[int, ...]:
    """Return a comparable tuple from a release tag such as ``v1.0.4``."""
    text = str(value or "").strip().lstrip("vV")
    match = re.search(r"\d+(?:\.\d+){0,3}", text)
    if not match:
        return ()
    return tuple(int(part) for part in match.group(0).split("."))


def _safe_filename(value: str) -> str:
    name = Path(str(value or "")).name
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    if not name.lower().endswith(".exe"):
        name = "AnAV-Setup.exe"
    return name


def _trusted_download_url(url: str) -> bool:
    parsed = urlparse(str(url or ""))
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    return host == "github.com" or host.endswith(".githubusercontent.com")


class AppUpdater:
    """Check GitHub releases and download a checksum-verified installer."""

    def __init__(self, cfg=None):
        self.cfg = cfg or config.CONFIG
        repository = str(self.cfg.get("update.repository", DEFAULT_REPOSITORY)).strip()
        self.repository = repository if REPOSITORY_RE.fullmatch(repository) else DEFAULT_REPOSITORY
        try:
            self.timeout = max(5, int(self.cfg.get("update.timeout_seconds", 15)))
        except (TypeError, ValueError):
            self.timeout = 15
        self.allow_prerelease = bool(self.cfg.get("update.allow_prerelease", False))
        self.current_version = config.APP_VERSION

    def _headers(self) -> Dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "User-Agent": f"AnAV/{self.current_version}",
        }

    def _get_json(self, url: str) -> Any:
        import requests

        response = requests.get(url, timeout=self.timeout, headers=self._headers())
        response.raise_for_status()
        return response.json()

    @staticmethod
    def _release_assets(release: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]],
                                                           Optional[Dict[str, Any]]]:
        installer: Optional[Dict[str, Any]] = None
        checksums: Optional[Dict[str, Any]] = None
        for asset in release.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name", ""))
            if installer is None and INSTALLER_RE.fullmatch(name):
                installer = asset
            elif checksums is None and name.lower() == "sha256sums.txt":
                checksums = asset
        return installer, checksums

    def _select_release(self, releases: List[Dict[str, Any]]) -> Tuple[
            Optional[Dict[str, Any]], Optional[Dict[str, Any]],
            Optional[Dict[str, Any]]]:
        candidates: List[Dict[str, Any]] = []
        for release in releases:
            if not isinstance(release, dict) or release.get("draft"):
                continue
            if release.get("prerelease") and not self.allow_prerelease:
                continue
            candidates.append(release)

        # Prefer the newest release that actually ships a Windows installer.
        # An Android-only release must not make the desktop build look stale.
        for release in candidates:
            installer, checksums = self._release_assets(release)
            if installer is not None:
                return release, installer, checksums
        if candidates:
            return candidates[0], None, None
        return None, None, None

    def check(self) -> Dict[str, Any]:
        """Return the latest release information without downloading anything."""
        url = f"{GITHUB_API}/repos/{self.repository}/releases?per_page=20"
        try:
            releases = self._get_json(url)
            if not isinstance(releases, list):
                raise ValueError("GitHub returned an unexpected release feed")
            release, installer, checksums = self._select_release(releases)
            if release is None:
                raise ValueError("No published release was found")
            latest = str(release.get("tag_name") or release.get("name") or "").strip()
            latest_key = version_key(latest)
            current_key = version_key(self.current_version)
            if not latest_key:
                raise ValueError("The latest release tag has no version number")
            available = latest_key > current_key
            installer_url = str((installer or {}).get("browser_download_url") or "")
            checksums_url = str((checksums or {}).get("browser_download_url") or "")
            digest = str((installer or {}).get("digest") or "")
            installer_sha256 = digest[7:] if digest.lower().startswith("sha256:") else ""
            return {
                "ok": True,
                "current": self.current_version,
                "latest": latest,
                "available": available,
                "release_url": str(release.get("html_url") or
                                   f"https://github.com/{self.repository}/releases"),
                "installer_name": str((installer or {}).get("name") or ""),
                "installer_url": installer_url,
                "installer_size": int((installer or {}).get("size") or 0),
                "installer_sha256": installer_sha256 if SHA256_RE.fullmatch(
                    installer_sha256) else "",
                "checksums_url": checksums_url,
                "published_at": str(release.get("published_at") or ""),
                "prerelease": bool(release.get("prerelease")),
                "notes": str(release.get("body") or "")[:8000],
                "message": (f"An AV {latest} is available" if available else
                            f"An AV {self.current_version} is up to date"),
            }
        except Exception as exc:
            LOGGER.warning("Application update check failed: %s", exc)
            return {
                "ok": False,
                "current": self.current_version,
                "available": False,
                "message": f"Update check failed: {exc}",
            }

    def _expected_sha256(self, info: Dict[str, Any], filename: str) -> str:
        digest = str(info.get("installer_sha256") or "").strip()
        if SHA256_RE.fullmatch(digest):
            return digest.lower()

        checksums_url = str(info.get("checksums_url") or "").strip()
        if not checksums_url:
            raise ValueError("The release does not publish a SHA-256 checksum")
        if not _trusted_download_url(checksums_url):
            raise ValueError("The checksum URL is not a trusted GitHub HTTPS URL")

        import requests

        response = requests.get(checksums_url, timeout=self.timeout,
                                headers=self._headers())
        response.raise_for_status()
        if not _trusted_download_url(response.url):
            raise ValueError("The checksum download redirected to an untrusted host")
        for line in response.text.splitlines():
            parts = line.strip().split()
            if len(parts) < 2:
                continue
            candidate = parts[-1].lstrip("*")
            if candidate == filename and SHA256_RE.fullmatch(parts[0]):
                return parts[0].lower()
        raise ValueError(f"SHA256SUMS.txt does not list {filename}")

    def download_installer(self, info: Dict[str, Any],
                           progress: Optional[Callable[[int, int, int], None]] = None
                           ) -> Dict[str, Any]:
        """Download and verify the installer described by :meth:`check`."""
        url = str(info.get("installer_url") or "").strip()
        if not url:
            return {"ok": False, "message": "This release has no Windows installer asset"}
        if not _trusted_download_url(url):
            return {"ok": False, "message": "The installer URL is not a trusted GitHub HTTPS URL"}

        original_name = str(info.get("installer_name") or "").strip()
        if not original_name:
            original_name = Path(unquote(urlparse(url).path)).name or "AnAV-Setup.exe"
        filename = _safe_filename(original_name)

        target_dir = config.USER_DATA_DIR / "updates"
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / filename
        temporary = target.with_name(target.name + ".part")

        import requests

        written = 0
        hasher = hashlib.sha256()
        try:
            with requests.get(url, timeout=self.timeout, stream=True,
                              headers=self._headers()) as response:
                response.raise_for_status()
                if not _trusted_download_url(response.url):
                    raise ValueError("The installer download redirected to an untrusted host")
                total = int(response.headers.get("Content-Length") or 0)
                if total > MAX_INSTALLER_BYTES:
                    raise ValueError("The installer exceeds the download size limit")
                with temporary.open("wb") as handle:
                    for chunk in response.iter_content(chunk_size=256 * 1024):
                        if not chunk:
                            continue
                        written += len(chunk)
                        if written > MAX_INSTALLER_BYTES:
                            raise ValueError("The installer exceeds the download size limit")
                        handle.write(chunk)
                        hasher.update(chunk)
                        if progress is not None:
                            try:
                                progress(written, total, written * 100 // total
                                         if total else 0)
                            except Exception:
                                LOGGER.debug("Installer progress callback failed",
                                             exc_info=True)

            digest = hasher.hexdigest()
            expected = self._expected_sha256(info, original_name)
            if digest.lower() != expected:
                raise ValueError("Installer SHA-256 checksum does not match the release")
            os.replace(temporary, target)
            return {
                "ok": True,
                "path": str(target),
                "filename": original_name,
                "sha256": digest,
                "size": written,
                "message": f"Downloaded and verified {filename}",
            }
        except Exception as exc:
            LOGGER.warning("Installer download failed: %s", exc)
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            return {"ok": False, "message": f"Installer download failed: {exc}"}

    def launch_installer(self, path: str, expected_sha256: str = "") -> Tuple[bool, str]:
        """Launch a previously downloaded installer on Windows."""
        if not config.IS_WINDOWS:
            return False, "Automatic installation is available on Windows only."
        candidate = Path(path)
        if not candidate.is_file():
            return False, "The downloaded installer was not found."
        if expected_sha256:
            hasher = hashlib.sha256()
            try:
                with candidate.open("rb") as handle:
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        hasher.update(chunk)
            except OSError as exc:
                return False, f"Could not verify the installer: {exc}"
            if hasher.hexdigest().lower() != expected_sha256.lower():
                return False, "The installer changed after download; refusing to launch it."
        try:
            os.startfile(str(candidate))  # type: ignore[attr-defined]
            return True, "Installer launched. Follow the setup wizard."
        except OSError as exc:
            return False, f"Could not launch the installer: {exc}"

    def release_page(self, info: Optional[Dict[str, Any]] = None) -> str:
        if info and info.get("release_url"):
            return str(info["release_url"])
        return f"https://github.com/{self.repository}/releases/latest"
