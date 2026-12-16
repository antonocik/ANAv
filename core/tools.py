"""Security tools: multi-pass file shredder and junk cleaner.

Both tools refuse to operate on the application's own data directory and never
follow symlinks, which prevents accidentally destroying unrelated files.
"""

from __future__ import annotations

import logging
import os
import stat
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

import config

LOGGER = logging.getLogger(__name__)


class ShredError(Exception):
    pass


class FileShredder:
    """Overwrites file contents before deleting them."""

    def __init__(self, cfg=None):
        self.cfg = cfg or config.CONFIG

    @staticmethod
    def _patterns(passes: int):
        patterns = [None, b"\x00", b"\xff", None]
        for index in range(max(1, passes)):
            yield patterns[index % len(patterns)]

    def _overwrite(self, path: Path, passes: int, on_progress=None) -> None:
        size = path.stat().st_size
        try:
            with path.open("r+b", buffering=0) as handle:
                for index, pattern in enumerate(self._patterns(passes), start=1):
                    handle.seek(0)
                    remaining = size
                    while remaining > 0:
                        block = min(1024 * 1024, remaining)
                        data = os.urandom(block) if pattern is None else pattern * block
                        view = memoryview(data)
                        while view:
                            written = handle.write(view)
                            if not written:
                                raise ShredError("Short write while overwriting")
                            view = view[written:]
                        remaining -= block
                    handle.flush()
                    os.fsync(handle.fileno())
                    if on_progress:
                        on_progress(index, passes)
        except (OSError, PermissionError) as exc:
            raise ShredError(f"Cannot overwrite {path}: {exc}") from exc

    def shred_file(self, path: str, passes: Optional[int] = None,
                   on_progress: Optional[Callable[[int, int], None]] = None) -> Dict[str, Any]:
        target = Path(path)
        try:
            passes = int(passes if passes is not None
                         else self.cfg.get("scan.shred_passes",
                                           config.DEFAULT_SHRED_PASSES))
        except (TypeError, ValueError):
            passes = config.DEFAULT_SHRED_PASSES
        passes = max(1, min(10, passes))
        if not target.exists():
            return {"ok": False, "path": str(target), "message": "File does not exist"}
        if self._is_protected(target):
            return {"ok": False, "path": str(target),
                    "message": "Refusing to shred application or system files"}
        if target.is_symlink():
            target.unlink()
            return {"ok": True, "path": str(target), "message": "Symlink removed",
                    "passes": 0, "size": 0}
        if target.is_dir():
            return self.shred_directory(str(target), passes, on_progress)
        try:
            size = target.stat().st_size
            try:
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            self._overwrite(target, passes, on_progress)
            scrambled = target.with_name(f".{os.urandom(6).hex()}.shred")
            try:
                target.rename(scrambled)
            except OSError:
                scrambled = target
            with scrambled.open("r+b") as handle:
                handle.truncate(0)
            scrambled.unlink()
            return {"ok": True, "path": str(target), "message": "File shredded",
                    "passes": passes, "size": size}
        except (OSError, PermissionError, ShredError) as exc:
            return {"ok": False, "path": str(target), "message": str(exc)}

    def shred_directory(self, path: str, passes: Optional[int] = None,
                        on_progress: Optional[Callable[[int, int], None]] = None) -> Dict[str, Any]:
        root = Path(path)
        if self._is_protected(root):
            return {"ok": False, "path": str(root), "message": "Protected directory"}
        results = {"ok": True, "files": 0, "failed": 0, "bytes": 0, "errors": []}
        for item in sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
            if item.is_symlink() or item.is_file():
                outcome = self.shred_file(str(item), passes, on_progress)
                if outcome.get("ok"):
                    results["files"] += 1
                    results["bytes"] += int(outcome.get("size", 0))
                else:
                    results["failed"] += 1
                    results["errors"].append(outcome.get("message", ""))
            elif item.is_dir():
                try:
                    item.rmdir()
                except OSError:
                    pass
        try:
            root.rmdir()
        except OSError as exc:
            results["ok"] = results["failed"] == 0
            if results["failed"]:
                results["errors"].append(str(exc))
        results["path"] = str(root)
        results["message"] = (f"Shredded {results['files']} files, "
                              f"{results['failed']} failed")
        return results

    def _is_protected(self, path: Path) -> bool:
        try:
            resolved = path.resolve()
        except (OSError, RuntimeError):
            return True
        protected: list[Path] = [config.BASE_DIR.resolve(), config.USER_DATA_DIR.resolve()]
        if config.IS_WINDOWS:
            for variable in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)",
                             "ProgramData"):
                value = os.environ.get(variable)
                if value:
                    protected.append(Path(value))
        else:
            protected.extend(Path(item) for item in (
                "/etc", "/usr", "/bin", "/sbin", "/boot", "/lib", "/lib64",
                "/System", "/Library", "/var", "/opt", "/srv", "/run", "/root",
                "/dev", "/proc", "/sys"))
        for root in protected:
            if resolved == root or root in resolved.parents:
                return True
        return resolved == Path.home().resolve()


class SystemCleaner:
    """Removes temporary and cache files that malware commonly abuses."""

    def __init__(self, cfg=None):
        self.cfg = cfg or config.CONFIG

    def junk_targets(self) -> List[Dict[str, Any]]:
        home = Path.home()
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        targets: List[Dict[str, Any]] = [
            {"label": "System temp", "path": Path(tempfile.gettempdir()), "age_hours": 2},
        ]
        if config.IS_WINDOWS:
            windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
            targets.extend([
                {"label": "Windows temp", "path": windir / "Temp", "age_hours": 2},
                {"label": "User temp", "path": local / "Temp", "age_hours": 2},
                {"label": "Chrome cache", "path": local / "Google" / "Chrome" / "User Data" / "Default" / "Cache", "age_hours": 1},
                {"label": "Edge cache", "path": local / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache", "age_hours": 1},
                {"label": "Windows error reports", "path": local / "Microsoft" / "Windows" / "WER", "age_hours": 24},
                {"label": "Thumbnail cache", "path": local / "Microsoft" / "Windows" / "Explorer", "age_hours": 1},
                {"label": "Crash dumps", "path": local / "CrashDumps", "age_hours": 24},
                {"label": "Prefetch", "path": windir / "Prefetch", "age_hours": 24},
            ])
            profiles = local / "Mozilla" / "Firefox" / "Profiles"
            try:
                profile_dirs = [item for item in profiles.iterdir() if item.is_dir()]
            except OSError:
                profile_dirs = []
            for profile in profile_dirs:
                targets.append({
                    "label": f"Firefox cache ({profile.name})",
                    "path": profile / "cache2",
                    "age_hours": 1,
                })
        elif config.IS_LINUX:
            targets.extend([
                {"label": "Var temp", "path": Path("/var/tmp"), "age_hours": 24},
                {"label": "User cache", "path": home / ".cache", "age_hours": 24},
                {"label": "Thumbnails", "path": home / ".cache" / "thumbnails", "age_hours": 1},
                {"label": "Chrome cache", "path": home / ".cache" / "google-chrome", "age_hours": 1},
                {"label": "Firefox cache", "path": home / ".cache" / "mozilla" / "firefox", "age_hours": 1},
                {"label": "Trash", "path": home / ".local" / "share" / "Trash" / "files", "age_hours": 24},
            ])
        else:  # macOS
            targets.extend([
                {"label": "User cache", "path": home / "Library" / "Caches", "age_hours": 24},
                {"label": "User logs", "path": home / "Library" / "Logs", "age_hours": 24},
                {"label": "Temp", "path": Path("/tmp"), "age_hours": 24},
            ])
        unique, seen = [], set()
        for target in targets:
            target["path"] = str(target["path"])
            key = os.path.normcase(os.path.abspath(target["path"]))
            if key in seen:
                continue
            seen.add(key)
            unique.append(target)
        return unique

    def _collect(self, target: Dict[str, Any]) -> Dict[str, Any]:
        path = Path(target["path"])
        cutoff = time.time() - float(target.get("age_hours", 1)) * 3600
        files: List[Path] = []
        total = 0
        if not path.exists() or not path.is_dir():
            return {"label": target["label"], "path": str(path), "files": [],
                    "bytes": 0, "available": False}
        if self._is_protected(path):
            return {"label": target["label"], "path": str(path), "files": [],
                    "bytes": 0, "available": False}
        for root, _dirs, filenames in os.walk(path, followlinks=False):
            for filename in filenames:
                item = Path(root) / filename
                try:
                    if item.is_symlink():
                        continue
                    stat_result = item.stat()
                    if stat_result.st_mtime > cutoff:
                        continue
                    files.append(item)
                    total += stat_result.st_size
                except OSError:
                    continue
        return {"label": target["label"], "path": str(path), "files": files,
                "bytes": total, "available": True}

    def _is_protected(self, path: Path) -> bool:
        try:
            resolved = path.resolve()
        except (OSError, RuntimeError):
            return True
        try:
            if resolved.is_relative_to(Path(config.USER_DATA_DIR).resolve()):
                return True
        except (OSError, ValueError):
            pass
        return False

    def scan(self) -> Dict[str, Any]:
        items = []
        total_bytes = total_files = 0
        for target in self.junk_targets():
            collected = self._collect(target)
            items.append({
                "label": collected["label"],
                "path": collected["path"],
                "available": collected["available"],
                "files": len(collected["files"]),
                "bytes": collected["bytes"],
                "bytes_text": format_bytes(collected["bytes"]),
            })
            total_bytes += collected["bytes"]
            total_files += len(collected["files"])
        return {"items": items, "total_bytes": total_bytes,
                "total_bytes_text": format_bytes(total_bytes),
                "total_files": total_files,
                "scanned_at": time.time()}

    def clean(self, labels: Optional[Iterable[str]] = None,
              dry_run: bool = False) -> Dict[str, Any]:
        selected = set(labels) if labels else None
        report = {"removed": 0, "failed": 0, "bytes": 0, "errors": [],
                  "bytes_text": "", "dry_run": dry_run, "labels": []}
        for target in self.junk_targets():
            if selected is not None and target["label"] not in selected:
                continue
            collected = self._collect(target)
            if not collected["available"]:
                continue
            report["labels"].append(target["label"])
            for item in collected["files"]:
                if dry_run:
                    report["removed"] += 1
                    report["bytes"] += item.stat().st_size if item.exists() else 0
                    continue
                try:
                    size = item.stat().st_size
                    item.unlink()
                    report["removed"] += 1
                    report["bytes"] += size
                except (OSError, PermissionError) as exc:
                    report["failed"] += 1
                    if len(report["errors"]) < 20:
                        report["errors"].append(f"{item}: {exc}")
        report["bytes_text"] = format_bytes(report["bytes"])
        return report


def format_bytes(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{size:.1f} TB"
