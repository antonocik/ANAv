"""Multi-layer file detection engine.

Layers, in order of execution:

1. Whitelist (hash or absolute path)
2. SHA-256 / MD5 signature match against the local SQLite database
3. YARA rule matching
4. Static heuristics: double extensions, extension/content mismatch,
   entropy, PE header/import analysis, script patterns, LNK and autorun
   inspection, hidden executables in user-writable locations
5. Optional VirusTotal hash reputation lookup (only for non-clean results)

The engine never executes scanned content.
"""

from __future__ import annotations

import fnmatch
import hashlib
import logging
import math
import os
import re
import stat
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import config

LOGGER = logging.getLogger(__name__)

try:  # optional dependency
    import pefile  # type: ignore
except Exception:  # pragma: no cover - depends on environment
    pefile = None

try:  # optional dependency
    import yara  # type: ignore
except Exception:  # pragma: no cover - depends on environment
    yara = None


VERDICT_CLEAN = "clean"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_MALICIOUS = "malicious"

MAGIC_SIGNATURES = {
    b"MZ": "pe",
    b"\x7fELF": "elf",
    b"PK\x03\x04": "zip",
    b"%PDF": "pdf",
    b"{\\rtf": "rtf",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": "ole",
    b"Rar!": "rar",
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"\x1f\x8b": "gzip",
}

SCRIPT_EXTENSIONS = {".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
                     ".hta", ".bat", ".cmd", ".sh", ".py", ".reg", ".inf"}


@dataclass
class DetectionResult:
    path: str
    verdict: str = VERDICT_CLEAN
    score: int = 0
    sha256: str = ""
    md5: str = ""
    sha1: str = ""
    size: int = 0
    reasons: List[str] = field(default_factory=list)
    threat_name: str = ""
    engine: str = ""
    error: Optional[str] = None
    is_pe: bool = False
    yara_matches: List[str] = field(default_factory=list)
    vt: Optional[Dict[str, Any]] = None
    duration: float = 0.0

    @property
    def is_threat(self) -> bool:
        return self.verdict in (VERDICT_SUSPICIOUS, VERDICT_MALICIOUS)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "verdict": self.verdict,
            "score": self.score,
            "sha256": self.sha256,
            "md5": self.md5,
            "sha1": self.sha1,
            "size": self.size,
            "reasons": list(self.reasons),
            "threat_name": self.threat_name,
            "engine": self.engine,
            "error": self.error,
            "is_pe": self.is_pe,
            "yara_matches": list(self.yara_matches),
            "vt": self.vt,
            "duration": round(self.duration, 3),
        }


class Detector:
    """Stateless-per-file detection engine, safe to share between threads."""

    def __init__(self, db, cfg=None, cloud=None):
        self.db = db
        self.cfg = cfg or config.CONFIG
        self.cloud = cloud
        self._yara_lock = threading.Lock()
        self._yara_rules = None
        self._yara_path: Optional[str] = None
        self._yara_error: Optional[str] = None
        self._script_patterns = [
            (re.compile(pattern, re.IGNORECASE), label)
            for pattern, label in config.SUSPICIOUS_SCRIPT_PATTERNS
        ]
        self._exclusions = self._load_exclusions()

    # ------------------------------------------------------------------
    # Configuration helpers
    # ------------------------------------------------------------------
    def _load_exclusions(self) -> List[str]:
        configured = self.cfg.get("scan.exclusions", []) or []
        if isinstance(configured, str):
            configured = [configured]
        exclusions = [str(item) for item in configured if str(item).strip()]
        for internal in (config.USER_DATA_DIR, config.QUARANTINE_DIR):
            exclusions.append(str(internal))
        return exclusions

    def reload_config(self) -> None:
        self._exclusions = self._load_exclusions()

    def is_excluded(self, path: str) -> bool:
        normalised = os.path.normcase(os.path.abspath(path))
        try:
            user_data = os.path.normcase(os.path.abspath(str(config.USER_DATA_DIR)))
            if normalised == user_data or normalised.startswith(user_data + os.sep):
                return True
        except (OSError, ValueError):
            pass
        for pattern in self._exclusions:
            try:
                candidate = os.path.normcase(os.path.abspath(os.path.expanduser(pattern)))
            except (OSError, ValueError):
                continue
            if normalised == candidate or normalised.startswith(candidate + os.sep):
                return True
            if any(ch in pattern for ch in "*?[") and fnmatch.fnmatch(normalised, candidate):
                return True
        return False

    def _thresholds(self) -> Tuple[int, int]:
        suspicious = int(self.cfg.get("scan.suspicious_score", config.SUSPICIOUS_SCORE))
        malicious = int(self.cfg.get("scan.malicious_score", config.MALICIOUS_SCORE))
        return suspicious, max(suspicious + 1, malicious)

    # ------------------------------------------------------------------
    # Hashing
    # ------------------------------------------------------------------
    @staticmethod
    def hash_file_extended(path: str,
                           chunk_size: int = config.HASH_CHUNK_SIZE
                           ) -> Tuple[str, str, str, int]:
        sha256 = hashlib.sha256()
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        size = 0
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                sha256.update(chunk)
                md5.update(chunk)
                sha1.update(chunk)
                size += len(chunk)
        return sha256.hexdigest(), md5.hexdigest(), sha1.hexdigest(), size

    @staticmethod
    def hash_file(path: str, chunk_size: int = config.HASH_CHUNK_SIZE) -> Tuple[str, str, int]:
        sha256, md5, _sha1, size = Detector.hash_file_extended(path, chunk_size)
        return sha256, md5, size

    @staticmethod
    def hash_bytes(data: bytes) -> Tuple[str, str]:
        return hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()

    # ------------------------------------------------------------------
    # YARA
    # ------------------------------------------------------------------
    def _rules_file(self) -> Path:
        user_rules = config.YARA_RULES_FILE
        try:
            if 0 < user_rules.stat().st_size <= 5 * 1024 * 1024:
                return user_rules
        except OSError:
            pass
        return config.DEFAULT_YARA_RULES

    def load_yara(self, force: bool = False) -> Optional[Any]:
        if yara is None:
            self._yara_error = "yara-python is not installed"
            return None
        rules_path = self._rules_file()
        with self._yara_lock:
            if (not force and self._yara_rules is not None
                    and self._yara_path == str(rules_path)):
                return self._yara_rules
            if (not force and self._yara_rules is None and self._yara_error
                    and self._yara_path == str(rules_path)):
                return None
            try:
                self._yara_rules = yara.compile(filepath=str(rules_path))
                self._yara_path = str(rules_path)
                self._yara_error = None
            except Exception as exc:  # yara.YaraSyntaxError and IO errors
                LOGGER.error("Failed to compile YARA rules %s: %s", rules_path, exc)
                self._yara_error = str(exc)
                self._yara_path = str(rules_path)
                self._yara_rules = None
                if rules_path != config.DEFAULT_YARA_RULES:
                    try:
                        self._yara_rules = yara.compile(
                            filepath=str(config.DEFAULT_YARA_RULES))
                        self._yara_path = str(rules_path)
                        self._yara_error = (f"User rules rejected; using bundled rules: "
                                            f"{exc}")
                        LOGGER.warning("Falling back to bundled YARA rules")
                    except Exception as fallback_exc:
                        LOGGER.error("Bundled YARA rules also failed: %s", fallback_exc)
            return self._yara_rules

    @property
    def yara_status(self) -> Dict[str, Any]:
        return {
            "available": yara is not None,
            "loaded": self._yara_rules is not None,
            "path": self._yara_path,
            "error": self._yara_error,
        }

    def _yara_scan(self, path: str, size: int) -> List[Dict[str, Any]]:
        rules = self.load_yara()
        if rules is None:
            return []
        # YARA on multi-hundred-megabyte files is expensive and rarely useful.
        if size > 64 * 1024 * 1024:
            return []
        try:
            matches = rules.match(path, timeout=20)
        except Exception as exc:
            LOGGER.debug("YARA scan failed for %s: %s", path, exc)
            return []
        results = []
        for match in matches:
            meta = dict(getattr(match, "meta", {}) or {})
            results.append({
                "rule": getattr(match, "rule", "unknown"),
                "severity": str(meta.get("severity", "suspicious")).lower(),
                "description": meta.get("description", ""),
            })
        return results

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def scan_file(self, path: str, scan_id: str = "", deep: Optional[bool] = None,
                  allow_cloud: bool = True) -> DetectionResult:
        started = time.time()
        result = DetectionResult(path=str(path))
        try:
            file_path = Path(path)
            if not file_path.is_file():
                result.error = "not a regular file"
                result.duration = time.time() - started
                return result
            result.size = file_path.stat().st_size
            deep = self.cfg.get("scan.deep_scan", True) if deep is None else deep

            if self.is_excluded(str(file_path)):
                result.reasons.append("Path excluded by user configuration")
                result.engine = "excluded"
                result.duration = time.time() - started
                return result

            if file_path.name.startswith(config.CANARY_PREFIX):
                result.reasons.append("Antivirus canary file, excluded from scanning")
                result.engine = "canary"
                result.duration = time.time() - started
                return result

            max_mb = int(self.cfg.get("scan.max_file_size_mb", config.MAX_FILE_SIZE_MB))
            if result.size > max_mb * 1024 * 1024:
                result.reasons.append(f"File larger than {max_mb} MB, skipped")
                result.engine = "size-limit"
                result.duration = time.time() - started
                return result

            try:
                (result.sha256, result.md5, result.sha1,
                 size_on_disk) = self.hash_file_extended(str(file_path))
                result.size = size_on_disk
            except (OSError, PermissionError) as exc:
                result.error = f"cannot read file: {exc}"
                result.duration = time.time() - started
                return result

            if self.db.is_whitelisted(result.sha256, str(file_path)):
                result.reasons.append("Whitelisted by user")
                result.engine = "whitelist"
                result.duration = time.time() - started
                return result

            signature = (self.db.lookup_signature(result.sha256)
                         or self.db.lookup_signature(result.md5)
                         or self.db.lookup_signature(result.sha1))
            if signature:
                result.verdict = VERDICT_MALICIOUS
                result.score = 100
                result.threat_name = str(signature.get("name", "Known malware"))
                result.reasons.append(
                    f"Signature match: {result.threat_name} "
                    f"({signature.get('severity', 'malicious')})")
                result.engine = "signature"
                result.duration = time.time() - started
                return result

            if deep:
                self._yara_layer(str(file_path), result)
                self._heuristic_layer(str(file_path), result)

            suspicious_score, malicious_score = self._thresholds()
            if result.score >= malicious_score:
                result.verdict = VERDICT_MALICIOUS
            elif result.score >= suspicious_score:
                result.verdict = VERDICT_SUSPICIOUS
            else:
                result.verdict = VERDICT_CLEAN

            if not result.threat_name and result.verdict != VERDICT_CLEAN:
                result.threat_name = self._guess_threat_name(result)
            if result.verdict == VERDICT_MALICIOUS and not result.engine:
                result.engine = "heuristic"

            if (allow_cloud and result.verdict != VERDICT_CLEAN
                    and result.verdict != VERDICT_MALICIOUS):
                self._cloud_layer(result)
                if result.vt and result.vt.get("positives", 0) >= 3:
                    result.verdict = VERDICT_MALICIOUS
                    result.score = max(result.score, 90)
                    result.threat_name = (result.vt.get("threat_name")
                                          or "VirusTotal: multiple engines")
                    result.engine = (result.engine + "+cloud").strip("+")

        except (OSError, PermissionError) as exc:
            result.error = str(exc)
        except Exception as exc:  # defensive: one bad file must not kill a scan
            LOGGER.exception("Unexpected detection error for %s", path)
            result.error = f"detector error: {exc}"

        result.duration = time.time() - started
        return result

    # ------------------------------------------------------------------
    # Detection layers
    # ------------------------------------------------------------------
    def _yara_layer(self, path: str, result: DetectionResult) -> None:
        matches = self._yara_scan(path, result.size)
        if not matches:
            return
        for match in matches:
            label = match["rule"]
            severity = match["severity"]
            result.yara_matches.append(label)
            if severity in ("test", "malicious"):
                result.score += 100
                result.reasons.append(f"YARA rule matched: {label}")
                if not result.threat_name:
                    result.threat_name = f"YARA.{label}"
            elif severity == "suspicious":
                result.score += 45
                result.reasons.append(f"YARA heuristic matched: {label}")
                if not result.threat_name:
                    result.threat_name = f"Heuristic.{label}"
        if result.yara_matches and not result.engine:
            result.engine = "yara"

    def _heuristic_layer(self, path: str, result: DetectionResult) -> None:
        file_path = Path(path)
        name = file_path.name
        ext = file_path.suffix.lower()
        name_lower = name.lower()

        def add(points: int, reason: str) -> None:
            result.score += points
            result.reasons.append(f"{reason} (+{points})")

        # --- Name based tricks -----------------------------------------
        parts = name_lower.split(".")
        if len(parts) > 2 and f".{parts[-1]}" in config.DOUBLE_EXTENSION_EXECUTABLES:
            if f".{parts[-2]}" in config.DOCUMENT_EXTENSIONS:
                add(40, f"Double extension disguising executable: {name}")
                result.threat_name = result.threat_name or "Heuristic.DoubleExtension"
        if re.search(r"\s\.\w{3,4}$", name) and ext in config.DOUBLE_EXTENSION_EXECUTABLES:
            add(20, "Trailing space before extension (trick to hide real extension)")
        if "\u202e" in name:
            add(45, "Right-to-left override character in filename")
            result.threat_name = result.threat_name or "Heuristic.RTLObfuscation"
        for note in config.RANSOM_NOTE_NAMES:
            if note in name_lower:
                add(55, f"Ransomware note filename pattern: {name}")
                result.threat_name = result.threat_name or "Heuristic.RansomNote"
                break
        if re.fullmatch(r"[a-z0-9]{12,}\.(exe|dll|scr|tmp|bat|ps1|js)", name_lower):
            add(15, "Random-looking executable filename")
        if name_lower == "autorun.inf":
            add(35, "autorun.inf on a scanned path (USB worm vector)")
            result.threat_name = result.threat_name or "Heuristic.Autorun"

        # --- Location based --------------------------------------------
        lower_path = str(file_path).lower()
        temp_markers = ("\\temp\\", "/temp/", "/tmp/", "\\tmp\\", "/var/tmp/",
                        "\\appdata\\local\\temp", "/dev/shm/", "/private/tmp/",
                        "/var/folders/")
        startup_markers = ("\\start menu\\programs\\startup", "/.config/autostart",
                           "/library/launchagents", "\\startup\\")
        if ext in config.DOUBLE_EXTENSION_EXECUTABLES:
            if any(marker in lower_path for marker in startup_markers):
                add(30, "Executable placed in a startup/autorun folder")
                result.threat_name = result.threat_name or "Heuristic.StartupPersistence"
            if any(marker in lower_path for marker in temp_markers):
                add(12, "Executable running from a temporary folder")

        # --- Hidden attribute ------------------------------------------
        try:
            attributes = getattr(os.stat(str(file_path)), "st_file_attributes", 0)
            if attributes & getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2):
                if ext in config.DOUBLE_EXTENSION_EXECUTABLES:
                    add(15, "Hidden executable file")
        except OSError:
            pass

        # --- Content based ---------------------------------------------
        head = self._read_head(str(file_path), 4 * 1024 * 1024)
        magic = self._magic_type(head)
        if magic == "pe":
            result.is_pe = True
        self._check_extension_mismatch(ext, magic, head, add)
        self._check_entropy(head, add)
        if magic == "pe" and pefile is not None:
            self._analyse_pe(str(file_path), add, result)
        if ext in SCRIPT_EXTENSIONS or magic in ("unknown", "pe") and ext not in config.DOUBLE_EXTENSION_EXECUTABLES:
            self._check_script_patterns(head, add)
        if ext == ".lnk":
            self._check_lnk(head, add)
        if ext == ".inf":
            self._check_autorun(head, add)

    def _read_head(self, path: str, limit: int) -> bytes:
        try:
            with open(path, "rb") as handle:
                return handle.read(limit)
        except (OSError, PermissionError):
            return b""

    @staticmethod
    def _magic_type(head: bytes) -> str:
        for signature, name in MAGIC_SIGNATURES.items():
            if head.startswith(signature):
                return name
        if not head:
            return "empty"
        return "unknown"

    def _check_extension_mismatch(self, ext: str, magic: str, head: bytes,
                                  add) -> None:
        executable_magic = magic in ("pe", "elf")
        if ext in config.DOCUMENT_EXTENSIONS and executable_magic:
            add(45, f"Executable content hidden inside a '{ext}' file")
            return
        if ext in (".txt", ".log", ".csv", ".md", ".xml", ".jpg", ".png") and executable_magic:
            add(40, f"Binary executable content with '{ext}' extension")
            return
        if ext == ".pdf" and head and magic != "pdf" and magic != "empty":
            add(20, "File claims to be PDF but has a different header")
        if ext in (".exe", ".dll", ".sys") and magic not in ("pe", "empty"):
            add(35, f"Executable extension '{ext}' but content is not a PE file")
        if ext in (".doc", ".xls", ".ppt") and magic == "zip":
            add(10, "Legacy Office extension with ZIP container (possible mismatch)")

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        length = len(data)
        return -sum((count / length) * math.log2(count / length)
                    for count in counts.values())

    def _check_entropy(self, head: bytes, add) -> None:
        if len(head) < 4096:
            return
        sample = head[: 1024 * 1024]
        entropy = self._entropy(sample)
        if entropy >= 7.6:
            add(25, f"Very high entropy ({entropy:.2f}/8.0), likely packed or encrypted")
        elif entropy >= config.HIGH_ENTROPY_THRESHOLD:
            add(12, f"High entropy ({entropy:.2f}/8.0), possibly packed")

    def _analyse_pe(self, path: str, add, result: DetectionResult) -> None:
        try:
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
            ])
        except Exception:
            add(20, "Malformed or corrupted PE header")
            return

        try:
            imports = set()
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                for imp in entry.imports:
                    if imp.name:
                        imports.add(imp.name.decode("latin-1", "ignore").lower())
            dangerous = imports & config.SUSPICIOUS_PE_IMPORTS
            if len(dangerous) >= 6:
                add(45, "Many dangerous API imports: " + ", ".join(sorted(dangerous)[:8]))
            elif len(dangerous) >= 3:
                add(30, "Suspicious API imports: " + ", ".join(sorted(dangerous)[:6]))
            elif dangerous:
                add(12, "Dangerous API import: " + ", ".join(sorted(dangerous)[:4]))

            injection = {"virtualallocex", "writeprocessmemory", "createremotethread"}
            if injection.issubset(imports):
                add(40, "Process injection API sequence detected")
                result.threat_name = result.threat_name or "Heuristic.ProcessInjection"

            sections = getattr(pe, "sections", []) or []
            for section in sections:
                try:
                    section_name = section.Name.rstrip(b"\x00")
                    if section_name in config.PACKER_SECTION_NAMES:
                        add(25, f"Packer section name: {section_name.decode('latin-1', 'ignore')}")
                    if (section.Characteristics & 0x20000000) and (section.Characteristics & 0x80000000):
                        add(25, "Section is both writable and executable (W+X)")
                    entropy = getattr(section, "get_entropy", lambda: 0.0)()
                    raw_size = getattr(section, "SizeOfRawData", 0)
                    if raw_size > 4096 and entropy > 7.3:
                        add(15, f"High entropy section {section_name.decode('latin-1', 'ignore')} "
                                f"({entropy:.2f})")
                except Exception:
                    continue

            entrypoint = getattr(pe, "OPTIONAL_HEADER", None)
            if sections and entrypoint is not None:
                ep = int(getattr(entrypoint, "AddressOfEntryPoint", 0))
                last = sections[-1]
                start = int(getattr(last, "VirtualAddress", 0))
                end = start + max(int(getattr(last, "Misc_VirtualSize", 0)), 1)
                if start <= ep < end and len(sections) > 1:
                    add(18, "Entry point located in the last section (packed binary)")

            if len(imports) <= 3 and result.size > 100 * 1024:
                add(15, "Very few imports for its size (packed or obfuscated)")
            if not imports and result.size > 50 * 1024:
                add(10, "No import table present")

            directories = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", None) or []
            if len(directories) > 4 and int(getattr(directories[4], "Size", 0) or 0):
                result.reasons.append("Digitally signed PE binary")
                result.score = max(0, result.score - 10)
        except Exception as exc:
            LOGGER.debug("PE analysis failed for %s: %s", path, exc)
        finally:
            try:
                pe.close()
            except Exception:
                pass

    def _check_script_patterns(self, head: bytes, add) -> None:
        if not head:
            return
        text = head.decode("latin-1", "ignore")
        hits = []
        for regex, label in self._script_patterns:
            if regex.search(text):
                hits.append(label)
        if hits:
            points = min(60, 20 * len(hits))
            add(points, "Suspicious script behaviour: " + ", ".join(hits[:4]))

    def _check_lnk(self, head: bytes, add) -> None:
        if not head:
            return
        text = head.decode("latin-1", "ignore").lower()
        indicators = ("powershell", "cmd.exe", "wscript", "cscript", "mshta",
                      "rundll32", "http://", "https://", "\\temp\\", "%temp%")
        found = [item for item in indicators if item in text]
        if len(found) >= 2:
            add(35, "Shortcut launches a command interpreter or downloads content")
        if "-windowstyle hidden" in text or "-encodedcommand" in text:
            add(30, "Shortcut uses hidden PowerShell execution")

    def _check_autorun(self, head: bytes, add) -> None:
        if not head:
            return
        text = head.decode("latin-1", "ignore").lower()
        if "shellexecute" in text or "open=" in text:
            add(40, "autorun.inf contains an auto-executed command")
            if any(tool in text for tool in ("powershell", "cmd.exe", "wscript", "mshta")):
                add(20, "autorun.inf launches a script interpreter")

    @staticmethod
    def _guess_threat_name(result: DetectionResult) -> str:
        joined = " ".join(result.reasons).lower()
        if "ransom" in joined:
            return "Heuristic.Ransomware"
        if "injection" in joined:
            return "Heuristic.ProcessInjection"
        if "yara" in joined:
            return "Heuristic.YARA"
        if "packed" in joined or "entropy" in joined:
            return "Heuristic.Packed"
        if "double extension" in joined:
            return "Heuristic.DoubleExtension"
        if "shortcut" in joined:
            return "Heuristic.MaliciousShortcut"
        return "Heuristic.Suspicious"

    # ------------------------------------------------------------------
    # Cloud layer
    # ------------------------------------------------------------------
    def _cloud_layer(self, result: DetectionResult) -> None:
        if self.cloud is None:
            return
        try:
            if not self.cloud.enabled:
                return
            report = self.cloud.lookup_hash(result.sha256)
            if not report:
                return
            if (report.get("status") == "not_found"
                    and self.cfg.get("cloud.vt_upload_unknown", False)
                    and result.verdict == VERDICT_SUSPICIOUS):
                upload = self.cloud.upload_file(result.path, result.sha256)
                if upload and int(upload.get("positives", 0)) > 0:
                    report = dict(report)
                    report.update({
                        "status": "found",
                        "positives": int(upload.get("positives", 0)),
                        "total": int(upload.get("total", 0)),
                        "threat_name": "VirusTotal (uploaded sample)",
                    })
            result.vt = report
            positives = int(report.get("positives", 0))
            if positives:
                result.reasons.append(
                    f"VirusTotal: {positives}/{report.get('total', 0)} engines flagged "
                    f"{report.get('threat_name') or 'this file'}")
            else:
                result.reasons.append("VirusTotal: no engines flagged this hash")
        except Exception as exc:
            LOGGER.debug("Cloud lookup failed for %s: %s", result.sha256, exc)
