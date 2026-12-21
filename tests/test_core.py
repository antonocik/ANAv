"""Functional tests for the core protection modules.

Run with: python -m pytest tests -q
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
import time
from typing import Dict
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import config
from config import ConfigManager
from core.app_update import AppUpdater, _safe_filename, _trusted_download_url, version_key
from core.clamav import ClamAVManager
from core.detector import DetectionResult, Detector
from core.network_monitor import NetworkMonitor
from core.persistence_guard import HostsShield, PersistenceGuard
from core.quarantine import QuarantineManager
from core.ransomware_shield import RansomwareShield
from core.scanner import ScanEngine
from core.scheduler import ScanScheduler
from core.smadav import SmadavManager, decrypt_loov, loov_key, parse_loov
from core.tools import FileShredder, SystemCleaner
from core.updater import SignatureUpdater
from core.usb_guard import USBGuard
from database.db_manager import DatabaseManager

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture()
def cfg(tmp_path: Path) -> ConfigManager:
    manager = ConfigManager(tmp_path / "config.json")
    manager.set("scan.exclusions", [], save=False)
    return manager


@pytest.fixture()
def db(tmp_path: Path) -> DatabaseManager:
    database = DatabaseManager(tmp_path / "test.db")
    yield database
    database.close_all()


@pytest.fixture()
def detector(db: DatabaseManager, cfg: ConfigManager) -> Detector:
    SignatureUpdater(db, cfg).import_bundled()
    return Detector(db, cfg)


def test_config_deep_merge(tmp_path: Path) -> None:
    manager = ConfigManager(tmp_path / "config.json")
    manager.update({"scan": {"worker_threads": 3}})
    assert manager.get("scan.worker_threads") == 3
    assert manager.get("scan.deep_scan") is True
    reloaded = ConfigManager(tmp_path / "config.json")
    assert reloaded.get("scan.worker_threads") == 3


def test_signature_import_and_eicar(detector: Detector, tmp_path: Path) -> None:
    assert detector.db.signature_count() > 0
    sample = tmp_path / "eicar.com"
    sample.write_bytes(EICAR)
    result = detector.scan_file(str(sample))
    assert result.verdict == "malicious"
    assert result.threat_name == "EICAR-Test-File"
    assert result.engine == "signature"

    clean = tmp_path / "notes.txt"
    clean.write_text("perfectly harmless content")
    assert detector.scan_file(str(clean)).verdict == "clean"


def test_double_extension_heuristic(detector: Detector, tmp_path: Path) -> None:
    sample = tmp_path / "invoice.pdf.exe"
    sample.write_bytes(b"MZ" + b"\x00" * 2048)
    result = detector.scan_file(str(sample))
    assert result.verdict in ("malicious", "suspicious")
    assert any("Double extension" in reason for reason in result.reasons)


def test_disguised_executable(detector: Detector, tmp_path: Path) -> None:
    sample = tmp_path / "photo.jpg"
    sample.write_bytes(b"MZ" + os.urandom(1024))
    result = detector.scan_file(str(sample))
    assert result.verdict in ("malicious", "suspicious")
    assert any("Executable content" in reason for reason in result.reasons)


def test_whitelist_short_circuits(detector: Detector, tmp_path: Path) -> None:
    sample = tmp_path / "eicar.com"
    sample.write_bytes(EICAR)
    sha, _md5, _size = Detector.hash_file(str(sample))
    detector.db.add_whitelist(file_hash=sha, path=str(sample), reason="test")
    result = detector.scan_file(str(sample))
    assert result.verdict == "clean"
    assert result.engine == "whitelist"


def test_quarantine_roundtrip(db: DatabaseManager, cfg: ConfigManager, tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    manager = QuarantineManager(db, cfg, vault_dir=vault)
    sample = tmp_path / "malware.bin"
    payload = os.urandom(4096)
    sample.write_bytes(payload)
    sha, _md5, size = Detector.hash_file(str(sample))
    result = DetectionResult(path=str(sample), verdict="malicious", score=90,
                             sha256=sha, size=size, threat_name="Test.Threat",
                             reasons=["unit test"])
    entry = manager.quarantine_file(str(sample), result)
    assert entry is not None
    assert not sample.exists()
    assert Path(entry["q_path"]).exists()
    assert len(manager.list_entries()) == 1

    ok, message = manager.restore(int(entry["id"]))
    assert ok, message
    assert sample.read_bytes() == payload
    assert manager.list_entries() == []


def test_quarantine_detects_tampering(db: DatabaseManager, cfg: ConfigManager,
                                     tmp_path: Path) -> None:
    manager = QuarantineManager(db, cfg, vault_dir=tmp_path / "vault")
    sample = tmp_path / "payload.bin"
    sample.write_bytes(b"payload-data" * 100)
    result = DetectionResult(path=str(sample), verdict="malicious",
                             sha256=Detector.hash_file(str(sample))[0])
    entry = manager.quarantine_file(str(sample), result)
    container = Path(entry["q_path"])
    data = bytearray(container.read_bytes())
    data[-40] ^= 0xFF
    container.write_bytes(bytes(data))
    ok, message = manager.restore(int(entry["id"]))
    assert not ok
    assert "Integrity" in message or "failed" in message


def test_quarantine_delete_forever(db: DatabaseManager, cfg: ConfigManager,
                                   tmp_path: Path) -> None:
    manager = QuarantineManager(db, cfg, vault_dir=tmp_path / "vault")
    sample = tmp_path / "payload.bin"
    sample.write_bytes(b"data" * 64)
    entry = manager.quarantine_file(
        str(sample), DetectionResult(path=str(sample), verdict="malicious",
                                     sha256=Detector.hash_file(str(sample))[0]))
    ok, _message = manager.delete_forever(int(entry["id"]))
    assert ok
    assert not Path(entry["q_path"]).exists()
    assert db.quarantine_count() == 0


def test_shredder_removes_file(tmp_path: Path) -> None:
    target = tmp_path / "secret.txt"
    target.write_bytes(b"sensitive" * 500)
    result = FileShredder().shred_file(str(target), passes=2)
    assert result["ok"], result
    assert not target.exists()


def test_cleaner_collects_only_old_files(tmp_path: Path) -> None:
    cleaner = SystemCleaner()
    old = tmp_path / "old.tmp"
    old.write_bytes(b"x" * 100)
    new = tmp_path / "new.tmp"
    new.write_bytes(b"y" * 100)
    past = time.time() - 7200
    os.utime(old, (past, past))
    collected = cleaner._collect({"label": "test", "path": str(tmp_path),
                                  "age_hours": 1})
    names = {item.name for item in collected["files"]}
    assert "old.tmp" in names
    assert "new.tmp" not in names


def test_network_blacklist_matching(db: DatabaseManager, cfg: ConfigManager) -> None:
    monitor = NetworkMonitor(db, cfg)
    assert monitor.is_blacklisted("192.0.2.66")
    assert monitor.is_blacklisted("203.0.113.50")
    assert not monitor.is_blacklisted("8.8.8.8")
    assert not monitor.is_blacklisted("not-an-ip")
    assert monitor.load_blacklist() > 0


def test_scheduler_due_logic(db: DatabaseManager, cfg: ConfigManager) -> None:
    class DummyEngine:
        is_running = False

        def __init__(self) -> None:
            self.started = []

        def start(self, scan_type="quick", paths=None):
            self.started.append(scan_type)
            return True

    engine = DummyEngine()
    scheduler = ScanScheduler(db, cfg, engine)
    schedule_id = db.add_schedule("test", "quick", "daily", "00:00")
    schedule = db.list_schedules()[0]
    now = datetime.now().replace(hour=12, minute=0, second=0, microsecond=0)
    assert scheduler._is_due(schedule, now)
    db.mark_schedule_run(schedule_id, when=now.isoformat())
    schedule = db.list_schedules()[0]
    assert not scheduler._is_due(schedule, now)
    tomorrow = now + timedelta(days=1)
    assert scheduler._is_due(schedule, tomorrow)


def test_scheduler_runs_scan(db: DatabaseManager, cfg: ConfigManager) -> None:
    class DummyEngine:
        is_running = False

        def __init__(self) -> None:
            self.started = []

        def start(self, scan_type="quick", paths=None):
            self.started.append((scan_type, paths))
            return True

    engine = DummyEngine()
    scheduler = ScanScheduler(db, cfg, engine)
    db.add_schedule("test", "quick", "daily", "00:00")
    now = datetime.now().replace(hour=23, minute=59, second=0, microsecond=0)
    assert scheduler.check_once(now) is not None
    assert engine.started == [("quick", None)]


def test_persistence_snapshot(db: DatabaseManager, cfg: ConfigManager) -> None:
    guard = PersistenceGuard(db, cfg)
    snapshot = guard.snapshot()
    assert isinstance(snapshot, dict)
    assert guard.status()["running"] is False


def test_hosts_analysis_flags_hijack(db: DatabaseManager, cfg: ConfigManager,
                                     tmp_path: Path) -> None:
    shield = HostsShield(db, cfg)
    hosts = tmp_path / "hosts"
    hosts.write_text("127.0.0.1 localhost\n192.0.2.10 bca.co.id\n")
    baseline = tmp_path / "hosts.baseline"
    baseline.write_text("127.0.0.1 localhost\n")
    shield._hosts_path = hosts
    shield._baseline_path = baseline
    findings = shield.analyse()
    assert any("bca.co.id" in finding for finding in findings)
    assert shield.available


def test_ransomware_canary_deployment(db: DatabaseManager, cfg: ConfigManager,
                                      tmp_path: Path) -> None:
    cfg.set("ransomware.canary_dirs", [str(tmp_path)])
    cfg.set("ransomware.canary_count", 2)
    shield = RansomwareShield(db, cfg)
    deployed = shield.deploy_canaries()
    assert len(deployed) == 2
    assert all(Path(path).exists() for path in deployed)
    shield.cleanup_canaries()
    assert not any(Path(path).exists() for path in deployed)


def test_usb_blocks_autorun(db: DatabaseManager, cfg: ConfigManager,
                            detector: Detector, tmp_path: Path) -> None:
    quarantine = QuarantineManager(db, cfg, vault_dir=tmp_path / "vault")
    guard = USBGuard(db, detector, cfg, quarantine)
    mount = tmp_path / "usb"
    mount.mkdir()
    (mount / "autorun.inf").write_text("[autorun]\nopen=payload.exe\nshellexecute=payload.exe\n")
    (mount / "payload.exe").write_bytes(b"MZ" + b"\x00" * 512)
    blocked = guard._block_usb_vectors(str(mount))
    assert blocked
    assert not (mount / "autorun.inf").exists()


def test_scanner_end_to_end(db: DatabaseManager, cfg: ConfigManager,
                            detector: Detector, tmp_path: Path) -> None:
    quarantine = QuarantineManager(db, cfg, vault_dir=tmp_path / "vault")
    scanner = ScanEngine(db, detector, cfg, quarantine)
    target = tmp_path / "scanme"
    target.mkdir()
    (target / "eicar.com").write_bytes(EICAR)
    (target / "clean.txt").write_text("nothing to see")
    finished = []
    scanner.on_finished = finished.append
    assert scanner.start("custom", [str(target)])
    deadline = time.time() + 30
    while scanner.is_running and time.time() < deadline:
        time.sleep(0.1)
    assert finished, "scan did not finish"
    assert finished[0]["threats"] >= 1
    assert not (target / "eicar.com").exists()
    history = db.list_scan_history()
    assert history and history[0]["threats"] >= 1


def test_updater_imports_local_file(db: DatabaseManager, cfg: ConfigManager,
                                    tmp_path: Path) -> None:
    updater = SignatureUpdater(db, cfg)
    feed = tmp_path / "feed.json"
    feed.write_text(json.dumps({"signatures": [
        {"hash": "a" * 64, "name": "Test.Signature", "severity": "malicious"}]}))
    result = updater.update_signatures(str(feed))
    assert result["ok"], result
    assert db.lookup_signature("a" * 64)["name"] == "Test.Signature"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert updater.update_signatures(str(bad))["ok"] is False


def _smadav_hash(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def test_smadav_imports_json_csv_and_text(db: DatabaseManager,
                                          cfg: ConfigManager,
                                          tmp_path: Path) -> None:
    manager = SmadavManager(db, cfg)
    payloads = [b"smadav-json", b"smadav-csv", b"smadav-text"]
    hashes = [_smadav_hash(item) for item in payloads]

    json_file = tmp_path / "smadav.json"
    json_file.write_text(json.dumps({"signatures": [
        {"sha256": hashes[0], "name": "Smadav.JSON.Test"}]}))
    result = manager.import_hash_list(json_file)
    assert result["ok"], result
    assert db.lookup_signature(hashes[0])["name"] == "Smadav.JSON.Test"
    assert db.lookup_signature(hashes[0])["source"] == "smadav"

    csv_file = tmp_path / "smadav.csv"
    csv_file.write_text("hash,name,severity\n"
                        f"{hashes[1]},Smadav.CSV.Test,malicious\n")
    assert manager.import_hash_list(csv_file)["ok"]

    text_file = tmp_path / "smadav.txt"
    text_file.write_text(f"# Smadav export\n{hashes[2]}\tSmadav.Text.Test\n")
    assert manager.import_hash_list(text_file)["ok"]
    assert db.signature_count("smadav") == 3
    assert manager.status()["imported"] == 3


def test_smadav_hash_list_is_used_by_detector(db: DatabaseManager,
                                              cfg: ConfigManager,
                                              tmp_path: Path) -> None:
    payload = b"smadav-detectable-payload"
    sample = tmp_path / "sample.bin"
    sample.write_bytes(payload)
    hash_file = tmp_path / "smadav.json"
    hash_file.write_text(json.dumps({"hashes": [
        {"hash": _smadav_hash(payload), "name": "Smadav.Detect.Test"}]}))
    assert SmadavManager(db, cfg).import_hash_list(hash_file)["ok"]
    detector = Detector(db, cfg)
    result = detector.scan_file(str(sample))
    assert result.verdict == "malicious"
    assert result.engine == "signature"
    assert result.threat_name == "Smadav.Detect.Test"


def test_smadav_rejects_loov_as_hash_list(db: DatabaseManager,
                                          cfg: ConfigManager,
                                          tmp_path: Path) -> None:
    fake = tmp_path / "Smadav.loov"
    fake.write_bytes(b"loov!" + b"\x00" * 64)
    result = SmadavManager(db, cfg).import_hash_list(fake)
    assert result["ok"] is False
    assert "encrypted" in result["message"].lower()
    assert db.signature_count("smadav") == 0


def test_smadav_updater_and_purge(db: DatabaseManager, cfg: ConfigManager,
                                  tmp_path: Path) -> None:
    payload = b"smadav-updater-payload"
    feed = tmp_path / "smadav.json"
    feed.write_text(json.dumps({"signatures": [
        {"hash": _smadav_hash(payload), "name": "Smadav.Updater.Test"}]}))
    updater = SignatureUpdater(db, cfg)
    result = updater.update_smadav(str(feed))
    assert result["ok"], result
    assert db.signature_count("smadav") == 1
    assert SmadavManager(db, cfg).purge_imported() == 1
    assert db.signature_count("smadav") == 0


def _smadav_loov_bytes() -> bytes:
    header = bytearray(0x20)
    header[:5] = b"loov!"
    counts = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    for index, count in enumerate(counts):
        offset = 0x05 + index * 2
        header[offset:offset + 2] = count.to_bytes(2, "big")
    body = b"KV\x02FV\x03" + b"\x00" * 16
    key = loov_key(len(header) + len(body))
    encrypted = bytes(
        value ^ (((0x20 + index) & 0xFF) ^ key)
        for index, value in enumerate(body))
    return bytes(header) + encrypted


def test_smadav_loov_metadata_parser() -> None:
    data = _smadav_loov_bytes()
    assert decrypt_loov(data)[0x20:] == b"KV\x02FV\x03" + b"\x00" * 16
    metadata = parse_loov(data)
    assert metadata["record_count"] == 2
    assert metadata["record_classes"] == {"2": 1, "3": 1}
    assert metadata["consumed"] == len(data)


def test_smadav_detects_installation(db: DatabaseManager, cfg: ConfigManager,
                                     tmp_path: Path, monkeypatch) -> None:
    program_files = tmp_path / "ProgramFiles"
    smadav_dir = program_files / "Smadav"
    smadav_dir.mkdir(parents=True)
    (smadav_dir / "Smadav.loov").write_bytes(_smadav_loov_bytes())
    monkeypatch.setattr(config, "IS_WINDOWS", True)
    monkeypatch.setenv("ProgramFiles", str(program_files))
    status = SmadavManager(db, cfg).status()
    assert status["installed"] is True
    assert status["definitions"] == 2
    assert status["database"].endswith("Smadav.loov")


def test_yara_detects_eicar_without_signature(db: DatabaseManager,
                                              cfg: ConfigManager,
                                              tmp_path: Path) -> None:
    pytest.importorskip("yara")
    detector = Detector(db, cfg)
    assert detector.yara_status["available"]
    sample = tmp_path / "eicar.com"
    sample.write_bytes(EICAR)
    result = detector.scan_file(str(sample))
    assert result.verdict == "malicious"
    assert any("YARA" in reason for reason in result.reasons)


def test_realtime_scanner_quarantines(db: DatabaseManager, cfg: ConfigManager,
                                      detector: Detector, tmp_path: Path) -> None:
    from core.realtime import RealtimeMonitor

    quarantine = QuarantineManager(db, cfg, vault_dir=tmp_path / "vault")
    events = []
    monitor = RealtimeMonitor(db, detector, cfg, quarantine, on_event=events.append)
    sample = tmp_path / "dropped.com"
    sample.write_bytes(EICAR)
    monitor._process(str(sample), "created")
    assert not sample.exists()
    assert db.quarantine_count() == 1
    assert any(event.get("type") == "file_threat" for event in events)


def test_ransomware_canary_tamper_event(db: DatabaseManager, cfg: ConfigManager,
                                        tmp_path: Path) -> None:
    cfg.set("ransomware.canary_dirs", [str(tmp_path)])
    cfg.set("ransomware.canary_count", 1)
    cfg.set("ransomware.burst_threshold", 2)
    cfg.set("ransomware.kill_process", False)
    events = []
    shield = RansomwareShield(db, cfg, on_event=events.append)
    canaries = shield.deploy_canaries()
    assert canaries
    shield._record(canaries[0], "modified")
    shield._record(canaries[0], "modified")
    assert any(event.get("type") == "ransomware_detected" for event in events)
    shield.cleanup_canaries()


def test_hosts_restore(db: DatabaseManager, cfg: ConfigManager,
                       tmp_path: Path) -> None:
    shield = HostsShield(db, cfg)
    hosts = tmp_path / "hosts"
    hosts.write_text("0.0.0.0 bca.co.id\n")
    baseline = tmp_path / "hosts.baseline"
    baseline.write_text("127.0.0.1 localhost\n")
    shield._hosts_path = hosts
    shield._baseline_path = baseline
    ok, message = shield.restore()
    assert ok, message
    assert hosts.read_text() == baseline.read_text()


def test_shredder_refuses_system_paths(tmp_path: Path) -> None:
    target = "/etc/hosts" if Path("/etc/hosts").exists() else "/etc"
    result = FileShredder().shred_file(target, passes=1)
    assert result["ok"] is False


def test_detector_ignores_canary_files(detector: Detector, tmp_path: Path) -> None:
    from config import CANARY_PREFIX

    canary = tmp_path / f"{CANARY_PREFIX}deadbeef.docx"
    canary.write_bytes(os.urandom(6000))
    result = detector.scan_file(str(canary))
    assert result.verdict == "clean"
    assert result.engine == "canary"


def test_persistence_suspicious_entry_heuristic(db: DatabaseManager,
                                                cfg: ConfigManager) -> None:
    guard = PersistenceGuard(db, cfg)
    assert guard._looks_suspicious({
        "command": "powershell -windowstyle hidden -enc AAAA", "source": "registry"})
    assert guard._looks_suspicious({
        "command": "C:\\Users\\x\\AppData\\Local\\Temp\\drop.exe", "source": "registry"})
    assert not guard._looks_suspicious({
        "command": "C:\\Program Files\\Vendor\\App\\app.exe", "source": "registry"})


@pytest.mark.skipif(not sys.platform.startswith("linux"),
                    reason="memeriksa jalur Linux (_linux_device_users)")
def test_privacy_trust_matches_display_name(db: DatabaseManager, cfg: ConfigManager,
                                            monkeypatch) -> None:
    pytest.importorskip("psutil")
    from core.privacy_guard import PrivacyGuard

    events = []
    guard = PrivacyGuard(db, cfg, on_event=events.append)
    entry = {
        "key": "webcam|HKCU|Zoom", "name": "Zoom", "path": "/opt/zoom",
        "device": "webcam", "source": "test",
    }
    monkeypatch.setattr(guard, "_linux_device_users", lambda: [entry])
    guard.trust("Zoom")
    assert guard.check_once() == [entry]
    assert not any(event.get("type") == "privacy_access" for event in events)

    guard.untrust("zoom")
    assert cfg.get("privacy.trusted_apps") == []


def test_ransomware_mass_deletion_triggers_without_canary_touch(
        db: DatabaseManager, cfg: ConfigManager, tmp_path: Path) -> None:
    cfg.set("ransomware.canary_dirs", [str(tmp_path)])
    cfg.set("ransomware.canary_count", 1)
    cfg.set("ransomware.kill_process", False)
    events = []
    shield = RansomwareShield(db, cfg, on_event=events.append)
    assert shield.deploy_canaries()
    shield._suppress_until = 0
    for index in range(20):
        shield._on_fs_event(str(tmp_path / f"normal-{index}.txt"), "deleted")
    assert any(event.get("type") == "ransomware_detected" and
               event.get("reason") == "mass_deletion" for event in events)
    shield.cleanup_canaries()


def test_ransomware_culprit_matching_requires_canary_access() -> None:
    canary = "/home/user/Documents/.~AV_Canary_test.docx"
    assert RansomwareShield._matches_canary_access(
        ["/home/user/Documents/report.docx"], "editor report.docx", {canary}) is False
    assert RansomwareShield._matches_canary_access(
        [canary], "editor", {canary}) is True
    assert RansomwareShield._matches_canary_access(
        [], f"python encrypt.py {canary}", {canary}) is True


def test_scheduler_monthly_across_year_boundary(db: DatabaseManager,
                                                cfg: ConfigManager) -> None:
    class DummyEngine:
        is_running = False

        def start(self, scan_type="quick", paths=None):
            return True

    scheduler = ScanScheduler(db, cfg, DummyEngine())
    schedule_id = db.add_schedule("monthly", "quick", "monthly", "00:00")
    db.mark_schedule_run(schedule_id, when="2025-01-01T00:00:00")
    schedule = db.list_schedules()[0]
    now = datetime(2026, 1, 1, 12, 0, 0)
    assert scheduler._is_due(schedule, now)


def test_bridge_last_scan_fields_use_db_columns() -> None:
    from bridge_server import last_scan_fields

    fields = last_scan_fields({
        "scan_type": "custom", "status": "completed", "files": 42,
        "threats": 2, "ts": "2026-01-01T00:00:00+00:00",
    })
    assert fields["last_scan_files"] == 42
    assert fields["last_scan_time"] == "2026-01-01T00:00:00+00:00"


def test_scanner_skips_windows_system_directories(db: DatabaseManager,
                                                  cfg: ConfigManager) -> None:
    scanner = ScanEngine(db, Detector(db, cfg), cfg)
    assert scanner._should_skip_dir("WinSxS", r"C:\Windows\WinSxS")
    assert scanner._should_skip_dir("Installer", r"C:\Windows\Installer")
    assert not scanner._should_skip_dir("Projects", r"C:\Users\me\Projects")


def test_boot_scan_arguments_support_frozen_build(monkeypatch) -> None:
    import sys
    from core.scanner import boot_scan_arguments

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert boot_scan_arguments() == [sys.executable, "--boot-scan"]
    monkeypatch.delattr(sys, "frozen", raising=False)
    arguments = boot_scan_arguments()
    assert arguments[-1] == "--boot-scan"
    assert arguments[0]
    assert arguments[1].endswith("main.py")


def test_bridge_custom_schedule_stores_paths(db: DatabaseManager) -> None:
    from bridge_server import BridgeService

    service = object.__new__(BridgeService)
    service.db = db
    ok, _message = service.add_schedule({
        "name": "custom", "type": "custom", "freq": "daily", "time": "02:00",
    })
    assert not ok
    ok, _message = service.add_schedule({
        "name": "custom", "type": "custom", "freq": "daily", "time": "02:00",
        "paths": "/tmp|/var/tmp",
    })
    assert ok
    assert db.list_schedules()[0]["paths"] == ["/tmp", "/var/tmp"]


def test_virustotal_test_connection_works_while_disabled(
        db: DatabaseManager, cfg: ConfigManager, monkeypatch) -> None:
    from core.cloud_lookup import CloudLookup

    class FakeResponse:
        status_code = 200

        @staticmethod
        def json():
            return {"data": {"attributes": {
                "last_analysis_stats": {"malicious": 1, "harmless": 70},
                "last_analysis_results": {},
            }}}

    cfg.set("cloud.virustotal_api_key", "test-key", save=False)
    cfg.set("cloud.virustotal_enabled", False, save=False)
    cloud = CloudLookup(db, cfg)
    monkeypatch.setattr(cloud._session, "get", lambda *args, **kwargs: FakeResponse())
    result = cloud.test_connection()
    assert result["ok"], result


def test_quarantine_delete_overwrites_entire_container(tmp_path: Path,
                                                       monkeypatch) -> None:
    target = tmp_path / "large.bin"
    payload = b"A" * (3 * 1024 * 1024)
    target.write_bytes(payload)
    captured = {}
    original_unlink = Path.unlink

    def capture_unlink(self, *args, **kwargs):
        if self == target:
            captured["data"] = target.read_bytes()
        return original_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", capture_unlink)
    QuarantineManager._overwrite_then_remove(target)
    assert not target.exists()
    assert captured["data"] == b"\x00" * len(payload)


def test_quarantine_db_failure_restores_original(db: DatabaseManager,
                                                 cfg: ConfigManager,
                                                 tmp_path: Path,
                                                 monkeypatch) -> None:
    manager = QuarantineManager(db, cfg, vault_dir=tmp_path / "vault")
    sample = tmp_path / "payload.bin"
    payload = b"important" * 200
    sample.write_bytes(payload)
    result = DetectionResult(path=str(sample), verdict="malicious",
                             sha256=Detector.hash_file(str(sample))[0])

    def fail(*args, **kwargs):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(db, "add_quarantine", fail)
    assert manager.quarantine_file(str(sample), result) is None
    assert sample.read_bytes() == payload
    assert not list((tmp_path / "vault").glob("*.qtn"))


def test_executable_hidden_in_modern_office_extension(detector: Detector,
                                                      tmp_path: Path) -> None:
    sample = tmp_path / "report.docx"
    sample.write_bytes(b"MZ" + os.urandom(2048))
    result = detector.scan_file(str(sample))
    assert result.verdict in ("malicious", "suspicious")
    assert any("Executable content" in reason for reason in result.reasons)


def test_persistence_command_change_is_new_entry(db: DatabaseManager,
                                                 cfg: ConfigManager,
                                                 monkeypatch) -> None:
    guard = PersistenceGuard(db, cfg)
    old_command = r"C:\Program Files\Vendor\app.exe"
    old_id = f"HKCU\\Run|Vendor|{guard._fingerprint(old_command)}"
    guard._baseline = {old_id: {"id": old_id, "name": "Vendor",
                                "command": old_command, "location": "HKCU\\Run",
                                "source": "registry", "hive": "HKCU",
                                "subkey": r"Software\Microsoft\Windows\CurrentVersion\Run"}}
    new_command = r"C:\Users\x\AppData\Local\Temp\drop.exe"
    new_id = f"HKCU\\Run|Vendor|{guard._fingerprint(new_command)}"
    changed = {new_id: {"id": new_id, "name": "Vendor", "command": new_command,
                        "location": "HKCU\\Run", "source": "registry",
                        "hive": "HKCU",
                        "subkey": r"Software\Microsoft\Windows\CurrentVersion\Run"}}
    monkeypatch.setattr(guard, "snapshot", lambda: changed)
    events = []
    guard.on_event = events.append
    guard.check_once()
    assert any(event.get("type") == "startup_new" for event in events)
    assert new_id in guard.pending_entries()[0]["id"]


def test_tampered_quarantine_does_not_overwrite_target(
        db: DatabaseManager, cfg: ConfigManager, tmp_path: Path) -> None:
    manager = QuarantineManager(db, cfg, vault_dir=tmp_path / "vault")
    sample = tmp_path / "payload.bin"
    sample.write_bytes(b"payload-data" * 100)
    result = DetectionResult(path=str(sample), verdict="malicious",
                             sha256=Detector.hash_file(str(sample))[0])
    entry = manager.quarantine_file(str(sample), result)
    container = Path(entry["q_path"])
    data = bytearray(container.read_bytes())
    data[-40] ^= 0xFF
    container.write_bytes(bytes(data))
    target = tmp_path / "keep.bin"
    target.write_bytes(b"safe-data")
    ok, _message = manager.restore(int(entry["id"]), target_path=str(target),
                                   overwrite=True)
    assert not ok
    assert target.read_bytes() == b"safe-data"
    assert not list(tmp_path.glob("*.restore"))


def _make_cvd(path: Path, members: Dict[str, bytes]) -> None:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, payload in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    header = b"ClamAV-VDB:" + b"0" * (512 - len(b"ClamAV-VDB:"))
    path.write_bytes(header + gzip.compress(archive.getvalue()) + b"\x00" * 512)


def test_clamav_md5_hash_database_detects_file(db: DatabaseManager,
                                               cfg: ConfigManager,
                                               detector: Detector,
                                               tmp_path: Path) -> None:
    cfg.set("clamav.database_dir", str(tmp_path / "clamdb"))
    manager = ClamAVManager(db, cfg, detector)
    sample = tmp_path / "sample.bin"
    payload = b"clamav-md5-test-payload"
    sample.write_bytes(payload)
    md5 = hashlib.md5(payload).hexdigest()
    hash_file = tmp_path / "daily.hdb"
    hash_file.write_text(f"{md5}:{len(payload)}:ClamAV.Test.MD5\n", encoding="utf-8")
    result = manager.import_file(hash_file)
    assert result["ok"], result
    assert result["imported"] == 1
    detection = detector.scan_file(str(sample))
    assert detection.verdict == "malicious"
    assert detection.threat_name == "ClamAV.Test.MD5"


def test_clamav_sha1_hash_database_detects_file(db: DatabaseManager,
                                                cfg: ConfigManager,
                                                detector: Detector,
                                                tmp_path: Path) -> None:
    cfg.set("clamav.database_dir", str(tmp_path / "clamdb"))
    manager = ClamAVManager(db, cfg, detector)
    sample = tmp_path / "sha1-sample.bin"
    payload = b"clamav-sha1-test-payload"
    sample.write_bytes(payload)
    sha1 = hashlib.sha1(payload).hexdigest()
    hash_file = tmp_path / "daily.hsb"
    hash_file.write_text(f"{sha1}:{len(payload)}:ClamAV.Test.SHA1\n", encoding="utf-8")
    assert manager.import_file(hash_file)["ok"]
    detection = detector.scan_file(str(sample))
    assert detection.verdict == "malicious"
    assert detection.threat_name == "ClamAV.Test.SHA1"


def test_clamav_cvd_import_and_status(db: DatabaseManager, cfg: ConfigManager,
                                      detector: Detector, tmp_path: Path) -> None:
    cfg.set("clamav.database_dir", str(tmp_path / "clamdb"))
    manager = ClamAVManager(db, cfg, detector)
    payload = b"clamav-cvd-test-payload"
    md5 = hashlib.md5(payload).hexdigest()
    sha1 = hashlib.sha1(payload).hexdigest()
    cvd = tmp_path / "daily.cvd"
    _make_cvd(cvd, {
        "daily.hdb": f"{md5}:{len(payload)}:ClamAV.CVD.MD5\n".encode(),
        "daily.hsb": f"{sha1}:{len(payload)}:ClamAV.CVD.SHA1\n".encode(),
        "daily.ndb": b"unsupported:0:*:deadbeef\n",
    })
    result = manager.import_file(cvd)
    assert result["ok"], result
    assert result["imported"] == 2
    status = manager.status()
    assert status["imported"] == 2
    assert status["database_file_count"] == 1
    assert db.signature_count("clamav") == 2
    sample = tmp_path / "cvd-sample.bin"
    sample.write_bytes(payload)
    assert detector.scan_file(str(sample)).verdict == "malicious"
    removed = manager.purge_imported()
    assert removed == 2
    assert db.signature_count("clamav") == 0


def test_app_update_version_and_asset_selection(cfg: ConfigManager,
                                                monkeypatch) -> None:
    assert version_key("v1.0.4") == (1, 0, 4)
    assert version_key("1.0.10") > version_key("1.0.9")
    assert _safe_filename("../../AnAV-Setup-1.0.7.exe") == "AnAV-Setup-1.0.7.exe"
    assert _trusted_download_url("https://github.com/antonocik/ANAv/releases")
    assert not _trusted_download_url("http://github.com/antonocik/ANAv/releases")
    assert not _trusted_download_url("https://example.com/AnAV-Setup.exe")

    version_parts = [int(part) for part in config.APP_VERSION.split(".")]
    version_parts[-1] += 1
    next_version = ".".join(str(part) for part in version_parts)
    tag = f"v{next_version}"
    installer = f"AnAV-Setup-{next_version}.exe"
    releases = [{
        "tag_name": tag,
        "draft": False,
        "prerelease": False,
        "html_url": f"https://github.com/antonocik/ANAv/releases/tag/{tag}",
        "published_at": "2026-12-17T00:00:00Z",
        "body": "Security fixes",
        "assets": [
            {"name": installer,
             "browser_download_url": f"https://github.com/antonocik/ANAv/releases/download/{tag}/{installer}",
             "size": 1024, "digest": "sha256:" + "a" * 64},
            {"name": "SHA256SUMS.txt",
             "browser_download_url": f"https://github.com/antonocik/ANAv/releases/download/{tag}/SHA256SUMS.txt",
             "size": 100},
        ],
    }]

    class FakeResponse:
        url = "https://api.github.com/repos/antonocik/ANAv/releases"

        def raise_for_status(self) -> None:
            return None

        def json(self):
            return releases

    monkeypatch.setattr("requests.get", lambda *args, **kwargs: FakeResponse())
    result = AppUpdater(cfg).check()
    assert result["ok"] is True
    assert result["available"] is True
    assert result["latest"] == tag
    assert result["installer_name"] == installer
    assert result["installer_sha256"] == "a" * 64
