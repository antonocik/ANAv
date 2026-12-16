"""Functional tests for the core protection modules.

Run with: python -m pytest tests -q
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from config import ConfigManager
from core.detector import DetectionResult, Detector
from core.network_monitor import NetworkMonitor
from core.persistence_guard import HostsShield, PersistenceGuard
from core.quarantine import QuarantineManager
from core.ransomware_shield import RansomwareShield
from core.scanner import ScanEngine
from core.scheduler import ScanScheduler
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
    database.close()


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
