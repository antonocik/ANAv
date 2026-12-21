import pytest

from sentinel.engine.anomaly import AnomalyBaseline
from sentinel.engine.classifier import ThreatModel, synthetic_dataset
from sentinel.engine.engine import SentinelEngine
from sentinel.engine.features import FEATURES, shannon_entropy
from sentinel.engine.rules import evaluate, rule_score
from sentinel.ingest import parse_line, parse_lines
from sentinel.models import Event

BENIGN_UA = ("Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0")


def benign_events(ip="10.0.0.5", count=15):
    return [Event(ip=ip, path="/products", status=200, bytes_out=2400, user_agent=BENIGN_UA)
            for _ in range(count)]


@pytest.fixture(scope="module")
def engine():
    return SentinelEngine()


def test_entropy_is_zero_for_empty_string():
    assert shannon_entropy("") == 0.0


def test_entropy_grows_with_randomness():
    assert shannon_entropy("aaaaaaaa") < shannon_entropy("a1b2c3d4")


def test_rule_score_uses_probability_or():
    class Hit:
        def __init__(self, weight):
            self.weight = weight

    assert rule_score([(Hit(1.0), "x")]) == pytest.approx(1.0)
    assert rule_score([(Hit(0.5), "x"), (Hit(0.5), "y")]) == pytest.approx(0.75)
    assert rule_score([]) == 0.0


def test_sqli_is_detected_as_critical(engine):
    detection = engine.analyze(Event(
        ip="203.0.113.15", path="/search?q=1' OR 1=1--", status=500,
        user_agent="sqlmap/1.8.3",
    ))
    names = [hit.name for hit in detection.rules]
    assert "SQL Injection" in names
    assert detection.verdict == "critical"
    assert detection.risk >= 0.9
    assert detection.blocked is True


def test_benign_traffic_stays_quiet(engine):
    detection = None
    for event in benign_events(count=20):
        detection = engine.analyze(event)
    assert detection.risk < 0.35
    assert detection.verdict == "info"
    assert detection.rules == []


def test_bruteforce_needs_repetition(engine):
    first = engine.analyze(Event(ip="203.0.113.41", method="POST", path="/login",
                                 status=401, user="root", service="auth"))
    assert "Brute force autentikasi" not in [hit.name for hit in first.rules]

    detection = first
    for _ in range(9):
        detection = engine.analyze(Event(ip="203.0.113.41", method="POST", path="/login",
                                         status=401, user="root", service="auth"))
    assert "Brute force autentikasi" in [hit.name for hit in detection.rules]
    assert detection.verdict in ("high", "critical")


def test_exfiltration_volume_triggers_critical(engine):
    detection = engine.analyze(Event(ip="192.0.2.88", method="POST",
                                     path="/api/export/customers", status=200,
                                     bytes_out=6_500_000, user_agent="Go-http-client/1.1"))
    assert "Eksfiltrasi data" in [hit.name for hit in detection.rules]
    assert detection.verdict == "critical"


def test_auto_block_can_be_reverted_by_false_positive_feedback(engine):
    detection = engine.analyze(Event(ip="203.0.113.210", method="POST",
                                     path="/uploads/shell.php", status=200,
                                     body="<?php system($_GET['c']); ?>"))
    assert detection.blocked is True
    assert engine.responder.is_blocked("203.0.113.210")

    engine.feedback(detection, "false_positive")
    assert engine.responder.is_blocked("203.0.113.210") is False
    assert detection.label == "false_positive"


def test_confirmed_feedback_raises_model_probability(engine):
    features = {
        "rate": 0.9, "error_ratio": 0.9, "path_diversity": 0.9,
        "payload_entropy": 0.9, "payload_risk": 1.0, "payload_len": 0.9,
        "ua_novel": 1.0, "off_hours": 1.0, "sensitive_target": 1.0,
        "bytes_out": 0.9, "method_risk": 0.8, "ip_reputation": 1.0,
    }
    model = ThreatModel()
    before, _ = model.predict(features)
    model.learn(features, 1)
    after, _ = model.predict(features)
    assert after > before


def test_model_reports_realistic_holdout_accuracy():
    model = ThreatModel()
    assert 0.75 <= model.training_accuracy <= 0.99
    assert model.training_samples >= 2000


def test_synthetic_dataset_is_balanced():
    samples, labels = synthetic_dataset(500)
    assert len(samples) == len(labels) == 500
    assert 0.35 <= sum(labels) / len(labels) <= 0.6
    assert set(samples[0]) == set(FEATURES)


def test_anomaly_detects_behavior_change():
    baseline = AnomalyBaseline(min_samples=5)
    quiet = {name: 0.05 for name in FEATURES}
    for _ in range(30):
        baseline.evaluate("10.0.0.9", quiet)
    score, detail = baseline.evaluate("10.0.0.9", {name: 0.95 for name in FEATURES})
    assert score > 0.4
    assert detail["_reference"] == 2.0


def test_rule_engine_reports_mitre_mapping(engine):
    event = Event(ip="203.0.113.16", path="/download?file=../../../../etc/passwd",
                  status=200, user_agent="Nikto/2.5.0")
    features = {name: 0.0 for name in FEATURES}
    hits = evaluate(event, features, {"distinct_paths_60s": 1, "auth_failures_5m": 0,
                                      "requests_60s": 1, "bytes_out_60s": 0,
                                      "beacon_regularity": 0, "requests_10s": 1,
                                      "same_path_10s": 1})
    codes = {code for rule, _ in hits for code in rule.mitre}
    assert "T1083" in codes


def test_combined_log_parser():
    line = ('203.0.113.9 - - [12/May/2026:10:22:31 +0000] "GET /admin HTTP/1.1" '
            '404 512 "-" "Nikto/2.5.0"')
    event = parse_line(line)
    assert event is not None
    assert event.ip == "203.0.113.9"
    assert event.path == "/admin"
    assert event.status == 404
    assert event.user_agent == "Nikto/2.5.0"


def test_sshd_log_parser():
    line = "May 12 10:22:31 host sshd[2211]: Failed password for root from 203.0.113.50 port 5522 ssh2"
    event = parse_line(line)
    assert event is not None
    assert event.service == "auth"
    assert event.status == 401
    assert event.ip == "203.0.113.50"


def test_parse_lines_counts_skipped():
    events, skipped = parse_lines("203.0.113.9 - - [12/May/2026:10:22:31 +0000] "
                                 '"GET / HTTP/1.1" 200 10\nnot a log line\n')
    assert len(events) == 1
    assert skipped == 1
