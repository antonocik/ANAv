"""Paritas antara akselerator Rust dan implementasi Python.

Tes ini dilewati bila `anav_core` belum dibangun, sehingga kontributor tanpa
toolchain Rust tetap bisa menjalankan seluruh suite. CI membangun modulnya lebih
dulu, jadi jalur Rust ikut diuji di sana.
"""

from __future__ import annotations

import time

import pytest

from sentinel import ingest
from sentinel.engine import features

anav_core = pytest.importorskip("anav_core", reason="anav_core belum dibangun")

CORPUS = [
    '203.0.113.9 - - [12/May/2026:10:22:31 +0000] "GET /.env HTTP/1.1" 200 512 "-" "curl/8.4"',
    '198.51.100.24 - - [12/May/2026:10:22:33 +0000] "POST /login HTTP/1.1" 401 64 "-" "python-requests/2.32"',
    '203.0.113.9 - - [12/May/2026:10:22:34 +0000] "GET /a HTTP/1.1" 200 - "-" "-"',
    "May 12 10:22:31 host sshd[2211]: Failed password for root from 203.0.113.50 port 5522 ssh2",
    "May 12 10:22:35 host sshd[2211]: Invalid user admin from 198.51.100.7 port 2211 ssh2",
    "May 12 10:22:36 host sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow",
    '{"ip": "192.0.2.10", "path": "/api/keys", "status": 403, "user_agent": "go-http-client/2.0"}',
    '{"remote_addr": "192.0.2.11", "request_method": "delete", "uri": "/api/users/7"}',
    "192.0.2.12 /index.php",
    "ini bukan log sama sekali",
    "",
    "   ",
]


def _python_only(monkeypatch):
    monkeypatch.setattr(ingest, "_rust_parse_lines", None)


def _normalise(events):
    return [
        (event.ip, event.method, event.path, event.status, event.bytes_out,
         event.user_agent, event.user, event.service)
        for event in events
    ]


def test_parse_lines_matches_python_fallback(monkeypatch):
    text = "\n".join(CORPUS)
    rust_events, rust_skipped = ingest.parse_lines(text, source="parity")

    _python_only(monkeypatch)
    python_events, python_skipped = ingest.parse_lines(text, source="parity")

    assert _normalise(rust_events) == _normalise(python_events)
    assert rust_skipped == python_skipped


def test_parse_lines_timestamps_match(monkeypatch):
    text = "\n".join(CORPUS[:6])
    rust_events, _ = ingest.parse_lines(text, source="parity")

    _python_only(monkeypatch)
    python_events, _ = ingest.parse_lines(text, source="parity")

    assert [event.ts.isoformat() for event in rust_events] == [
        event.ts.isoformat() for event in python_events
    ]


@pytest.mark.parametrize(
    "payload",
    ["", "abcabc", "/?id=1' OR 1=1--", "ñandú-テスト", "<script>alert(1)</script>", "a" * 512],
)
def test_entropy_matches_python(monkeypatch, payload):
    rust_value = features.shannon_entropy(payload)
    monkeypatch.setattr(features, "_rust_entropy", None)
    python_value = features.shannon_entropy(payload)
    assert rust_value == pytest.approx(python_value, rel=1e-12, abs=1e-12)


def test_rust_path_is_used_by_default():
    assert ingest.RUST_AVAILABLE is True
    events, skipped = ingest.parse_lines(CORPUS[0], source="parity")
    assert (len(events), skipped) == (1, 0)
    assert events[0].path == "/.env"


def test_rust_parser_is_faster_on_bulk_logs(capsys):
    text = "\n".join(CORPUS * 400)
    assert anav_core.parse_lines(text, "bench")[0]

    start = time.perf_counter()
    anav_core.parse_lines(text, "bench")
    rust_seconds = time.perf_counter() - start

    start = time.perf_counter()
    for line in text.splitlines():
        ingest.parse_line(line, "bench")
    python_seconds = time.perf_counter() - start

    lines = len(text.splitlines())
    with capsys.disabled():
        print(f"\nparse {lines} baris: rust {rust_seconds * 1000:.1f} ms, "
              f"python {python_seconds * 1000:.1f} ms "
              f"({python_seconds / rust_seconds:.1f}x)")

    assert rust_seconds < python_seconds
