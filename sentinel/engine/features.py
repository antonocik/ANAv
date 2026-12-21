from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass, field

FEATURE_META: dict[str, str] = {
    "rate": "Laju permintaan / 10 dtk",
    "error_ratio": "Rasio respons error",
    "path_diversity": "Keragaman path",
    "payload_entropy": "Entropi payload",
    "payload_risk": "Indikator payload berbahaya",
    "payload_len": "Ukuran payload",
    "ua_novel": "User-Agent tak dikenal",
    "off_hours": "Aktivitas di luar jam kerja",
    "sensitive_target": "Target sensitif",
    "bytes_out": "Volume data keluar",
    "method_risk": "Risiko metode HTTP",
    "ip_reputation": "Reputasi IP",
}

FEATURES: list[str] = list(FEATURE_META)

SUSPICIOUS_TOKENS = (
    "../", "..\\", "union select", "or 1=1", "' or '", "\" or \"",
    "<script", "javascript:", "onerror=", "onload=", "${jndi:", "${${",
    "/etc/passwd", "/etc/shadow", "cmd=", "exec(", "system(", "eval(",
    "base64_decode", "sleep(", "benchmark(", "information_schema",
    "waitfor delay", "xp_cmdshell", "wget ", "curl ", "nc -e", "powershell",
    "chmod +x", "/bin/sh", "php://input", "data:text/html", "gopher://",
    "dict://", "169.254.169.254", "metadata.google", "aws_access_key",
    "select * from", "drop table", "into outfile", "load_file(",
    "%00", "\x00", "<!--#exec", "{{7*7}}", "() { :;};",
)

SENSITIVE_PATHS = (
    "/.env", "/.git", "/.aws", "/.ssh", "/admin", "/wp-login", "/wp-admin",
    "/phpmyadmin", "/pma", "/config", "/backup", "/db.sql", "/dump.sql",
    "/etc/passwd", "/actuator", "/server-status", "/api/keys", "/api/token",
    "/console", "/manager/html", "/cgi-bin", "/xmlrpc.php", "/vendor/",
    "/.ds_store", "/id_rsa", "/docker-compose", "/kubernetes", "/debug",
)

PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "172.16.", "172.17.", "172.18.",
                    "172.19.", "172.2", "172.30.", "172.31.")

AUTH_PATHS = ("/login", "/signin", "/auth", "/session", "/wp-login", "/ssh",
              "/admin/login", "/api/login", "/oauth/token")


try:  # akselerator opsional
    from anav_core import shannon_entropy as _rust_entropy
except ImportError:  # pragma: no cover
    _rust_entropy = None


def shannon_entropy(text: str) -> float:
    if _rust_entropy is not None:
        return _rust_entropy(text)
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


@dataclass
class IpState:
    hits: deque = field(default_factory=lambda: deque(maxlen=400))
    agents: set[str] = field(default_factory=set)
    auth_failures: deque = field(default_factory=lambda: deque(maxlen=200))
    auth_attempts: deque = field(default_factory=lambda: deque(maxlen=400))
    timestamps: deque = field(default_factory=lambda: deque(maxlen=200))
    confirmed_threats: int = 0


class FeatureExtractor:
    """Membangun vektor fitur perilaku dari aliran event mentah per sumber IP."""

    def __init__(self, known_agents: set[str] | None = None) -> None:
        self._states: dict[str, IpState] = {}
        self._known_agents: set[str] = set(known_agents or ())
        self._reputation: dict[str, float] = {}
        self._lock = threading.Lock()

    def _state(self, ip: str) -> IpState:
        state = self._states.get(ip)
        if state is None:
            state = IpState()
            self._states[ip] = state
        return state

    def mark_reputation(self, ip: str, score: float) -> None:
        with self._lock:
            self._reputation[ip] = _clamp(score)

    def reputation(self, ip: str) -> float:
        if ip in self._reputation:
            return self._reputation[ip]
        if ip.startswith(PRIVATE_PREFIXES):
            return 0.25
        return 0.0

    def context(self, ip: str) -> dict[str, float]:
        now = time.time()
        with self._lock:
            state = self._state(ip)
            recent = [h for h in state.hits if now - h[0] <= 60]
            auth_recent = [t for t in state.auth_failures if now - t <= 300]
            auth_attempts = [t for t in state.auth_attempts if now - t <= 300]
            paths = {h[1] for h in recent}
            return {
                "requests_60s": float(len(recent)),
                "requests_10s": float(sum(1 for h in state.hits if now - h[0] <= 10)),
                "same_path_10s": float(max(
                    (sum(1 for h in state.hits if now - h[0] <= 10 and h[1] == p)
                     for p in {h[1] for h in state.hits if now - h[0] <= 10}), default=0)),
                "distinct_paths_60s": float(len(paths)),
                "auth_failures_5m": float(len(auth_recent)),
                "auth_attempts_5m": float(len(auth_attempts)),
                "bytes_out_60s": float(sum(h[3] for h in recent)),
                "beacon_regularity": self._beacon_regularity(state.timestamps),
                "confirmed_threats": float(state.confirmed_threats),
                "known_agents": float(len(state.agents)),
            }

    @staticmethod
    def _beacon_regularity(timestamps: deque) -> float:
        """1.0 ketika interval antar-permintaan sangat teratur (pola C2 beacon)."""
        samples = list(timestamps)[-14:]
        if len(samples) < 10:
            return 0.0
        gaps = [b - a for a, b in zip(samples, samples[1:])]
        mean = sum(gaps) / len(gaps)
        if mean < 4.0 or mean > 600:
            return 0.0
        variance = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        cv = math.sqrt(variance) / mean
        return _clamp(1.0 - cv / 0.2)

    def extract(self, event) -> dict[str, float]:
        now = time.time()
        path = event.path or "/"
        body = event.body or ""
        payload = f"{path} {body}"
        with self._lock:
            state = self._state(event.ip)
            recent = [h for h in state.hits if now - h[0] <= 60]
            window10 = [h for h in state.hits if now - h[0] <= 10]
            window30 = [h for h in state.hits if now - h[0] <= 30]
            paths60 = {h[1] for h in recent}
            errors30 = sum(1 for h in window30 if h[2] >= 400)

            ua = (event.user_agent or "").strip()
            ua_novel = 0.0
            if ua:
                if ua not in state.agents and ua not in self._known_agents:
                    ua_novel = 1.0
                state.agents.add(ua)
                self._known_agents.add(ua)

            if event.service == "auth" or path.startswith(AUTH_PATHS):
                state.auth_attempts.append(now)
                if event.status in (401, 403):
                    state.auth_failures.append(now)

            state.timestamps.append(now)
            state.hits.append((now, path, event.status, event.bytes_out))

            low = payload.lower()
            token_hits = sum(1 for token in SUSPICIOUS_TOKENS if token in low)
            sensitive = 1.0 if any(marker in low for marker in SENSITIVE_PATHS) else 0.0

            features = {
                "rate": _clamp(len(window10) / 30.0),
                "error_ratio": (errors30 / len(window30)) if window30 else 0.0,
                "path_diversity": _clamp(len(paths60) / max(1, len(recent))),
                "payload_entropy": _clamp(shannon_entropy(payload) / 6.0),
                "payload_risk": _clamp(token_hits / 3.0),
                "payload_len": _clamp(math.log10(1 + len(payload)) / 3.2),
                "ua_novel": ua_novel,
                "off_hours": 1.0 if event.ts.hour < 6 or event.ts.hour >= 22 else 0.0,
                "sensitive_target": sensitive,
                "bytes_out": _clamp(math.log10(1 + max(0, event.bytes_out)) / 7.0),
                "method_risk": {
                    "GET": 0.0, "HEAD": 0.0, "OPTIONS": 0.35, "POST": 0.4,
                    "PUT": 0.65, "PATCH": 0.6, "DELETE": 0.8, "TRACE": 0.7,
                }.get(event.method.upper(), 0.3),
                "ip_reputation": self.reputation(event.ip),
            }
        return features

    def forget(self, ip: str) -> None:
        with self._lock:
            self._states.pop(ip, None)
            self._reputation.pop(ip, None)


BENIGN_AGENTS = {
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
}
