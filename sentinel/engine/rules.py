from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from ..config import RULE_WEIGHTS

Matcher = Callable[[object, dict[str, float], dict[str, float]], str | None]


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    severity: str
    mitre: tuple[str, ...]
    match: Matcher

    @property
    def weight(self) -> float:
        return RULE_WEIGHTS[self.severity]


def _payload(event) -> str:
    return f"{event.path or ''} {event.body or ''}".lower()


def _re(pattern: str) -> Callable[[str], re.Match | None]:
    compiled = re.compile(pattern, re.IGNORECASE)
    return compiled.search


_SQLI = _re(r"(union\s+select|or\s+1\s*=\s*1|'\s*or\s*'|information_schema|"
            r"sleep\s*\(|benchmark\s*\(|xp_cmdshell|into\s+outfile|load_file\s*\(|"
            r"waitfor\s+delay|drop\s+table)")
_XSS = _re(r"(<script|onerror\s*=|onload\s*=|javascript:|document\.cookie|"
           r"<img[^>]+src\s*=\s*['\"]?x)")
_TRAVERSAL = _re(r"(\.\./|\.\.\\|\.\.%2f|\.\.%5c|%2e%2e%2f|%2e%2e%5c|"
                  r"%2e%2e/|/etc/passwd|/etc/shadow)")
_CMD = _re(r"(;\s*(cat|ls|wget|curl|nc|bash|sh|id|whoami)\b|\|\s*(nc|bash|sh)\b|"
           r"\$\(|`[^`]+`|/bin/sh|cmd\.exe|powershell\s+-)")
_LOG4SHELL = _re(r"\$\{jndi:")
_SSRF = _re(r"(169\.254\.169\.254|metadata\.google|gopher://|dict://|file://|"
            r"localhost:\d+|127\.0\.0\.1:)")
_WEBSHELL = _re(r"(<\?php|eval\s*\(|base64_decode\s*\(|shell_exec\s*\(|"
                r"passthru\s*\(|c99shell|r57shell)")
_PRIVESC = _re(r"(/etc/sudoers|chmod\s+[0-7]?755|setuid|cap_setuid|"
               r"nt authority\\\\system|sudo\s+-l|sudoers\.d)")

WEB_ATTACK_TOKENS = {
    "sqli": _SQLI, "xss": _XSS, "traversal": _TRAVERSAL, "cmd": _CMD,
    "log4shell": _LOG4SHELL, "ssrf": _SSRF, "webshell": _WEBSHELL,
}


def _web_payload_rule(rule_id: str, name: str, category: str, severity: str,
                      mitre: tuple[str, ...], regex) -> Rule:
    def matcher(event, features, context) -> str | None:
        found = regex(_payload(event))
        return found.group(0)[:80] if found else None
    return Rule(rule_id, name, category, severity, mitre, matcher)


RULES: list[Rule] = [
    _web_payload_rule("WEB-001", "SQL Injection", "Injection", "critical",
                      ("T1190", "T1059.007"), _SQLI),
    _web_payload_rule("WEB-002", "Cross-Site Scripting", "Injection", "medium",
                      ("T1059.007",), _XSS),
    _web_payload_rule("WEB-003", "Path Traversal", "Web Attack", "high",
                      ("T1083", "T1005"), _TRAVERSAL),
    _web_payload_rule("WEB-004", "Command Injection", "Injection", "critical",
                      ("T1059", "T1190"), _CMD),
    _web_payload_rule("WEB-005", "Log4Shell Exploit", "Injection", "critical",
                      ("T1190",), _LOG4SHELL),
    _web_payload_rule("WEB-006", "Server-Side Request Forgery", "Web Attack", "high",
                      ("T1190",), _SSRF),
    _web_payload_rule("WEB-007", "Webshell Upload", "Web Attack", "critical",
                      ("T1505.003",), _WEBSHELL),
    _web_payload_rule("END-001", "Percobaan Privilege Escalation", "Privilege Escalation",
                      "high", ("T1068", "T1548"), _PRIVESC),

    Rule("REC-001", "Pemindaian port/path", "Reconnaissance", "medium",
         ("T1046", "T1595"),
         lambda e, f, c: (f"{c['distinct_paths_60s']:.0f} path unik dalam 60 dtk"
                          if c["distinct_paths_60s"] >= 15 and f["error_ratio"] >= 0.4
                          else None)),

    Rule("CRD-001", "Brute force autentikasi", "Credential Access", "high",
         ("T1110",),
         lambda e, f, c: (f"{c['auth_failures_5m']:.0f} kegagalan login dalam 5 mnt"
                          if c["auth_failures_5m"] >= 8 else None)),

    Rule("CRD-002", "Credential stuffing", "Credential Access", "critical",
         ("T1110.004",),
         lambda e, f, c: (f"{c['auth_failures_5m']:.0f} kegagalan login dalam 5 mnt"
                          if c["auth_failures_5m"] >= 25 else None)),

    Rule("DOS-001", "Flood / DDoS layer aplikasi", "Denial of Service", "high",
         ("T1498",),
         lambda e, f, c: (f"{c['requests_60s']:.0f} permintaan dalam 60 dtk"
                          if c["requests_60s"] >= 60 else None)),

    Rule("DOS-002", "Burst permintaan abnormal", "Denial of Service", "high",
         ("T1498",),
         lambda e, f, c: (
             f"{c['requests_10s']:.0f} permintaan ke path sama dalam 10 dtk"
             if c["requests_10s"] >= 12 and c["same_path_10s"] >= 10
             and (f["error_ratio"] >= 0.2 or f["ua_novel"] >= 1.0
                  or f["ip_reputation"] >= 0.5)
             else None)),

    Rule("C2-001", "Beacon C2 berkala", "Command and Control", "high",
         ("T1071", "T1571"),
         lambda e, f, c: (
             f"pola beacon teratur ke {e.path[:40]} ({c['beacon_regularity']:.2f})"
             if c["beacon_regularity"] >= 0.85 and f["path_diversity"] <= 0.25
             and f["bytes_out"] <= 0.4 else None)),

    Rule("EXF-001", "Eksfiltrasi data", "Exfiltration", "critical",
         ("T1041", "T1567"),
         lambda e, f, c: (f"{c['bytes_out_60s'] / 1e6:.1f} MB keluar dalam 60 dtk"
                          if c["bytes_out_60s"] >= 5_000_000 else None)),

    Rule("RAN-001", "Pola ransomware (tulis massal)", "Impact", "critical",
         ("T1486", "T1490"),
         lambda e, f, c: (f"{c['requests_60s']:.0f} operasi berkas dalam 60 dtk"
                          if e.service == "file" and c["requests_60s"] >= 25
                          and f["path_diversity"] >= 0.4 else None)),

    Rule("PRO-001", "Akses berkas/endpoint sensitif", "Reconnaissance", "high",
         ("T1552.001", "T1083"),
         lambda e, f, c: (f"target sensitif {e.path[:60]}"
                          if f["sensitive_target"] >= 1.0 and e.status < 400
                          else None)),
]


def evaluate(event, features: dict[str, float], context: dict[str, float]) -> list:
    hits = []
    for rule in RULES:
        try:
            evidence = rule.match(event, features, context)
        except Exception:  # rule tidak boleh menjatuhkan pipeline deteksi
            evidence = None
        if evidence:
            hits.append((rule, evidence))
    return hits


def rule_score(hits: list) -> float:
    """Gabungkan bobot aturan dengan probabilitas-OR agar banyak sinyal lemah menumpuk."""
    survival = 1.0
    for rule, _ in hits:
        survival *= 1.0 - rule.weight
    return round(1.0 - survival, 4)
