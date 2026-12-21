from __future__ import annotations

import threading
import uuid
from collections import Counter

from ..config import settings
from ..models import Detection, FeatureContribution, RuleHit, utcnow
from .anomaly import AnomalyBaseline
from .classifier import ThreatModel
from .features import BENIGN_AGENTS, FeatureExtractor
from .mitre import describe
from .responder import Responder
from .rules import evaluate, rule_score

ACTION_BY_CATEGORY = {
    "Injection": "Blokir IP, aktifkan aturan WAF untuk parameter ini, dan audit validasi input.",
    "Web Attack": "Blokir IP, periksa log akses 24 jam terakhir, dan tambal endpoint yang terekspos.",
    "Credential Access": "Blokir sementara, paksa MFA, dan aktifkan rate limit pada endpoint login.",
    "Reconnaissance": "Throttle sumber, tutup path yang bocor, dan korelasikan dengan log firewall.",
    "Command and Control": "Isolasi host, putus koneksi keluar, dan periksa resolusi DNS.",
    "Exfiltration": "Hentikan transfer, rotasi kredensial, dan mulai proses forensik.",
    "Denial of Service": "Aktifkan rate limit atau challenge, lalu skalakan kapasitas.",
    "Impact": "Isolasi endpoint, hentikan proses mencurigakan, dan pulihkan dari backup.",
    "Privilege Escalation": "Blokir sesi, tinjau sudo/policy, dan periksa perubahan hak akses.",
}

DEFAULT_ACTION = "Pantau sumber ini dan korelasikan dengan telemetri lain sebelum eskalasi."


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def _verdict(risk: float) -> str:
    if risk >= 0.9:
        return "critical"
    if risk >= 0.75:
        return "high"
    if risk >= 0.55:
        return "medium"
    if risk >= 0.35:
        return "low"
    return "info"


class SentinelEngine:
    def __init__(self) -> None:
        self.extractor = FeatureExtractor(known_agents=set(BENIGN_AGENTS))
        self.baseline = AnomalyBaseline()
        self.model = ThreatModel()
        self.responder = Responder()
        self._lock = threading.Lock()
        self.counters: Counter = Counter()
        self.rules_fired: Counter = Counter()

    def analyze(self, event) -> Detection:
        features = self.extractor.extract(event)
        context = self.extractor.context(event.ip)
        anomaly, anomaly_detail = self.baseline.evaluate(event.ip, features)
        probability, contributions = self.model.predict(features)
        hits = evaluate(event, features, context)
        weight_score = rule_score(hits)

        risk = _clamp(0.40 * probability + 0.45 * weight_score + 0.15 * anomaly)
        # Guardrail: aturan pasti tidak boleh tenggelam oleh skor model yang rendah.
        severities = {rule.severity for rule, _ in hits}
        floors = {"critical": 0.93, "high": 0.78, "medium": 0.58}
        for severity in ("critical", "high", "medium"):
            if severity in severities:
                risk = max(risk, floors[severity])
                break
        if weight_score >= 0.9:
            risk = max(risk, 0.85)
        risk = round(_clamp(risk), 4)
        verdict = _verdict(risk)

        already_blocked = self.responder.is_blocked(event.ip)
        blocked = already_blocked
        detection_id = uuid.uuid4().hex[:12]
        if (not already_blocked and settings.auto_block_enabled
                and risk >= settings.risk_block_threshold):
            self.responder.block(
                event.ip,
                reason=f"auto: {hits[0][0].name}" if hits else "auto: skor risiko tinggi",
                source="auto",
                detection_id=detection_id,
            )
            blocked = True
            with self._lock:
                self.counters["auto_blocks"] += 1

        rule_hits = [
            RuleHit(id=rule.id, name=rule.name, category=rule.category,
                    severity=rule.severity, mitre=list(rule.mitre), evidence=evidence)
            for rule, evidence in hits
        ]
        explanation = [
            FeatureContribution(feature=item["feature"], label=item["label"],
                                value=item["value"], contribution=item["contribution"])
            for item in contributions if item["contribution"] > 0.01
        ][:4]

        primary_category = rule_hits[0].category if rule_hits else None
        detection = Detection(
            id=detection_id,
            ts=utcnow(),
            event=event,
            risk=risk,
            verdict=verdict,
            model_probability=probability,
            anomaly_score=anomaly,
            rule_score=weight_score,
            rules=rule_hits,
            explanation=explanation,
            narrative=self._narrative(event, risk, verdict, probability, anomaly,
                                      rule_hits, explanation),
            recommended_action=ACTION_BY_CATEGORY.get(primary_category, DEFAULT_ACTION),
            blocked=blocked,
            features=features,
        )

        with self._lock:
            self.counters["events"] += 1
            if risk >= settings.risk_alert_threshold:
                self.counters["threats"] += 1
                if primary_category:
                    self.counters[f"category:{primary_category}"] += 1
                self.counters[f"verdict:{verdict}"] += 1
            for rule, _ in hits:
                self.rules_fired[rule.id] += 1
        return detection

    @staticmethod
    def _narrative(event, risk: float, verdict: str, probability: float, anomaly: float,
                   rule_hits: list[RuleHit], explanation: list[FeatureContribution]) -> str:
        parts = [
            f"AI menilai {event.method} {event.path[:70]} dari {event.ip} sebagai "
            f"{verdict.upper()} (risiko {risk:.2f})."
        ]
        if rule_hits:
            primary = rule_hits[0]
            parts.append(f"Aturan utama {primary.id} {primary.name}: {primary.evidence}.")
        if explanation:
            labels = ", ".join(f"{item.label} ({item.value:.2f})" for item in explanation[:3])
            parts.append(f"Fitur paling berpengaruh: {labels}.")
        parts.append(
            f"Probabilitas model {probability:.2f}, skor anomali perilaku {anomaly:.2f}."
        )
        techniques = [code for hit in rule_hits[:2] for code in hit.mitre[:1]]
        if techniques:
            mapped = ", ".join(f"{t['id']} {t['name']}" for t in describe(techniques))
            parts.append(f"Pemetaan MITRE ATT&CK: {mapped}.")
        return " ".join(parts)

    def feedback(self, detection: Detection, label: str) -> dict:
        updated = self.model.learn(detection.features, 1 if label == "confirmed" else 0,
                                   lr=settings.model_learning_rate)
        if label == "confirmed":
            self.extractor.mark_reputation(detection.event.ip, 1.0)
            if not self.responder.is_blocked(detection.event.ip):
                self.responder.block(
                    detection.event.ip,
                    reason=f"dikonfirmasi analis pada {detection.id}",
                    source="analyst",
                    detection_id=detection.id,
                )
                detection.blocked = True
        else:
            self.extractor.mark_reputation(detection.event.ip, 0.0)
            if detection.blocked:
                self.responder.unblock(detection.event.ip)
                detection.blocked = False
        detection.label = label
        return {"model_version": f"lr-{self.model.online_updates}", "probability": updated}

    def stats(self) -> dict:
        with self._lock:
            counters = dict(self.counters)
            rules = dict(self.rules_fired)
        return {
            "events": counters.get("events", 0),
            "threats": counters.get("threats", 0),
            "auto_blocks": counters.get("auto_blocks", 0),
            "categories": {k.split(":", 1)[1]: v for k, v in counters.items()
                           if k.startswith("category:")},
            "verdicts": {k.split(":", 1)[1]: v for k, v in counters.items()
                         if k.startswith("verdict:")},
            "rules_fired": rules,
            "baseline": self.baseline.stats(),
            "model": self.model.info(),
        }
