from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Event(BaseModel):
    ts: datetime = Field(default_factory=utcnow)
    ip: str
    method: str = "GET"
    path: str = "/"
    status: int = 200
    bytes_out: int = 0
    bytes_in: int = 0
    user_agent: str = ""
    body: str = ""
    user: str | None = None
    country: str | None = None
    service: Literal["web", "auth", "file", "network"] = "web"
    source: str = "ingest"


class RuleHit(BaseModel):
    id: str
    name: str
    category: str
    severity: Literal["low", "medium", "high", "critical"]
    mitre: list[str] = Field(default_factory=list)
    evidence: str = ""


class FeatureContribution(BaseModel):
    feature: str
    label: str
    value: float
    contribution: float


class Detection(BaseModel):
    id: str
    ts: datetime
    event: Event
    risk: float
    verdict: Literal["info", "low", "medium", "high", "critical"]
    model_probability: float
    anomaly_score: float
    rule_score: float
    rules: list[RuleHit] = Field(default_factory=list)
    explanation: list[FeatureContribution] = Field(default_factory=list)
    narrative: str = ""
    recommended_action: str = ""
    blocked: bool = False
    label: Literal["unreviewed", "confirmed", "false_positive"] = "unreviewed"
    features: dict[str, float] = Field(default_factory=dict, exclude=True)


class BlockEntry(BaseModel):
    ip: str
    reason: str
    source: Literal["auto", "analyst"]
    created_at: datetime
    expires_at: datetime | None = None
    detection_id: str | None = None


class Feedback(BaseModel):
    detection_id: str
    label: Literal["confirmed", "false_positive"]
    note: str = ""


class SimulationRequest(BaseModel):
    scenario: str = "mixed"
    intensity: float = 1.0
    duration_seconds: int = 60


class IngestRequest(BaseModel):
    lines: str | None = None
    events: list[Event] = Field(default_factory=list)
    source: str = "manual"


class BlockRequest(BaseModel):
    ip: str
    reason: str = "manual block by analyst"
    minutes: int | None = None


class ConfigUpdate(BaseModel):
    auto_block_enabled: bool | None = None
    risk_block_threshold: float | None = None
    risk_alert_threshold: float | None = None
