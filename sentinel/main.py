from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .config import settings
from .ingest import parse_lines
from .models import (BlockRequest, ConfigUpdate, Event, Feedback, IngestRequest,
                     SimulationRequest)
from .simulator import SCENARIOS, Simulator
from .store import Store

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

store = Store()
simulator = Simulator(store)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.simulator_enabled:
        simulator.start_thread()
    yield
    simulator.stop_thread()


app = FastAPI(title="ANAv AI Sentinel", version="1.0.0", lifespan=lifespan)


@app.middleware("http")
async def revalidate_dashboard(request, call_next):
    """Dashboard ikut berubah setiap rilis; jangan biarkan browser memakai salinan lama."""
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "version": app.version,
            "simulator": simulator.status()["running"]}


@app.get("/api/overview")
def overview() -> dict:
    snapshot = store.snapshot()
    snapshot["simulator"] = simulator.status()
    snapshot["config"] = {
        "auto_block_enabled": settings.auto_block_enabled,
        "risk_block_threshold": settings.risk_block_threshold,
        "risk_alert_threshold": settings.risk_alert_threshold,
    }
    return snapshot


@app.get("/api/events")
def events(limit: int = 50) -> list[dict]:
    return [event.model_dump(mode="json") for event in store.recent_events(min(limit, 500))]


@app.get("/api/detections")
def detections(limit: int = 40, min_risk: float = 0.0) -> list[dict]:
    items = store.recent_detections(min(limit, 200), min_risk)
    return [item.model_dump(mode="json") for item in items]


@app.get("/api/detections/{detection_id}")
def detection(detection_id: str) -> dict:
    found = store.get_detection(detection_id)
    if not found:
        raise HTTPException(status_code=404, detail="deteksi tidak ditemukan")
    return found.model_dump(mode="json")


@app.post("/api/ingest")
def ingest(payload: IngestRequest) -> dict:
    incoming: list[Event] = list(payload.events)
    skipped = 0
    if payload.lines:
        parsed, skipped = parse_lines(payload.lines, source=payload.source)
        incoming.extend(parsed)
    if not incoming:
        raise HTTPException(status_code=400, detail="tidak ada event yang bisa diproses")

    results = [store.ingest(event) for event in incoming]
    threats = [r for r in results if r.risk >= settings.risk_alert_threshold]
    return {
        "accepted": len(results),
        "skipped": skipped,
        "threats": len(threats),
        "max_risk": max((r.risk for r in results), default=0.0),
        "blocked": sorted({r.event.ip for r in results if r.blocked}),
    }


@app.post("/api/feedback")
def feedback(payload: Feedback) -> dict:
    found = store.get_detection(payload.detection_id)
    if not found:
        raise HTTPException(status_code=404, detail="deteksi tidak ditemukan")
    if payload.label not in ("confirmed", "false_positive"):
        raise HTTPException(status_code=400, detail="label tidak valid")
    result = store.engine.feedback(found, payload.label)
    store.record_feedback(payload.detection_id, payload.label)
    return {"detection": found.model_dump(mode="json"), **result}


@app.get("/api/blocks")
def blocks() -> list[dict]:
    return [entry.model_dump(mode="json") for entry in store.engine.responder.active()]


@app.post("/api/block")
def block(payload: BlockRequest) -> dict:
    entry = store.engine.responder.block(payload.ip, payload.reason, source="analyst",
                                         minutes=payload.minutes)
    store.sync_blocks()
    return entry.model_dump(mode="json")


@app.post("/api/unblock")
def unblock(payload: BlockRequest) -> dict:
    removed = store.engine.responder.unblock(payload.ip)
    store.sync_blocks()
    return {"ip": payload.ip, "unblocked": removed}


@app.get("/api/blocklist.txt", response_class=PlainTextResponse)
def blocklist(format: str = "nginx") -> str:
    """Daftar blokir siap konsumsi reverse proxy/firewall (nginx, atau IP mentah)."""
    entries = store.engine.responder.active()
    if format == "plain":
        return "\n".join(entry.ip for entry in entries) + ("\n" if entries else "")
    lines = ["# ANAv AI Sentinel blocklist — muat ulang berkala ke firewall/reverse proxy"]
    lines += [f"deny {entry.ip};" for entry in entries]
    return "\n".join(lines) + "\n"


@app.get("/api/audit")
def audit(limit: int = 40) -> list[dict]:
    return store.engine.responder.audit_log(min(limit, 200))


@app.get("/api/mitre")
def mitre() -> dict:
    from .engine.mitre import TACTIC_ORDER, TECHNIQUES

    observed = set(store.snapshot()["mitre_techniques"])
    techniques = [
        {"id": code, "name": name, "tactic": tactic, "observed": code in observed}
        for code, (name, tactic) in sorted(
            TECHNIQUES.items(), key=lambda item: (TACTIC_ORDER.index(item[1][1]), item[0])
        )
    ]
    return {"techniques": techniques, "observed": sorted(observed),
            "catalog_size": len(TECHNIQUES)}


@app.get("/api/rules")
def rules() -> list[dict]:
    from .engine.rules import RULES

    return [
        {"id": rule.id, "name": rule.name, "category": rule.category,
         "severity": rule.severity, "mitre": list(rule.mitre)}
        for rule in RULES
    ]


@app.post("/api/simulate")
def simulate(payload: SimulationRequest) -> dict:
    if payload.scenario not in SCENARIOS:
        raise HTTPException(status_code=400,
                            detail=f"skenario harus salah satu dari {SCENARIOS}")
    result = simulator.launch(payload.scenario, payload.intensity,
                              payload.duration_seconds)
    if not simulator.status()["running"]:
        simulator.start_thread()
    return result


@app.post("/api/simulate/stop")
def simulate_stop() -> dict:
    simulator.stop_all()
    return {"stopped": True}


@app.get("/api/simulate")
def simulate_status() -> dict:
    return {**simulator.status(), "scenarios": list(SCENARIOS)}


@app.post("/api/config")
def update_config(payload: ConfigUpdate) -> dict:
    if payload.auto_block_enabled is not None:
        settings.auto_block_enabled = payload.auto_block_enabled
    if payload.risk_block_threshold is not None:
        settings.risk_block_threshold = max(0.5, min(0.99, payload.risk_block_threshold))
    if payload.risk_alert_threshold is not None:
        settings.risk_alert_threshold = max(0.2, min(0.9, payload.risk_alert_threshold))
    return {
        "auto_block_enabled": settings.auto_block_enabled,
        "risk_block_threshold": settings.risk_block_threshold,
        "risk_alert_threshold": settings.risk_alert_threshold,
    }


@app.get("/api/report", response_class=PlainTextResponse)
def report() -> str:
    snapshot = store.snapshot()
    detections = store.recent_detections(15)
    lines = [
        "# Laporan Insiden — ANAv AI Sentinel",
        "",
        f"Status perlindungan: **{snapshot['protection']['status']}**",
        f"Event dianalisis: {snapshot['events_total']}",
        f"Ancaman terdeteksi: {snapshot['threats_total']}",
        f"IP diblokir aktif: {snapshot['blocked_ips']}",
        f"Akurasi model (holdout): {snapshot['model']['holdout_accuracy']:.2%}",
        "",
        "## Deteksi terbaru",
        "",
    ]
    for item in detections:
        rules = ", ".join(hit.name for hit in item.rules) or "anomali perilaku"
        lines.append(
            f"- `{item.ts:%Y-%m-%d %H:%M:%S}` {item.event.ip} "
            f"{item.event.method} {item.event.path[:60]} — risiko {item.risk:.2f} "
            f"({item.verdict}) — {rules}"
        )
    lines += ["", "## Teknik MITRE ATT&CK teramati", "",
              ", ".join(snapshot["mitre_techniques"]) or "-", ""]
    return "\n".join(lines)


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    if not (WEB_DIR / "index.html").is_file():
        raise HTTPException(status_code=503, detail=f"dashboard tidak ditemukan di {WEB_DIR}")
    return FileResponse(WEB_DIR / "index.html")


if WEB_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")
