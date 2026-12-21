"""Kontrak dashboard: apa yang dilihat analis harus tetap ada setelah redesign."""

from __future__ import annotations

from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "sentinel" / "web"


def test_index_served_with_required_regions(client):
    response = client.get("/")
    assert response.status_code == 200
    html = response.text

    for marker in (
        'id="status-cluster"',      # status perlindungan
        'id="hero"',                # ringkasan postur
        'id="kpi-row"',             # angka kunci
        'id="timeline-chart"',      # grafik 30 menit
        'id="detections-table"',    # tabel deteksi
        'id="drawer"',              # panel detail
        'id="blocks-table"',        # blokir
        'id="rule-grid"',           # aturan + MITRE
        'id="ingest-form"',         # uji pipeline
        'id="shortcuts-modal"',     # pintasan
    ):
        assert marker in html, f"dashboard kehilangan {marker}"


def test_dashboard_is_navigable_and_accessible(client):
    html = client.get("/").text
    assert 'aria-label="Navigasi utama"' in html
    assert html.count("aria-current") >= 1
    assert 'class="skip-link"' in html
    assert 'role="dialog"' in html
    assert html.count('data-view="') == 5


def test_static_assets_are_served(client):
    css = client.get("/static/styles.css")
    js = client.get("/static/app.js")
    assert css.status_code == 200 and "--accent" in css.text
    assert js.status_code == 200 and "renderOverview" in js.text


def test_dashboard_is_revalidated(client):
    """Rilis baru tidak boleh tertahan cache browser."""
    for path in ("/", "/static/app.js"):
        headers = client.get(path).headers
        assert "no-cache" in headers.get("cache-control", "")


def test_assets_referenced_by_index_exist():
    html = (WEB / "index.html").read_text()
    for name in ("styles.css", "app.js"):
        assert f"/static/{name}" in html
        assert (WEB / name).is_file()


def test_simulate_endpoint_exposes_scenario_catalog(client):
    payload = client.get("/api/simulate").json()
    assert "scenarios" in payload
    assert "mixed" in payload["scenarios"]
    assert payload["scenarios"] == sorted(payload["scenarios"], key=payload["scenarios"].index)


def test_overview_feeds_every_dashboard_panel(client):
    payload = client.get("/api/overview").json()
    for key in ("events_total", "threats_total", "blocked_ips", "timeline",
                "top_attackers", "verdicts", "model", "baseline", "protection"):
        assert key in payload, f"overview kehilangan {key}"
    assert len(payload["timeline"]) == 30
    assert {"minute", "events", "threats"} <= set(payload["timeline"][0])
