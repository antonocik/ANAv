def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_overview_has_ai_and_protection_state(client):
    payload = client.get("/api/overview").json()
    assert payload["model"]["kind"].startswith("logistic-regression")
    assert 0.0 <= payload["model"]["holdout_accuracy"] <= 1.0
    assert payload["protection"]["status"] in ("protected", "defending", "attention")
    assert len(payload["timeline"]) == 30


def test_ingest_detects_attack_from_raw_log(client):
    line = ('203.0.113.77 - - [12/May/2026:10:22:31 +0000] "GET /download?file='
            '../../../../etc/passwd HTTP/1.1" 200 900 "-" "Nikto/2.5.0"')
    response = client.post("/api/ingest", json={"lines": line})
    assert response.status_code == 200
    body = response.json()
    assert body["accepted"] == 1
    assert body["threats"] == 1
    assert body["max_risk"] >= 0.55
    assert "203.0.113.77" in body["blocked"]


def test_detections_endpoint_exposes_explanation(client):
    items = client.get("/api/detections", params={"min_risk": 0.5}).json()
    assert items
    latest = items[0]
    assert latest["rules"]
    assert latest["narrative"]
    assert latest["recommended_action"]
    assert 0.0 <= latest["model_probability"] <= 1.0
    assert "features" not in latest


def test_ingest_rejects_empty_payload(client):
    assert client.post("/api/ingest", json={}).status_code == 400


def test_block_and_unblock(client):
    blocked = client.post("/api/block", json={"ip": "198.51.100.250", "reason": "uji"})
    assert blocked.status_code == 200
    assert blocked.json()["ip"] == "198.51.100.250"
    assert "198.51.100.250" in [entry["ip"] for entry in client.get("/api/blocks").json()]

    removed = client.post("/api/unblock", json={"ip": "198.51.100.250"})
    assert removed.json()["unblocked"] is True


def test_feedback_teaches_model(client):
    detections = client.get("/api/detections", params={"limit": 5}).json()
    target = detections[0]
    response = client.post("/api/feedback",
                           json={"detection_id": target["id"], "label": "confirmed"})
    assert response.status_code == 200
    body = response.json()
    assert body["detection"]["label"] == "confirmed"
    assert body["model_version"].startswith("lr-")


def test_feedback_rejects_unknown_detection(client):
    response = client.post("/api/feedback",
                           json={"detection_id": "tidak-ada", "label": "confirmed"})
    assert response.status_code == 404


def test_simulate_rejects_unknown_scenario(client):
    response = client.post("/api/simulate", json={"scenario": "nuklir"})
    assert response.status_code == 400


def test_simulate_accepts_known_scenario(client):
    response = client.post("/api/simulate",
                           json={"scenario": "sqli", "intensity": 1, "duration_seconds": 5})
    assert response.status_code == 200
    assert response.json()["scenario"] == "sqli"
    client.post("/api/simulate/stop")


def test_report_is_markdown(client):
    response = client.get("/api/report")
    assert response.status_code == 200
    assert response.text.startswith("# Laporan Insiden")


def test_rules_catalog_has_mitre(client):
    rules = client.get("/api/rules").json()
    assert len(rules) >= 15
    assert all(rule["mitre"] for rule in rules)


def test_index_page_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "ANAv" in response.text
