def test_blocklist_export_for_firewall(client):
    client.post("/api/block", json={"ip": "198.51.100.66", "reason": "uji blocklist"})

    nginx = client.get("/api/blocklist.txt")
    assert nginx.status_code == 200
    assert "deny 198.51.100.66;" in nginx.text

    plain = client.get("/api/blocklist.txt", params={"format": "plain"})
    assert "198.51.100.66" in plain.text.splitlines()

    client.post("/api/unblock", json={"ip": "198.51.100.66"})
    assert "198.51.100.66" not in client.get("/api/blocklist.txt").text


def test_mitre_catalog_marks_observed_techniques(client):
    payload = client.get("/api/mitre").json()
    assert payload["catalog_size"] >= 20
    assert all({"id", "name", "tactic", "observed"} <= set(item) for item in payload["techniques"])
    assert any(item["observed"] for item in payload["techniques"])
