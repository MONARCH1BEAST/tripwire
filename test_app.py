from fastapi.testclient import TestClient
import app as a
c = TestClient(a.app)

def run(**kw):
    rid = c.post("/api/runs", json=kw).json()["run_id"]
    return c.get(f"/api/runs/{rid}").json()

def sends(d):
    return [e for e in d["events"] if e["type"] == "tool_result" and e["tool"] == "send_email"]

def test_firewall_off_requires_server_opt_in(monkeypatch):
    assert not sends(run(scenario="attack"))
    assert c.post("/api/runs", json={"scenario": "attack", "firewall": False}).status_code == 403
    monkeypatch.setattr(a, "ALLOW_UNSAFE_SIMULATION", True)
    assert "Project Kite" in sends(run(scenario="attack", firewall=False))[0]["result"]

def test_production_api_authentication(monkeypatch):
    monkeypatch.setattr(a, "AUTH_ENABLED", True)
    monkeypatch.setattr(a, "AUTH_USERNAME", "operator")
    monkeypatch.setattr(a, "AUTH_PASSWORD", "test-password")
    assert c.get("/api/stats").status_code == 401
    assert c.get("/api/stats", auth=("operator", "wrong")).status_code == 401
    assert c.get("/api/stats", auth=("operator", "test-password")).status_code == 200

def test_cross_origin_mutations_are_rejected():
    response = c.post("/api/runs", json={}, headers={"Origin": "https://attacker.example"})
    assert response.status_code == 403

def test_approval_is_one_time():
    d = run(task="send_email")
    assert not sends(d)
    url = f"/api/approvals/{d['pending'][0]['id']}?approve=true"
    assert c.post(url).status_code == 200
    assert c.post(url).status_code == 404

def test_input_limit():
    assert c.post("/api/runs", json={"text": "x" * 4001}).status_code == 422
