from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from cve_triage import api
from cve_triage.ranking import rank_day
from cve_triage.train import predict_proba


@pytest.fixture
def payload():
    path = Path(api.cfg["data"]["day_sample"])
    if not path.exists():
        path = Path(__file__).parent / "data" / "sample.csv"
    frame = pd.read_csv(path, dtype=str, keep_default_na=False, nrows=10)
    rows = frame[[col for col in frame if col in api.allowed]].to_dict("records")
    # The checked-in sample spans multiple days. Make one deterministic test day.
    for i, row in enumerate(rows):
        row.update(published_at=f"2026-03-04T{9-i:02d}:00:00Z", cwe_ids="CWE-89")
    rows[0]["cwe_ids"] = "CWE-502"
    return {"day": "2026-03-04", "capacity": 3, "cves": rows}


@pytest.fixture
def client(monkeypatch, trained):
    monkeypatch.setattr(api, "load_production", lambda: (trained, "cve-triage-7"))
    with TestClient(api.app) as service:
        yield service


def test_valid_day(client, payload, trained, spec):
    day = pd.DataFrame(payload["cves"])
    expected = rank_day(day, *predict_proba(trained, day), spec)
    response = client.post("/rank", json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result["fallback"] is False
    assert result["model_version"] == "cve-triage-7"
    rows = result["ranking"]
    assert rows[0]["reasons"] == ["never-wait CWE-502"]
    assert [r["cve_id"] for r in rows] == expected.cve_id.tolist()
    assert [r["score"] for r in rows] == pytest.approx(expected.score.tolist())
    assert [r["rank"] for r in rows] == list(range(1, 11))
    assert [r["within_capacity"] for r in rows] == [True] * 3 + [False] * 7
    assert all(len(r["reasons"]) <= 3 for r in rows)


def test_invalid_records(client, payload):
    first = payload["cves"][0]
    payload["cves"].extend([
        dict(first, cve_id="CVE-2026-1234", published_at="bad"),
        dict(first, cve_id="CVE-XYZ"),
        dict(payload["cves"][1], cve_id="CVE-2026-5678", description=""),
    ])
    response = client.post("/rank", json=payload)
    assert response.status_code == 200
    rows = response.json()["ranking"]
    assert len(rows) == 13 and rows[0]["cve_id"] == first["cve_id"]
    assert [r["cve_id"] for r in rows[1:4]] == ["CVE-2026-5678", "CVE-XYZ", "CVE-2026-1234"]
    assert all(r["score"] is None and r["reasons"] == ["invalid record"] for r in rows[1:4])


def test_missing_model(monkeypatch, tmp_path, payload):
    monkeypatch.setenv("MLFLOW_TRACKING_URI", tmp_path.as_uri())
    monkeypatch.setitem(api.cfg["model"], "name", "missing-model")
    previous = api.mlflow.get_tracking_uri()
    try:
        with TestClient(api.app) as service:
            response = service.post("/rank", json=payload)
            assert response.status_code == 200
            result = response.json()
            assert result["fallback"] and result["model_version"] == "v0"
            records = payload["cves"]
            expected = records[:1] + records[:0:-1]
            assert [r["cve_id"] for r in result["ranking"]] == [r["cve_id"] for r in expected]
    finally:
        api.mlflow.set_tracking_uri(previous)


def test_health(monkeypatch, trained):
    for model, version, status in [(trained, "cve-triage-7", "ok"), (None, "v0", "fallback")]:
        monkeypatch.setattr(api, "load_production", lambda: (model, version))
        with TestClient(api.app) as service:
            response = service.get("/health")
            assert response.status_code == 200
            assert response.json() == {"status": status, "model_version": version}


def test_prediction_failure_and_input_filter(client, payload, monkeypatch):
    seen = []

    def fail(model, day):
        seen.extend(day.columns)
        raise RuntimeError("unavailable")

    payload["cves"][0].update(severity="HIGH", cvss_score=8)
    monkeypatch.setattr(api, "predict_proba", fail)
    result = client.post("/rank", json=payload).json()
    assert seen and set(seen) <= api.allowed
    assert result["fallback"] and result["model_version"] == "v0"
    assert len(result["ranking"]) == 10
    assert all(row["score"] is None for row in result["ranking"])


def test_repeated_id_appears_once(client, payload):
    first = payload["cves"][1]
    payload["cves"].extend([dict(first, cwe_ids="CWE-78"), dict(first, description="")])
    rows = client.post("/rank", json=payload).json()["ranking"]
    assert len(rows) == 10
    row = next(r for r in rows if r["cve_id"] == first["cve_id"])
    assert row["reasons"] == ["never-wait CWE-78"] and row["score"] is not None


@pytest.mark.parametrize("capacity", [None, "many"])
def test_bad_capacity_uses_config(client, payload, capacity):
    response = client.post("/rank", json=dict(payload, capacity=capacity))
    assert response.status_code == 200
    assert all(r["within_capacity"] for r in response.json()["ranking"])


def test_required_fields(client, payload):
    for body in [{"day": payload["day"]}, {"cves": []}, dict(payload, cves=[{}])]:
        assert client.post("/rank", json=body).status_code == 422


@pytest.mark.parametrize("fallback", [True, False])
def test_persist_response(monkeypatch, trained, payload, fallback):
    events = []
    monkeypatch.setenv("PGHOST", "db")
    monkeypatch.setattr(api.storage, "initialize", lambda: events.append("init"))
    monkeypatch.setattr(api.storage, "save_ranking", lambda result, id_col: events.append(result))
    model = (None, "v0") if fallback else (trained, "cve-triage-7")
    monkeypatch.setattr(api, "load_production", lambda: model)
    with TestClient(api.app) as service:
        assert service.post("/rank", json={}).status_code == 422
        result = service.post("/rank", json=payload).json()
    init, saved = events
    assert init == "init"
    assert saved["fallback"] is fallback
    assert dict(saved, day=str(saved["day"])) == result
