import pytest
import requests

from replay import replay


def test_replay_filters_orders_and_stops(tmp_path, monkeypatch):
    for day in ("03", "01", "02"):
        (tmp_path / f"2026-01-{day}.csv").write_text(
            "cve_id,description,cwe_ids,published_at,severity,cvss_score,extra\n"
            f"CVE-2026-10{day},test,CWE-78,2026-01-{day},HIGH,8,private\n"
        )

    sent = []

    def post(self, url, json, timeout):
        sent.append(json)
        response = requests.Response()
        response.status_code = 422 if len(sent) == 2 else 200
        response._content = b'{"day":"2026-01-01","ranking":[{}]}'
        return response

    monkeypatch.setattr(requests.Session, "post", post)
    with pytest.raises(SystemExit, match="2026-01-02 /rank returned HTTP 422"):
        list(replay(tmp_path, "http://api:8000"))
    assert [body["day"] for body in sent] == ["2026-01-01", "2026-01-02"]
    assert set(sent[0]["cves"][0]) == {"cve_id", "description", "cwe_ids", "published_at"}
