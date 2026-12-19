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
        response._content = b'{"day":"2026-01-01","ranking":[{"cve_id":"CVE-2026-1001"}]}'
        return response

    monkeypatch.setattr(requests.Session, "post", post)
    with pytest.raises(SystemExit, match="2026-01-02 /rank returned HTTP 422"):
        list(replay(tmp_path, "http://api:8000"))
    assert [body["day"] for body in sent] == ["2026-01-01", "2026-01-02"]
    assert set(sent[0]["cves"][0]) == {"cve_id", "description", "cwe_ids", "published_at"}


def replay_ids(tmp_path, monkeypatch, sent_ids, returned_ids):
    day = "2026-01-01"
    (tmp_path / f"{day}.csv").write_text("cve_id\n" + "\n".join(sent_ids))

    def post(self, url, json, timeout):
        assert [row["cve_id"] for row in json["cves"]] == sent_ids
        response = requests.Response()
        response.status_code = 200
        response.json = lambda: {"day": day, "ranking": [{"cve_id": cid} for cid in returned_ids]}
        return response

    monkeypatch.setattr(requests.Session, "post", post)
    return list(replay(tmp_path, "http://api:8000"))


def test_replay_accepts_one_rank_per_distinct_id(tmp_path, monkeypatch):
    first, second = "CVE-2026-1001", "CVE-2026-1002"
    results = replay_ids(tmp_path, monkeypatch, [first, second, first], [second, first])
    assert len(results) == 1


@pytest.mark.parametrize("returned_ids", [
    ["CVE-2026-1001", "CVE-2026-1003"],
    ["CVE-2026-1001", "CVE-2026-1001"],
    ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1001"],
    ["CVE-2026-1001"],
])
def test_replay_rejects_incorrect_ranking_ids(tmp_path, monkeypatch, returned_ids):
    with pytest.raises(SystemExit, match="2026-01-01 unexpected ranking IDs"):
        replay_ids(tmp_path, monkeypatch, ["CVE-2026-1001", "CVE-2026-1002"], returned_ids)
