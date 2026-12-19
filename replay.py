"""Send course replay days to a running ranking service without labels."""
import argparse
import csv
from datetime import date
from pathlib import Path

import requests

from cve_triage.config import feature_columns, load_config, load_features


def read_day(path, spec):
    allowed = {spec["id"], spec["time"], "cwe_ids", *feature_columns(spec)}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return [{key: value for key, value in row.items() if key in allowed}
                for row in csv.DictReader(stream)]


def replay(folder, url):
    spec = load_features()
    capacity = load_config()["capacity"]["k_per_day"]
    files = sorted(folder.glob("*.csv"))
    if not files:
        raise SystemExit(f"No replay CSV files found in {folder}")
    with requests.Session() as session:
        for path in files:
            day = date.fromisoformat(path.stem).isoformat()
            records = read_day(path, spec)
            try:
                response = session.post(
                    url.rstrip("/") + "/rank", timeout=60,
                    json={"day": day, "capacity": capacity, "cves": records},
                )
            except requests.RequestException as exc:
                raise SystemExit(f"{day} request failed: {exc}") from exc
            if response.status_code != 200:
                raise SystemExit(f"{day} /rank returned HTTP {response.status_code}: {response.text[:300]}")
            result = response.json()
            if result["day"] != day:
                raise SystemExit(f"{day} unexpected response day")
            # The service ranks each distinct ID once, even for repeated input rows.
            id_col = spec["id"]
            expected = {row[id_col] for row in records}
            ranked = [row.get(id_col) for row in result["ranking"]]
            if len(ranked) != len(expected) or set(ranked) != expected:
                raise SystemExit(f"{day} unexpected ranking IDs: expected one rank per distinct {id_col}")
            yield day, records, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, default=Path("data/replay_days"))
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    for day, _, result in replay(args.folder, args.url):
        print(day, len(result["ranking"]), result["model_version"], f"fallback={result['fallback']}", flush=True)


if __name__ == "__main__":
    main()
