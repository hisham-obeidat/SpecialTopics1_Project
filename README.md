# CVE Triage Assistant

Ranks each day's new CVEs so the most severe are reviewed first. The score is an estimate for prioritization, not a CVSS score.

## Team

- Hamzeh Abujumaa
- Hisham Obeidat

## Docker image

`hamzehabujumaa/cve-triage:0.1.0` (public on Docker Hub, model version `cve-triage-2`)

## Install

Python 3.11 or 3.12 (the pinned libraries do not install on 3.13 or newer). Put the course files in `data/` (`cves_history.csv`, `day_sample.csv`, `check_submission.py`). This folder is not in Git.

```bash
python -m venv .venv
source .venv/Scripts/activate      # Windows Git Bash; on Mac/Linux: source .venv/bin/activate
pip install -e ".[dev]"
```

## Run the pipeline (one command)

validate → split → build features → train → evaluate, then log to MLflow (`sqlite:///mlflow.db`) and register the model as `cve-triage`:

```bash
python -m cve_triage.pipeline --register
```

This writes `reports/metrics.json` and `reports/eval_report.md`. While choosing settings, use the validation set only:

```bash
python -m cve_triage.pipeline --eval-on val
```

See the runs in MLflow with: `mlflow ui --backend-store-uri sqlite:///mlflow.db`

## Run the tests

```bash
python -m pytest -q
```

## Build and run the batch image

```bash
python -m cve_triage.pipeline --register          # creates artifacts/model.joblib
docker build --build-arg MODEL_VERSION=cve-triage-2 -t hamzehabujumaa/cve-triage:0.1.0 .
docker run --rm -v "$(pwd)/data:/data" hamzehabujumaa/cve-triage:0.1.0 \
  --input /data/day_sample.csv --output /data/ranked.csv
python data/check_submission.py data/ranked.csv
```

On Windows PowerShell, use `${PWD}` instead of `$(pwd)`. In Git Bash, prefix the run with `MSYS_NO_PATHCONV=1`.

## Results (test set: Nov–Dec 2025, K = 40)

| | v0 | Model |
|---|---|---|
| Critical-capture@K | 0.419 | 0.750 |
| HC-capture@K | 0.309 | 0.413 |

The model uses `C = 1.0`, chosen on the validation set. The targets in `config.yaml` were set from the validation set; see `docs/model_card.md`.

## Documents

[Final report](docs/report.md), [model card](docs/model_card.md), [Phase 1 evidence](docs/phase1-evidence.md), [Phase 2 evidence](docs/phase2-evidence.md)

## Phase 2 service

Install the project as above. Copy `.env.example` to `.env` and fill in all three
values with a database name, a username and a new random password before first
startup. Keep this file private. PostgreSQL uses these values when creating
its volume. The API and MLflow ports are bound to the local machine.

```bash
docker compose up -d --build
docker compose ps
curl --retry 10 --retry-all-errors --retry-delay 2 -fsS http://127.0.0.1:8000/health
```

On a new volume the API uses v0 until a model is published. From the project
root, with the virtual environment active and the course history under `data/`,
run the pipeline against the Compose registry. Registration assigns the
production alias to the new version. The API resolves it once at startup.

```bash
MLFLOW_TRACKING_URI=http://127.0.0.1:5000 python -m cve_triage.pipeline --register
docker compose restart api
curl --retry 10 --retry-all-errors --retry-delay 2 -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/rank -H 'Content-Type: application/json' \
  -d '{"day":"2026-01-01","capacity":40,"cves":[{"cve_id":"CVE-2026-1234","description":"Example record","published_at":"2026-01-01T09:00:00Z","cwe_ids":"CWE-502"}]}'
```

Confirm health shows `ok` and the intended version before replay. Each POST
writes a new ranking in one transaction, including fallback responses. Rows
from the same request share a PostgreSQL transaction timestamp. Running the
API outside Compose without `PGHOST` disables database writes.

Empty the table before the final replay. This deletes all stored rankings:

```bash
docker compose exec db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "TRUNCATE ranked_cves"'
```

```bash
python replay.py --folder data/replay_days
docker compose exec db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT day, COUNT(*) FROM ranked_cves GROUP BY day ORDER BY day"'
```

After the replay, compare the stored rankings with the labels. This writes
`reports/served_report.md`. In Git Bash, prefix the command with `MSYS_NO_PATHCONV=1`.

```bash
docker compose run --rm --no-deps -v "./data/replay_days:/replay:ro" -v "./reports:/app/reports" \
  api python evaluate_served.py --folder /replay
```

To test fallback, run `docker compose stop mlflow` and `docker compose restart api`.
Check health for `fallback` and `v0`. Restore with `docker compose up -d --wait mlflow`
and `docker compose restart api`. Use `docker compose down` to stop the stack
while retaining both volumes. The default Dockerfile target still builds the
Phase 1 batch image.

If a Linux cloud proxy requires the host CA bundle for pip downloads, use
`docker compose -f compose.yaml -f compose.host-ca.yaml up -d --build`.
This mounts the host's trusted CA bundle only for build steps.
