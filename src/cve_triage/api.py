"""Serve one day's triage results using the model resolved at startup."""
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import date

import mlflow.sklearn
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

from cve_triage import storage
from cve_triage.config import feature_columns, load_config, load_features
from cve_triage.ranking import never_wait_cwes, rank_day
from cve_triage.train import predict_proba

log = logging.getLogger(__name__)
cfg = load_config()
spec = load_features()
allowed = {spec["id"], spec["time"], "cwe_ids", *feature_columns(spec)}


def load_production():
    mlflow.set_tracking_uri(os.getenv("MLFLOW_TRACKING_URI", cfg["mlflow"]["tracking_uri"]))
    name = cfg["model"]["name"]
    version = mlflow.MlflowClient().get_model_version_by_alias(name, "production").version
    # Pin the resolved version so an alias change cannot mislabel predictions.
    return mlflow.sklearn.load_model(f"models:/{name}/{version}"), f"{name}-{version}"


@asynccontextmanager
async def lifespan(app):
    app.state.persist = bool(os.getenv("PGHOST"))
    if app.state.persist:
        storage.initialize()
    try:
        app.state.model, app.state.version = load_production()
    except Exception:
        log.warning("Production model unavailable, using v0", exc_info=True)
        app.state.model, app.state.version = None, "v0"
    yield


app = FastAPI(title="CVE Triage Assistant", lifespan=lifespan)


class RankRequest(BaseModel):
    day: date
    capacity: int = cfg["capacity"]["k_per_day"]
    cves: list[dict]


@app.get("/health")
def health(request: Request):
    state = request.app.state
    return {"status": "fallback" if state.model is None else "ok", "model_version": state.version}


def partition(records):
    valid, invalid = [], []
    for record in records:
        cid = record.get("cve_id")
        if cid is None or cid == "":
            raise HTTPException(status_code=422, detail="Missing cve_id")
        description = record.get("description")
        raw = record.get("published_at")
        time = pd.to_datetime(raw, utc=True, errors="coerce") if isinstance(raw, str) else pd.NaT
        if (not isinstance(cid, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cid)
                or not isinstance(description, str) or not description.strip() or pd.isna(time)):
            invalid.append((time, cid))
            continue
        row = {key: value for key, value in record.items() if key in allowed}
        row["published_at"] = time
        row.setdefault("cwe_ids", "")
        valid.append(row)

    # Unknown publication times go last within the invalid group.
    invalid.sort(key=lambda pair: (pd.isna(pair[0]), pair[0], str(pair[1])))
    return pd.DataFrame(valid), invalid


def order_valid(day, model):
    if model is not None:
        try:
            critical, high = predict_proba(model, day)
            if not (np.isfinite(critical).all() and np.isfinite(high).all()):
                raise ValueError("Non-finite model scores")
            return rank_day(day, critical, high, spec), False
        except Exception:
            log.warning("Prediction failed, using v0 for this request", exc_info=True)
    # Tied probabilities preserve never-wait priority and use v0's time/ID order.
    zeros = np.zeros(len(day))
    return rank_day(day, zeros, zeros, spec), True


@app.post("/rank")
def rank(payload: RankRequest, request: Request):
    state = request.app.state
    day, invalid = partition(payload.cves)
    fallback = state.model is None
    urgent, regular = [], []
    if not day.empty:
        ranked, fallback = order_valid(day, state.model)
        rules = {row.cve_id: never_wait_cwes(row.cwe_ids) for row in day.itertuples()}
        for row in ranked.itertuples():
            reasons = [f"never-wait {cwe}" for cwe in rules[row.cve_id][:3]]
            group = urgent if reasons else regular
            group.append({"cve_id": row.cve_id, "score": None if fallback else row.score,
                          "reasons": reasons or ["publication order" if fallback else "critical probability"]})

    broken = [{"cve_id": cid, "score": None, "reasons": ["invalid record"]} for _, cid in invalid]
    ranking = urgent + broken + regular
    for position, item in enumerate(ranking, 1):
        item.update(rank=position, within_capacity=position <= payload.capacity)
    result = {"day": payload.day, "model_version": "v0" if fallback else state.version,
            "fallback": fallback, "ranking": ranking}
    if state.persist:
        storage.save_ranking(result)
    return result
