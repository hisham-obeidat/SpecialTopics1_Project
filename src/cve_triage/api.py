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
from pydantic import BaseModel, field_validator

from cve_triage import storage
from cve_triage.config import feature_columns, load_config, load_features
from cve_triage.ranking import CWE_COLUMN, never_wait_cwes, rank_day
from cve_triage.train import predict_proba

log = logging.getLogger(__name__)
cfg = load_config()
spec = load_features()
ID, TIME, TEXT = spec["id"], spec["time"], spec["features"]["text"][0]
allowed = {ID, TIME, CWE_COLUMN, *feature_columns(spec)}


def load_production():
    mlflow.set_tracking_uri(os.getenv("MLFLOW_TRACKING_URI", cfg["mlflow"]["tracking_uri"]))
    name = cfg["model"]["name"]
    version = mlflow.MlflowClient().get_model_version_by_alias(name, "production").version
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

    @field_validator("capacity", mode="before")
    @classmethod
    def default_bad_capacity(cls, value):
        """Only day, cves and the CVE ID may cause a 422, so a bad capacity uses config.yaml."""
        try:
            return max(int(value), 0)
        except (TypeError, ValueError, OverflowError):
            return cfg["capacity"]["k_per_day"]


@app.get("/health")
def health(request: Request):
    state = request.app.state
    return {"status": "fallback" if state.model is None else "ok", "model_version": state.version}


def partition(records):
    """Split records into valid rows and invalid (time, ID) pairs, each ID once.
    If an ID is repeated, prefer a valid record, then a never-wait one, then the first."""
    valid, invalid = {}, {}
    for record in records:
        cid = record.get(ID)
        if cid is None or cid == "":
            raise HTTPException(status_code=422, detail=f"Missing {ID}")
        description = record.get(TEXT)
        raw = record.get(TIME)
        time = pd.to_datetime(raw, utc=True, errors="coerce") if isinstance(raw, str) else pd.NaT
        if (not isinstance(cid, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cid)
                or not isinstance(description, str) or not description.strip() or pd.isna(time)):
            invalid.setdefault(str(cid), (time, cid))
            continue
        row = {key: value for key, value in record.items() if key in allowed}
        row[TIME] = time
        row.setdefault(CWE_COLUMN, "")
        kept = valid.get(cid)
        if kept is None or (never_wait_cwes(row[CWE_COLUMN]) and not never_wait_cwes(kept[CWE_COLUMN])):
            valid[cid] = row

    broken = [pair for key, pair in invalid.items() if key not in valid]
    broken.sort(key=lambda pair: (pd.isna(pair[0]), pair[0], str(pair[1])))
    return pd.DataFrame(list(valid.values())), broken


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
        rules = {cid: never_wait_cwes(cwes) for cid, cwes in zip(day[ID], day[CWE_COLUMN])}
        for cid, score in zip(ranked[ID], ranked["score"]):
            reasons = [f"never-wait {cwe}" for cwe in rules[cid][:3]]
            group = urgent if reasons else regular
            group.append({ID: cid, "score": None if fallback else score,
                          "reasons": reasons or ["publication order" if fallback else "critical probability"]})

    broken = [{ID: cid, "score": None, "reasons": ["invalid record"]} for _, cid in invalid]
    ranking = urgent + broken + regular
    for position, item in enumerate(ranking, 1):
        item.update(rank=position, within_capacity=position <= payload.capacity)
    result = {"day": payload.day, "model_version": "v0" if fallback else state.version,
            "fallback": fallback, "ranking": ranking}
    if state.persist:
        storage.save_ranking(result, ID)
    return result
