import os
import re
import mlflow
import mlflow.sklearn
import pandas as pd

from datetime import date
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cve_triage.config import load_config, load_features
from cve_triage.train import predict_proba
from cve_triage.ranking import (
    rank_day,
    rank_v0,
    never_wait_cwes,
    is_never_wait
)

app = FastAPI(title="CVE Triage Assistant")

cfg = load_config()
spec = load_features()

mlflow.set_tracking_uri(
    os.getenv("MLFLOW_TRACKING_URI", cfg["mlflow"]["tracking_uri"])
)

MODEL_URI = f"models:/{cfg['model']['name']}@production"
class RankRequest(BaseModel):
    day: date
    capacity: int = cfg["capacity"]["k_per_day"]
    cves: list[dict]

def get_model():
    try:
        return mlflow.sklearn.load_model(MODEL_URI)
    except Exception:
        return None


@app.get("/health")
def health():
    model = get_model()

    if model is None:
        return {
            "status": "fallback",
            "model_version": "v0"
        }

    return {
        "status": "ok",
        "model_version": "production"
    }
    
def is_invalid_record(cve):
    cve_id = cve.get("cve_id")
    description = cve.get("description")
    published_at = cve.get("published_at")

    if not isinstance(cve_id, str):
        return True

    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        return True

    if not isinstance(description, str) or not description.strip():
        return True
    
    if not isinstance(published_at, str):
        return True

    if pd.isna(pd.to_datetime(
        published_at, errors="coerce", utc=True
    )):
        return True

    return False


@app.post("/rank")
def rank(request: RankRequest):

    valid_records = []
    invalid_records = []

    for cve in request.cves:

        if not cve.get("cve_id"):
            raise HTTPException(
                status_code=422,
                detail="Missing cve_id"
            )

        if is_invalid_record(cve):
            invalid_records.append(cve)
        else:
            valid_records.append(cve)

    return {
        "day": request.day,
        "capacity": request.capacity,
        "valid_records": valid_records,
        "invalid_records": invalid_records
    }