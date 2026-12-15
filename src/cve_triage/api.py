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


    model = get_model()
    model_version = "v0"

    if valid_records:
        df = pd.DataFrame(valid_records)

        if "cwe_ids" not in df.columns:
            df["cwe_ids"] = ""

        if model is not None:
            p_critical, p_high = predict_proba(model, df)

            ranked = rank_day(
                df, p_critical, p_high, spec
            )

            model_version = "production"

        else:
            ranked = rank_v0(df, spec)
            ranked["score"] = None

        ranking = ranked.to_dict(orient="records")

    else:
        ranking = []

        def publication_key(cve):
            value = cve.get("published_at")

            timestamp = pd.to_datetime(
                value if isinstance(value, str) else None,
                errors="coerce",
                utc=True
            )
            if pd.isna(timestamp):
                return pd.Timestamp.max.tz_localize("UTC")
            
            return timestamp

    invalid_records.sort(key=publication_key)

    invalid_ranking = []

    for cve in invalid_records:
        invalid_ranking.append({
            "cve_id": cve["cve_id"],
            "score": None,
            "reasons": ["invalid record"]
        })

    priority_ids = {
        cve["cve_id"]
        for cve in valid_records
        if is_never_wait(cve.get("cwe_ids"))
    }

    priority_ranking = []
    normal_ranking = []

    for record in ranking:
        if record["cve_id"] in priority_ids:
            priority_ranking.append(record)
        else:
            normal_ranking.append(record)

    ranking = (
        priority_ranking
        + invalid_ranking
        + normal_ranking
    )

    for position, record in enumerate(ranking, start=1):
        record["rank"] = position
        record["within_capacity"] = position <= request.capacity

    return {
        "day": request.day,
        "capacity": request.capacity,
        "model_version": model_version,
        "ranking": ranking
    }