
import os
import re
import logging
import mlflow
import mlflow.sklearn
import pandas as pd

from contextlib import asynccontextmanager
from mlflow.tracking import MlflowClient
from datetime import date
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cve_triage.config import (
    load_config,
    load_features,
    feature_columns
)

from cve_triage.train import predict_proba

from cve_triage.ranking import (
    rank_day,
    rank_v0,
    never_wait_cwes,
    is_never_wait
)


cfg = load_config()
spec = load_features()

logger = logging.getLogger(__name__)

ID_COL = spec["id"]
TIME_COL = spec["time"]
TEXT_COL = spec["features"]["text"][0]

ALLOWED_COLUMNS = {
    ID_COL,
    TIME_COL,
    "cwe_ids",
    *feature_columns(spec)
}

mlflow.set_tracking_uri(
    os.getenv(
        "MLFLOW_TRACKING_URI",
        cfg["mlflow"]["tracking_uri"]
    )
)

MODEL_NAME = cfg["model"]["name"]
MODEL_URI = f"models:/{MODEL_NAME}@production"

model = None
loaded_model_version = "v0"


@asynccontextmanager
async def lifespan(app: FastAPI):
    global model, loaded_model_version

    try:
        client = MlflowClient()

        version = client.get_model_version_by_alias(
            MODEL_NAME,
            "production"
        )

        model = mlflow.sklearn.load_model(
            f"models:/{MODEL_NAME}/{version.version}"
        )

        loaded_model_version = str(version.version)

    except Exception:
        logger.exception("Model loading failed")

        model = None
        loaded_model_version = "v0"

    yield


app = FastAPI(
    title="CVE Triage Assistant",
    lifespan=lifespan
)


class RankRequest(BaseModel):
    day: date
    capacity: int = cfg["capacity"]["k_per_day"]
    cves: list[dict]


def get_model():
    return model


@app.get("/health")
def health():

    if get_model() is None:
        return {
            "status": "fallback",
            "model_version": "v0"
        }

    return {
        "status": "ok",
        "model_version": loaded_model_version
    }


def is_invalid_record(cve):

    cve_id = cve.get(ID_COL)
    description = cve.get(TEXT_COL)
    published_at = cve.get(TIME_COL)

    if not isinstance(cve_id, str):
        return True

    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        return True

    if not isinstance(description, str):
        return True

    if not description.strip():
        return True

    if not isinstance(published_at, str):
        return True

    if pd.isna(pd.to_datetime(
        published_at,
        errors="coerce",
        utc=True
    )):
        return True

    return False


def publication_key(cve):

    value = cve.get(TIME_COL)

    timestamp = pd.to_datetime(
        value if isinstance(value, str) else None,
        errors="coerce",
        utc=True
    )

    if pd.isna(timestamp):
        return pd.Timestamp.max.tz_localize("UTC")

    return timestamp


def build_reasons(cve, fallback):

    reasons = [
        f"never-wait {cwe}"
        for cwe in never_wait_cwes(
            cve.get("cwe_ids")
        )
    ]

    if fallback:
        reasons.append("publication order")
    else:
        reasons.append("predicted critical probability")

    return reasons[:3]


@app.post("/rank")
def rank(request: RankRequest):

    valid_records = []
    invalid_records = []

    for cve in request.cves:

        if ID_COL not in cve or cve[ID_COL] is None:
            raise HTTPException(
                status_code=422,
                detail=f"Missing {ID_COL}"
            )

        if is_invalid_record(cve):
            invalid_records.append(cve)

        else:
            filtered = {
                key: value
                for key, value in cve.items()
                if key in ALLOWED_COLUMNS
            }

            filtered[TIME_COL] = publication_key(cve)

            valid_records.append(filtered)

    active_model = get_model()

    fallback = active_model is None

    model_version = (
        "v0" if fallback else loaded_model_version
    )

    ranking = []

    if valid_records:

        df = pd.DataFrame(valid_records)

        if "cwe_ids" not in df.columns:
            df["cwe_ids"] = ""

        for column in feature_columns(spec):

            if column not in df.columns:
                if column in spec["features"]["numeric"]:
                    df[column] = float("nan")
                else:
                    df[column] = ""

        if not fallback:

            try:
                p_critical, p_high = predict_proba(
                    active_model, df
                )

                ranked = rank_day(
                    df,
                    p_critical,
                    p_high,
                    spec
                )

            except Exception:
                logger.exception("Model prediction failed")

                fallback = True
                model_version = "v0"

        if fallback:

            ranked = rank_v0(df, spec)
            ranked["score"] = None

        ranking = ranked.to_dict(orient="records")

    records_by_id = {
        cve[ID_COL]: cve
        for cve in valid_records
    }

    priority_ranking = []
    normal_ranking = []

    for record in ranking:

        cve = records_by_id[record[ID_COL]]

        record["reasons"] = build_reasons(
            cve,
            fallback
        )

        if is_never_wait(cve.get("cwe_ids")):
            priority_ranking.append(record)
        else:
            normal_ranking.append(record)

    invalid_records.sort(key=publication_key)

    invalid_ranking = []

    for cve in invalid_records:

        invalid_ranking.append({
            ID_COL: cve[ID_COL],
            "score": None,
            "reasons": ["invalid record"]
        })

    ranking = (
        priority_ranking
        + invalid_ranking
        + normal_ranking
    )

    for position, record in enumerate(
        ranking, start=1
    ):

        record["rank"] = position

        record["within_capacity"] = (
            position <= request.capacity
        )

    return {
        "day": request.day,
        "model_version": model_version,
        "fallback": fallback,
        "ranking": ranking
    }
