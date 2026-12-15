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