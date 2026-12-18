FROM python:3.12-slim AS dependencies
WORKDIR /app
COPY pyproject.toml .
RUN --mount=type=secret,id=ca,target=/etc/ssl/certs/ca-certificates.crt python -c "import tomllib; print(*tomllib.load(open('pyproject.toml','rb'))['project']['dependencies'], sep=chr(10))" > /tmp/requirements.txt && \
    pip install --no-cache-dir -r /tmp/requirements.txt

FROM dependencies AS service
COPY src ./src
RUN --mount=type=secret,id=ca,target=/etc/ssl/certs/ca-certificates.crt pip wheel --no-cache-dir --no-deps --wheel-dir /dist . && \
    pip install --no-cache-dir --no-deps /dist/*.whl
COPY features.yaml config.yaml evaluate_served.py ./
CMD ["python", "-m", "uvicorn", "cve_triage.api:app", "--host", "0.0.0.0", "--port", "8000"]

FROM service AS batch
COPY artifacts/model.joblib /app/model/model.joblib

ARG MODEL_VERSION=cve-triage-1
ENV CVE_TRIAGE_MODEL=/app/model/model.joblib \
    CVE_TRIAGE_FEATURES=/app/features.yaml \
    CVE_TRIAGE_MODEL_VERSION=${MODEL_VERSION}

ENTRYPOINT ["python", "-m", "cve_triage.batch"]