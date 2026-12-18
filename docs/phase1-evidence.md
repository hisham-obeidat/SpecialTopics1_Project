# Phase 1 evidence

Recorded on 18 December 2026 with the local tracking address `sqlite:///mlflow.db`.

## MLflow list of runs

Three validation runs compare values of `C`; the fourth is the final run, registered as `cve-triage`.

![MLflow list of runs](images/phase1-mlflow-runs.png)

| Run | C | Evaluated on | Critical-capture@40 |
|---|---:|---|---:|
| chill-hawk-632 | 0.3 | validation | 0.791 |
| fortunate-midge-951 | **1.0** | validation | **0.800** |
| nosy-croc-837 | 3.0 | validation | 0.784 |
| unruly-mink-444 | 1.0 | test | 0.750 |

## Registered model

![Registered model cve-triage](images/phase1-mlflow-model.png)
