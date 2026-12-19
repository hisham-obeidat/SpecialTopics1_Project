# Phase 2 evidence

Text results were recorded on 18 December 2026 and the terminal screenshots on 19 December 2026.

## `docker compose ps`

![docker compose ps](images/phase2-compose-ps.png)

```text
NAME                              IMAGE                           SERVICE   STATUS                    PORTS
specialtopics1_project-api-1      specialtopics1_project-api      api       Up 27 minutes             127.0.0.1:8000->8000/tcp
specialtopics1_project-db-1       postgres:16.10-alpine           db        Up 27 minutes (healthy)   5432/tcp
specialtopics1_project-mlflow-1   specialtopics1_project-mlflow   mlflow    Up 27 minutes (healthy)   127.0.0.1:5000->5000/tcp
```

## Model with alias `production` in MLflow

![Model version 1 with the production alias](images/phase2-mlflow-production.png)

## A `/rank` call

The screenshot shows a small example day with three made-up CVEs and capacity 2. Its rows were deleted from `ranked_cves` afterwards.

![A /rank call](images/phase2-rank.png)

We also sent a full replay day. All 142 CVEs of 2026-03-04 were sent with capacity 40. The call returned status 200; the first two and the last CVE are shown. The complete order is identical to the ranking stored in `ranked_cves` for that day.

```json
{"day": "2026-03-04", "model_version": "cve-triage-1", "fallback": false,
 "ranking": [
  {"cve_id": "CVE-2026-20131", "score": 0.6036223686017844, "reasons": ["never-wait CWE-502"], "rank": 1, "within_capacity": true},
  {"cve_id": "CVE-2026-20008", "score": 0.23694228403170645, "reasons": ["never-wait CWE-78"], "rank": 2, "within_capacity": true},
  "...",
  {"cve_id": "CVE-2026-22760", "score": 0.0002549531353456859, "reasons": ["critical probability"], "rank": 142, "within_capacity": false}]}
```

## A fallback response

We stopped `mlflow`, restarted `api` and sent the same example day. Its rows were deleted afterwards.

![A fallback response](images/phase2-fallback.png)

The full day 2026-03-04 was also sent to a service container whose MLflow address does not exist. `GET /health` returned `{"status":"fallback","model_version":"v0"}`, and `/rank` returned status 200:

```json
{"day": "2026-03-04", "model_version": "v0", "fallback": true,
 "ranking": [
  {"cve_id": "CVE-2026-20008", "score": null, "reasons": ["never-wait CWE-78"], "rank": 1, "within_capacity": true},
  {"cve_id": "CVE-2026-20131", "score": null, "reasons": ["never-wait CWE-502"], "rank": 2, "within_capacity": true},
  "...",
  {"cve_id": "CVE-2025-41257", "score": null, "reasons": ["publication order"], "rank": 142, "within_capacity": false}]}
```

The two calls for 2026-03-04 used containers without a database connection, so the final replay was not changed.

## Consistency check

2026-03-04 was also ranked offline in Python with the package and `models:/cve-triage/1`. All 142 CVEs were in the same order as in `ranked_cves`, and the largest score difference was 1.1e-16 (floating-point rounding).

## `SELECT day, COUNT(*) FROM ranked_cves GROUP BY day;`

Sorted by day. The screenshot shows the end of the result; the full result is below.

![SQL result](images/phase2-sql.png)

```text
    day     | count 
------------+-------
 2026-01-01 |    30
 2026-01-02 |    51
 2026-01-03 |     7
 2026-01-04 |     9
 2026-01-05 |   109
 2026-01-06 |   177
 2026-01-07 |   194
 2026-01-08 |   169
 2026-01-09 |    97
 2026-01-10 |    55
 2026-01-11 |    13
 2026-01-12 |    47
 2026-01-13 |   364
 2026-01-14 |   115
 2026-01-15 |   182
 2026-01-16 |   118
 2026-01-17 |    36
 2026-01-18 |    28
 2026-01-19 |    89
 2026-01-20 |   199
 2026-01-21 |    90
 2026-01-22 |   416
 2026-01-23 |   226
 2026-01-24 |    65
 2026-01-25 |    21
 2026-01-26 |    73
 2026-01-27 |   122
 2026-01-28 |   173
 2026-01-29 |    98
 2026-01-30 |   104
 2026-01-31 |     8
 2026-02-01 |    34
 2026-02-02 |   111
 2026-02-03 |   231
 2026-02-04 |   136
 2026-02-05 |   103
 2026-02-06 |   154
 2026-02-07 |    51
 2026-02-08 |    75
 2026-02-09 |   105
 2026-02-10 |   245
 2026-02-11 |   246
 2026-02-12 |   100
 2026-02-13 |    44
 2026-02-14 |    78
 2026-02-15 |    28
 2026-02-16 |    82
 2026-02-17 |    94
 2026-02-18 |   195
 2026-02-19 |   342
 2026-02-20 |   332
 2026-02-21 |    48
 2026-02-22 |    59
 2026-02-23 |    85
 2026-02-24 |   167
 2026-02-25 |   172
 2026-02-26 |   118
 2026-02-27 |   148
 2026-02-28 |    14
 2026-03-01 |    20
 2026-03-02 |   172
 2026-03-03 |   113
 2026-03-04 |   142
 2026-03-05 |   447
 2026-03-06 |   135
 2026-03-07 |    85
 2026-03-08 |    81
 2026-03-09 |   137
 2026-03-10 |   275
 2026-03-11 |   294
 2026-03-12 |   160
 2026-03-13 |   260
 2026-03-14 |     7
 2026-03-15 |    69
 2026-03-16 |   134
 2026-03-17 |    97
 2026-03-18 |   128
 2026-03-19 |   203
 2026-03-20 |   221
 2026-03-21 |   162
 2026-03-22 |    78
 2026-03-23 |   153
 2026-03-24 |   187
 2026-03-25 |   498
 2026-03-26 |   250
 2026-03-27 |   180
 2026-03-28 |    55
 2026-03-29 |    46
 2026-03-30 |   126
 2026-03-31 |   216
(90 rows)
```
