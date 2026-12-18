# CVE Triage Assistant: final report

Hamzeh Abujumaa, Hisham Obeidat

## 1. The problem

Hundreds of CVEs are published every day, but Haris Security can review only K of them. We use K = 40. Anything lower in the list waits until the next day.

A severity score would make the order easy, but many CVEs arrive without one. Since April 2026, NIST scores only a narrow set of CVEs, so the only score is often the publisher's, if there is one. Otherwise, someone has to read the description.

Today the team reads CVEs in publication order, oldest first (rule v0). This ignores what the CVE says, so a Critical CVE published late in a busy day waits. Our system orders the day's list so that the CVEs most likely to be Critical come first. It never hides or closes a CVE, and its score is an estimate for prioritization, not a CVSS score.

## 2. The model

The model is a logistic regression with four classes: LOW, MEDIUM, HIGH and CRITICAL. The score is its probability of CRITICAL. It uses:

- **Text:** TF-IDF of the description, with words and word pairs.
- **Categories:** assigner, assigner group, vendor, product and CWE IDs. Values not seen in training are ignored.
- **Numbers:** how many products and references the record lists, on a log scale.

Classes are balanced by weight because Critical CVEs are rare. We use no language models or pretrained embeddings.

We excluded these columns in `features.yaml`:

| Column | Reason |
|---|---|
| `cvss_score`, `cvss_vector` | They determine the label, so they leak the answer |
| `score_source`, `scored_at` | They exist only after scoring |
| `updated_at` | It changes after publication, often when the score is added |
| `published_day` | It repeats the publication time |

The CVE ID and publication time are used for ordering, not as features.

**Ranking.** CVEs with a never-wait weakness (CWE-78, 94, 287, 306 or 502) always come first. Inside each group, we order by the probability of CRITICAL, then the probability of HIGH, publication time and CVE ID. The pipeline, the batch image and the API all call the same function.

**Results.** On the test set (November and December 2025, 6,726 CVEs):

| | Critical v0 | Critical model | HC v0 | HC model |
|---|---:|---:|---:|---:|
| Overall | 0.419 | 0.750 | 0.309 | 0.413 |
| Ten biggest publishers | 0.551 | 0.745 | 0.390 | 0.408 |
| Other publishers | 0.133 | 0.763 | 0.120 | 0.422 |

The model captures 75% of Critical CVEs in the daily top 40, against 42% for v0. It meets every target in `config.yaml`. The largest gain is for smaller publishers, where v0 captured only 13%. For the ten biggest publishers, the gain on High and Critical CVEs together is small. The recall of the Critical class is 0.645.

## 3. The pipeline

One command rebuilds everything:

```bash
python -m cve_triage.pipeline --register
```

It runs five steps: validate, split, build features, train and evaluate. Each step reads its inputs from files and writes its outputs to files. MLflow then records the parameters, metrics, Git commit, `features.yaml` and the model. Library versions are pinned and the random seed is fixed. Repeating the run gave exactly the same `metrics.json`.

We trust the evaluation for these reasons:

- **Split by time.** We train on January 2024 to August 2025, validate on September and October 2025, and test on November and December 2025. Nothing is shuffled, so the model never learns from the future.
- **Settings chosen on validation.** Critical-capture on validation was 0.791 for C = 0.3, 0.800 for C = 1.0 and 0.784 for C = 3.0, so we use C = 1.0.
- **Duplicates removed.** We removed 49 test CVEs whose description also appears in training.
- **No leaks.** The data must match `features.yaml` exactly, or the pipeline stops. A test changes every non-feature column and checks that predictions stay the same.
- **Easy days reported.** On 16 of the 61 test days there were 40 CVEs or fewer, so any order captures everything.

One limit remains: the history holds only CVEs that received a score. CVEs that never get one may look different.

## 4. The system

Docker Compose starts three services:

- **`api`**: our FastAPI ranking service.
- **`db`**: PostgreSQL, which stores every ranking in the table `ranked_cves`.
- **`mlflow`**: the MLflow server and model registry.

They reach each other by service name. `db` and `mlflow` keep their data on volumes, and `api` waits until both are healthy. Credentials stay in `.env`, outside Git.

At start-up, `api` asks MLflow which version of `cve-triage` has the alias `production` and loads it. A request then travels like this:

1. The client sends one day to `POST /rank`, with the capacity and the CVEs.
2. The API keeps only the columns allowed by `features.yaml` and checks each CVE.
3. The model scores the valid CVEs, and the shared function orders them.
4. Invalid CVEs go directly after the never-wait CVEs, with no score and the reason "invalid record". One broken record never blocks the day.
5. The full ranking is saved in `ranked_cves` in one transaction and returned to the client.

If the same ID is sent twice, it appears once in the ranking.

## 5. Served results

`replay.py` sent the 90 days from January to March 2026 to the running service, without any label column. `evaluate_served.py` then joined the stored rankings with the labels. There were 12,213 CVEs and no fallback days.

| | v0 | Served model |
|---|---:|---:|
| Critical-capture@40 | 0.343 | 0.639 |
| HC-capture@40 | 0.261 | 0.363 |

The model put 795 of the 1,245 Critical CVEs in the daily top 40, against 427 for v0. Both assigner groups stayed above 0.60 (0.642 and 0.634).

However, 0.639 is below our target of 0.70 and below the test result of 0.750. The replay days were harder: they had about 136 CVEs and 14 Critical CVEs per day on average, compared with 110 and 9 in the test set, while the capacity stayed at 40. v0 also dropped, from 0.419 to 0.343. On 13 January there were 364 CVEs, of which 47 were Critical, so even a perfect order could not capture them all. The replay is also further from the training period, so newer products and wording may play a part; we did not measure this separately. In practice, we would retrain regularly and consider a higher capacity on very busy days.

We also ranked 4 March 2026 offline with the same package and model version. The order was the same as the one stored by the service for all 142 CVEs.

**When the model was missing.** We started the service with an MLflow address that does not exist. It still answered with status 200. Never-wait CVEs came first, the rest followed in publication order, and the response said `"fallback": true` and `"model_version": "v0"`. `GET /health` reported `fallback`, so the team can see that the model is not in use.
