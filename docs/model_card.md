# Model card: CVE Triage Assistant

**Model:** `cve-triage`, served from the MLflow `production` alias (replay version: `cve-triage-1`)

## Intended use

Orders each day's new CVEs so Haris Security's analysts review the most severe first, within a capacity of K = 40 per day. The score is the estimated probability that a CVE is Critical. It is **not** a CVSS score and must not replace one. The system never hides or closes a CVE; analysts make the final decision.

## Model

Four-class logistic regression (LOW, MEDIUM, HIGH, CRITICAL) with C = 1.0 and balanced class weights. No LLMs or pretrained embeddings.

- **Text:** TF-IDF of the description (words and word pairs)
- **Categorical:** assigner, assigner group, vendor, product, CWE IDs
- **Numeric:** number of affected products and references (log-scaled)

Only information known at publication is used. `features.yaml` lists the excluded columns and why.

## Data

Public CVE List (CVEProject/cvelistV5). Severity labels come from CVSS v3 scores given by the publisher (CNA) or CISA. Splits are by time, never shuffled.

| Split | Period | CVEs |
|---|---|---:|
| Training | Jan 2024 – Aug 2025 | 63,906 |
| Validation (used to choose C) | Sep – Oct 2025 | 6,750 |
| Test | Nov – Dec 2025 | 6,726 |
| Replay through the API | Jan – Mar 2026 | 12,213 |

## Ranking rules

1. CVEs with a never-wait weakness (CWE-78, 94, 287, 306, 502) come first.
2. Invalid records come next, without a score, so they are not lost.
3. All other CVEs follow, ordered by P(Critical), then P(High).

If the model is unavailable, rules 1 and 2 still apply and the rest are ordered by publication time, without scores.

## Performance

Share of all Critical CVEs placed in the daily top 40 (Critical-capture@40):

| Data | Assigner group | v0 (publication order) | Model |
|---|---|---:|---:|
| Test | Overall | 0.419 | 0.750 |
| Test | top10 | 0.551 | 0.745 |
| Test | other | 0.133 | 0.763 |
| Replay | Overall | 0.343 | 0.639 |
| Replay | top10 | 0.433 | 0.642 |
| Replay | other | 0.218 | 0.634 |

HC-capture@40 (High and Critical), overall: 0.413 on test (v0: 0.309) and 0.363 on replay (v0: 0.261).

Full results: [offline evaluation](../reports/eval_report.md), [served evaluation](../reports/served_report.md).

## Limitations

- Critical-capture on the replay (0.639) is below the 0.70 target.
- Training data holds only scored CVEs; unscored ones may look different.
- Labels reflect publishers' scoring habits, which differ and may change.
- Unusual wording, missing details or unseen products can reduce accuracy.
- The model doesn't know about active exploitation or which products the organization uses.
- Never-wait CVEs can use up much of the daily capacity.

## Maintenance

Monitor capture rates (overall and by assigner group), fallback frequency and invalid records. If performance drops, retrain on newer data and evaluate before moving the `production` alias.
