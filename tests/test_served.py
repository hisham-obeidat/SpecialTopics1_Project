import pandas as pd
import pytest

from cve_triage.metrics import day_key
from cve_triage.ranking import rank_v0
from evaluate_served import join_served, report


def stored(labels, spec):
    parts = [rank_v0(d, spec).assign(day=day) for day, d in labels.groupby(day_key(labels, spec))]
    return pd.concat(parts)[["day", "cve_id", "rank"]].assign(model_version="m-1", fallback=False)


def test_report_matches_v0_when_v0_was_served(sample, spec, cfg):
    text = report(join_served(sample, stored(sample, spec), spec), spec, cfg)
    overall = [line.split("|")[2:4] for line in text.splitlines() if line.startswith("| Overall")]
    assert len(overall) == 2
    assert all(v0 == served for v0, served in overall)
    assert "Fallback days: 0" in text
    daily = text.split("## Capture@K per day")[1]
    assert daily.count("\n| 20") == labels_days(sample, spec)


def labels_days(labels, spec):
    return day_key(labels, spec).nunique()


def test_join_rejects_missing_ranking(sample, spec):
    with pytest.raises(SystemExit, match="1 CVEs do not match"):
        join_served(sample, stored(sample, spec).iloc[1:], spec)


@pytest.mark.parametrize("severity, expected_hc", [("HIGH", "1.000 | yes"), ("LOW", "n/a | n/a")])
def test_targets_without_critical_cves(sample, spec, cfg, severity, expected_hc):
    labels = sample.head(1).assign(**{spec["label"]: severity})
    text = report(join_served(labels, stored(labels, spec), spec), spec, cfg)
    targets = text.split("## Targets")[1].split("## Capture@K per day")[0]
    critical = [line for line in targets.splitlines() if line.startswith("| Critical-capture")]
    assert len(critical) == 3
    assert all(line.endswith("| n/a | n/a |") for line in critical)
    hc = next(line for line in targets.splitlines() if line.startswith("| HC-capture"))
    assert hc.endswith(f"| {expected_hc} |")


def test_no_groups_keeps_overall_targets(sample, spec, cfg):
    spec = dict(spec, groups=[])
    labels = sample.head(1).assign(**{spec["label"]: "CRITICAL"})
    text = report(join_served(labels, stored(labels, spec), spec), spec, cfg)
    rows = [line for line in text.splitlines() if line.startswith("| Critical-capture@K,")]
    assert rows[0].endswith("| 1.000 | yes |")
    assert rows[1].endswith("| n/a | n/a |")
    assert rows[2].endswith("| 0.000 | no |")
