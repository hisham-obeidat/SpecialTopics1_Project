"""Compare the rankings the service stored with v0, using the replay labels."""
import argparse
from pathlib import Path

import pandas as pd
import psycopg

from cve_triage.config import load_config, load_features
from cve_triage.evaluate import _fmt
from cve_triage.metrics import day_key, ranks_per_day, summarize
from cve_triage.ranking import rank_v0
from cve_triage.validate import validate_file

LATEST = """
    SELECT day, cve_id, rank, model_version, fallback FROM ranked_cves r
    WHERE created_at = (SELECT MAX(created_at) FROM ranked_cves WHERE day = r.day)
"""


def load_labels(folder, spec):
    files = sorted(Path(folder).glob("*.csv"))
    if not files:
        raise SystemExit(f"No replay CSV files found in {folder}")
    return pd.concat([validate_file(path, spec) for path in files], ignore_index=True)


def load_served():
    with psycopg.connect(connect_timeout=5) as conn:
        cur = conn.execute(LATEST)
        return pd.DataFrame(cur.fetchall(), columns=[c.name for c in cur.description])


def join_served(labels, served, spec):
    id_col = spec["id"]
    left = labels.assign(day=day_key(labels, spec))
    served = served.rename(columns={"cve_id": id_col})
    served = served[served["day"].isin(set(left["day"]))]
    df = left.merge(served, on=["day", id_col], how="outer", validate="one_to_one", indicator=True)
    unmatched = int((df["_merge"] != "both").sum())
    if unmatched:
        raise SystemExit(f"{unmatched} CVEs do not match between the replay files and ranked_cves")
    return df.drop(columns="_merge")


def daily(df, v0_ranks, spec, k):
    """Per day: CVE count, then total, v0-captured and served-captured for Critical and HC."""
    columns = {"day": df["day"], "cves": 1}
    for name, classes in [("crit", ["CRITICAL"]), ("hc", ["HIGH", "CRITICAL"])]:
        target = df[spec["label"]].isin(classes)
        columns[name] = target
        columns[f"{name}_v0"] = target & (v0_ranks <= k)
        columns[f"{name}_served"] = target & (df["rank"] <= k)
    return pd.DataFrame(columns).groupby("day").sum()


def _rate(captured, total):
    return _fmt(captured / total if total else None)


def report(df, spec, cfg):
    k, targets = cfg["capacity"]["k_per_day"], cfg["targets"]
    v0_ranks = ranks_per_day(df, spec, lambda d: rank_v0(d, spec))
    served, v0 = summarize(df, df["rank"], spec, k), summarize(df, v0_ranks, spec, k)
    days = daily(df, v0_ranks, spec, k)
    fallback_days = df.loc[df["fallback"].astype(bool), "day"].nunique()

    lines = ["# Evaluation of the served rankings", "",
             "Latest ranking per day from PostgreSQL, joined with the labels by CVE ID.", "",
             f"- K per day: {k}",
             f"- Replay: {days.index.min()} to {days.index.max()} ({len(days)} days, {len(df)} CVEs)",
             f"- Days with K CVEs or fewer: {int((days['cves'] <= k).sum())}",
             f"- Model versions: {', '.join(sorted(df['model_version'].unique()))}",
             f"- Fallback days: {fallback_days}", ""]
    for name, key, classes in [("Critical-capture@K", "critical_capture_at_k", ["CRITICAL"]),
                               ("HC-capture@K", "hc_capture_at_k", ["HIGH", "CRITICAL"])]:
        target = df[spec["label"]].isin(classes)
        s, v = served[key], v0[key]
        lines += [f"## {name}", "", "| Slice | v0 | Served |", "|---|---|---|",
                  f"| Overall | {_fmt(v['overall'])} | {_fmt(s['overall'])} |"]
        for by in [g for g in s if g.startswith("by_")]:
            lines += [f"| {by[3:]} = {g} | {_fmt(v[by][g])} | {_fmt(s[by][g])} |" for g in sorted(s[by])]
        lines += [f"| CVEs captured (of {int(target.sum())}) | {int((target & (v0_ranks <= k)).sum())} "
                  f"| {int((target & (df['rank'] <= k)).sum())} |", ""]

    crit, hc = served["critical_capture_at_k"], served["hc_capture_at_k"]
    groups = [x for by in crit if by.startswith("by_") for x in crit[by].values() if x is not None]
    baseline = v0["critical_capture_at_k"]["overall"]
    gain = crit["overall"] - baseline if crit["overall"] is not None and baseline is not None else None
    checks = [
        ("Critical-capture@K, overall", crit["overall"], targets["critical_capture_at_k"]["overall"]),
        ("Critical-capture@K, lowest group", min(groups, default=None),
         targets["critical_capture_at_k"]["min_per_assigner_group"]),
        ("HC-capture@K, overall", hc["overall"], targets["hc_capture_at_k"]["overall"]),
        ("Critical-capture@K, gain over v0", gain, targets["beat_v0_by"]),
    ]
    lines += ["## Targets", "", "| Target | Required | Served | Met |", "|---|---|---|---|"]
    for name, got, need in checks:
        met = "n/a" if got is None else ("yes" if got >= need else "no")
        lines.append(f"| {name} | {need:.2f} | {_fmt(got)} | {met} |")
    lines += ["", "## Capture@K per day", "",
              "n/a means the day has no CVE of that severity.", "",
              "| Day | CVEs | Critical | Critical v0 | Critical served | HC | HC v0 | HC served |",
              "|---|---|---|---|---|---|---|---|"]
    lines += [f"| {r.Index} | {r.cves} | {r.crit} | {_rate(r.crit_v0, r.crit)} | {_rate(r.crit_served, r.crit)} "
              f"| {r.hc} | {_rate(r.hc_v0, r.hc)} | {_rate(r.hc_served, r.hc)} |" for r in days.itertuples()]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--folder", type=Path, default=Path("data/replay_days"))
    parser.add_argument("--output", type=Path, default=Path("reports/served_report.md"))
    args = parser.parse_args()
    spec, cfg = load_features(), load_config()
    df = join_served(load_labels(args.folder, spec), load_served(), spec)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report(df, spec, cfg), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
