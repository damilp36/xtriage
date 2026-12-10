"""Summarise the review experiments (B6 and the gap / control splits) next to the original results.

  python scripts/review_summary.py  ->  prints tables; writes runs/review_summary.csv
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import wilcoxon

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "runs"
METRICS = {"workload@90_frac": "W", "ndcg": "N", "p1_f1": "F", "silent": "S"}


def load(run: str, fname: str) -> pd.DataFrame | None:
    p = RUNS / run / "results" / fname
    if not p.exists():
        return None
    d = pd.read_csv(p)
    if "subset" in d:  # newer runs also hold the deduplicated test set; this summary is for the full one
        d = d[d["subset"] == "all"].copy()
    has = d["severe_errors"].notna() if "severe_errors" in d else pd.Series(False, index=d.index)
    caught = d["severe_caught"].where(d["severe_errors"] > 0, 0.0) if "severe_caught" in d else 0.0
    d["silent_n"] = np.where(has, d["severe_errors"] * (1 - caught), np.nan)
    d["silent"] = 100 * d["silent_n"] / d["p1_alerts"]
    d["run"] = run
    return d


def summarise(d: pd.DataFrame, ref: pd.DataFrame | None = None) -> pd.DataFrame:
    """Means per method; Wilcoxon p against XTriage in ``ref`` (default: the same frame)."""
    ref = d if ref is None else ref
    x = ref[ref.method == "XTriage"].set_index("seed")
    rows = []
    for m, g in d.groupby("method", sort=False):
        g = g.set_index("seed")
        r = {"run": d.run.iloc[0], "method": m, "seeds": len(g), "p1_alerts": g.p1_alerts.mean(),
             "det_p1_alerted": g.get("det_p1_alerted", pd.Series(np.nan)).mean(),
             "silent_n": g.silent_n.mean()}
        for k, lab in METRICS.items():
            r[lab] = g[k].mean() if k in g else np.nan
            r[lab + "_median"] = g[k].median() if k in g else np.nan
            if m != "XTriage" and k in g and len(x) and k in x:
                s = g.index.intersection(x.index)
                a, b = x.loc[s, k].astype(float), g.loc[s, k].astype(float)
                ok = a.notna() & b.notna()
                r["p_" + lab] = (float(wilcoxon(a[ok], b[ok]).pvalue)
                                 if ok.sum() > 1 and not np.allclose(a[ok], b[ok]) else np.nan)
        rows.append(r)
    return pd.DataFrame(rows)


def main() -> None:
    out = []
    for run in ("nf_unsw_nb15_v3", "nf_cse_cic_ids2018_v3", "cic2017"):
        main_ = load(run, "main_per_seed.csv")
        b6 = load(run, "review_per_seed.csv")
        if b6 is None:
            continue
        both = pd.concat([main_[main_.method == "XTriage"], b6[b6.method == "B6-supervised-priority"]])
        out.append(summarise(both))
    for run in sorted(p.name for p in RUNS.iterdir() if "_gap" in p.name):
        d = load(run, "review_per_seed.csv")
        if d is not None:
            out.append(summarise(d))
    df = pd.concat(out, ignore_index=True)
    df.to_csv(RUNS / "review_summary.csv", index=False)
    cols = ["run", "method", "seeds", "p1_alerts", "W", "W_median", "p_W", "N", "p_N", "F", "p_F", "S", "p_S",
            "silent_n"]
    with pd.option_context("display.width", 250, "display.max_columns", 30):
        print(df[cols].round(3).to_string(index=False))


if __name__ == "__main__":
    main()
