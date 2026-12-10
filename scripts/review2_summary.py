"""Summarise the second-review experiments: B6 with a classifier guard, and every method on the full and the
deduplicated test set (test flows without an exact duplicate in the tune window).

  python scripts/review2_summary.py   ->  prints tables; writes runs/review2_summary.csv, runs/review2_tau.csv

Reads runs/<corpus>[_gap...]/results/review2_per_seed.csv (written by review_experiments.py --out review2).
Silent dismissals: P1 alerts left in P3 without the guard contesting them, as count per seed (silent_n) and in %
of alerted P1 events (S). End-to-end miss rate (E2E): test P1 flows never alerted or silently dismissed, in % of
all test P1 flows of the subset. Wilcoxon p-values (paired over seeds) against XTriage and, for the B6 variants,
against unguarded B6; exploratory, uncorrected. Intervals: 95% percentile bootstrap of the mean over seeds.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import wilcoxon

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "runs"
METRICS = {"workload@90_frac": "W", "ndcg": "N", "p1_f1": "F", "silent": "S", "e2e": "E2E"}


def load(run: str) -> pd.DataFrame | None:
    p = RUNS / run / "results" / "review2_per_seed.csv"
    if not p.exists():
        return None
    d = pd.read_csv(p)
    caught = d["severe_caught"].where(d["severe_errors"] > 0, 0.0).fillna(0.0)
    d["silent_n"] = d["severe_errors"] * (1 - caught)
    d["silent"] = 100 * d["silent_n"] / d["p1_alerts"]
    d["e2e"] = 100 * (d["test_p1_flows"] - d["p1_alerts"] + d["silent_n"]) / d["test_p1_flows"]
    d["run"] = run
    return d


def boot_ci(x: np.ndarray, n: int = 2000, seed: int = 0) -> tuple[float, float]:
    x = np.asarray(x, dtype=float)
    x = x[~np.isnan(x)]
    if len(x) < 2:
        return float("nan"), float("nan")
    rng = np.random.default_rng(seed)
    means = rng.choice(x, (n, len(x)), replace=True).mean(axis=1)
    return float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))


def paired_p(a: pd.Series, b: pd.Series) -> float:
    s = a.index.intersection(b.index)
    a, b = a.loc[s].astype(float), b.loc[s].astype(float)
    ok = a.notna() & b.notna()
    if ok.sum() < 2 or np.allclose(a[ok], b[ok]):
        return float("nan")
    return float(wilcoxon(a[ok], b[ok]).pvalue)


def summarise(d: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for subset, ds in d.groupby("subset", sort=False):
        refs = {"XT": ds[ds.method == "XTriage"].set_index("seed"),
                "B6": ds[ds.method == "B6-supervised-priority"].set_index("seed")}
        for m, g in ds[~ds.method.str.contains("@")].groupby("method", sort=False):
            g = g.set_index("seed")
            r = {"run": d.run.iloc[0], "subset": subset, "method": m, "seeds": len(g),
                 "test_p1_flows": g.test_p1_flows.mean(), "p1_alerts": g.p1_alerts.mean(),
                 "silent_n": g.silent_n.mean(), "contested": g.get("contested_rate", pd.Series(np.nan)).mean()}
            for k, lab in METRICS.items():
                r[lab] = g[k].mean()
                r[lab + "_median"] = g[k].median()
                r[lab + "_lo"], r[lab + "_hi"] = boot_ci(g[k].to_numpy())
                for ref, x in refs.items():
                    if len(x) and m not in (("XTriage",) if ref == "XT" else ("B6-supervised-priority", "XTriage")):
                        if ref == "B6" and not m.startswith("B6"):
                            continue
                        r[f"p_{lab}_vs_{ref}"] = paired_p(x[k], g[k])
            rows.append(r)
    return pd.DataFrame(rows)


def tau_sweep(d: pd.DataFrame) -> pd.DataFrame:
    t = d[d.method.str.endswith("@tau")]
    if t.empty:
        return t
    return (t.groupby(["run", "subset", "method", "tau"])
             [["workload@90_frac", "silent", "silent_n", "contested_rate", "severe_caught"]].mean().reset_index())


def main() -> None:
    frames = [d for run in sorted(p.name for p in RUNS.iterdir() if p.is_dir()) if (d := load(run)) is not None]
    if not frames:
        raise SystemExit("no runs/*/results/review2_per_seed.csv found; run scripts/run_review2.sh first")
    df = pd.concat([summarise(d) for d in frames], ignore_index=True)
    df.to_csv(RUNS / "review2_summary.csv", index=False)
    tau = pd.concat([tau_sweep(d) for d in frames], ignore_index=True)
    tau.to_csv(RUNS / "review2_tau.csv", index=False)
    cols = ["run", "subset", "method", "seeds", "test_p1_flows", "p1_alerts", "contested",
            "W", "W_median", "W_lo", "W_hi", "p_W_vs_XT", "p_W_vs_B6", "N", "F",
            "S", "S_lo", "S_hi", "p_S_vs_XT", "p_S_vs_B6", "silent_n", "E2E"]
    cols = [c for c in cols if c in df]
    with pd.option_context("display.width", 300, "display.max_columns", 40, "display.max_rows", 500):
        print(df[cols].round(3).to_string(index=False))
        if not tau.empty:
            print("\nB6 calibrated guard, tau sweep (means over seeds)")
            print(tau.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
