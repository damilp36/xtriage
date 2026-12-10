"""Why top-5 Jaccard across detector seeds is low while Kendall correlation is moderate (review minor 7).

Uses only XFT-Bench (SHAP for detector seeds 0-2 on the seed-0 alerts, background set 0):
  * Kendall over all features vs. over the features that matter (union of both top-10 sets);
  * how crowded the top-5 boundary is (5th vs. 6th largest attribution);
  * top-5 Jaccard after merging strongly correlated features (|Spearman| >= 0.9) into groups,
    a test of the hypothesis that redundant features trade credit between retrained models.

  python scripts/stability_analysis.py   ->  runs/<corpus>/results/stability_analysis.csv
"""

from __future__ import annotations

import itertools
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import kendalltau, spearmanr

ROOT = Path(__file__).resolve().parents[1]
RUNS = ["nf_unsw_nb15_v3", "nf_cse_cic_ids2018_v3", "cic2017"]
K = 5


def topk(phi: np.ndarray, k: int) -> list[set]:
    """Top-k features by attribution (the same ordering the engine shows: largest contribution first)."""
    sys.path.insert(0, str(ROOT / "src"))
    from xtriage.engine.explain import top_k

    return [set(r) for r in top_k(phi, k)]


def jacc(a: list[set], b: list[set]) -> np.ndarray:
    return np.array([len(x & y) / len(x | y) for x, y in zip(a, b)])


def groups_from_corr(F: np.ndarray, thr: float = 0.9) -> np.ndarray:
    """Union-find over features with |Spearman rho| >= thr; returns a group id per feature."""
    d = F.shape[1]
    rho = np.nan_to_num(spearmanr(F).statistic if d > 2 else np.eye(d))
    parent = list(range(d))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, j in itertools.combinations(range(d), 2):
        if abs(rho[i, j]) >= thr:
            parent[find(i)] = find(j)
    roots = [find(i) for i in range(d)]
    _, gid = np.unique(roots, return_inverse=True)
    return gid


def main() -> None:
    out = []
    for run in RUNS:
        b = ROOT / "runs" / run / "xft-bench"
        shap = pd.read_parquet(b / "shap.parquet")
        shap = shap[shap.background == 0]
        cols = [c for c in shap.columns if c.startswith("phi:")]
        flows = pd.read_parquet(b / "flows.parquet", columns=["flow_uid", "band"]).set_index("flow_uid")
        grids = {sd: g.set_index("flow_uid")[cols] for sd, g in shap.groupby("detector_seed")}
        uids = grids[0].index
        P = {sd: g.loc[uids].to_numpy(dtype=float) for sd, g in grids.items()}
        band = flows.loc[uids, "band"].to_numpy()
        feats = pd.read_parquet(b / "features.parquet").set_index("flow_uid")
        F = feats.loc[uids, [c[4:] for c in cols]].to_numpy(dtype=float)
        gid = groups_from_corr(F)
        n_groups = int(gid.max() + 1)

        def grouped(phi):
            g = np.zeros((len(phi), n_groups))
            for j in range(phi.shape[1]):
                g[:, gid[j]] += phi[:, j]
            return g

        pairs = list(itertools.combinations(sorted(P), 2))
        J = np.mean([jacc(topk(P[a], K), topk(P[b], K)) for a, b in pairs], axis=0)
        JG = np.mean([jacc(topk(grouped(P[a]), K), topk(grouped(P[b]), K)) for a, b in pairs], axis=0)
        tau_all, tau_top = np.zeros(len(uids)), np.zeros(len(uids))
        for a, b in pairs:
            for i in range(len(uids)):
                x, y = P[a][i], P[b][i]
                t = kendalltau(x, y).statistic
                tau_all[i] += (0.0 if np.isnan(t) else t) / len(pairs)
                top = np.union1d(np.argsort(-np.abs(x))[:10], np.argsort(-np.abs(y))[:10])
                t = kendalltau(x[top], y[top]).statistic
                tau_top[i] += (0.0 if np.isnan(t) else t) / len(pairs)
        a0 = np.sort(np.abs(P[0]), axis=1)[:, ::-1]
        tot = a0.sum(1) + 1e-12
        near_zero = (np.abs(P[0]) < 0.01 * tot[:, None]).mean(1)
        gap56 = (a0[:, 4] - a0[:, 5]) / (a0[:, 4] + 1e-12)
        for name, m in [("all", np.ones(len(uids), bool))] + [(f"band={x}", band == x) for x in ("low", "medium", "high")]:
            if not m.any():
                continue
            out.append({"corpus": run, "group": name, "n": int(m.sum()), "features": len(cols), "groups": n_groups,
                        "jaccard_seed": J[m].mean(), "jaccard_seed_grouped": JG[m].mean(),
                        "kendall_all": tau_all[m].mean(), "kendall_top10": tau_top[m].mean(),
                        "share_near_zero": near_zero[m].mean(), "median_gap_5th_6th": float(np.median(gap56[m]))})
        print(pd.DataFrame([r for r in out if r["corpus"] == run]).round(3).to_string(index=False), flush=True)
        pd.DataFrame([r for r in out if r["corpus"] == run]).to_csv(ROOT / "runs" / run / "results" / "stability_analysis.csv",
                                                                   index=False)


if __name__ == "__main__":
    main()
