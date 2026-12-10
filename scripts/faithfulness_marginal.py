"""Deletion test with a second baseline (review minor 6).

The harness deletion test replaces features by the median of SHAP's own background set, which favours
SHAP. Here the replaced values also come from random held-out benign calibration flows (disjoint from
every background set), drawn per alert and averaged over several draws. Same alerts, detector seed 0.

  python scripts/faithfulness_marginal.py  ->  runs/<corpus>/results/faithfulness_marginal.csv
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xtriage.config import load_config, run_dir  # noqa: E402
from xtriage.engine.explain import Explainer, top_k  # noqa: E402
from xtriage.engine.pipeline import fit_detector, score_and_explain  # noqa: E402
from xtriage.eval.harness import get_prepared  # noqa: E402
from xtriage.eval.metrics import deletion_curve  # noqa: E402
from xtriage.eval.stability import stability_sample  # noqa: E402

CONFIGS = ["nf_unsw_nb15_v3", "nf_cse_cic_ids2018_v3", "cic2017"]
DRAWS = 5


def deletion_rows(score_fn, X, order, B, steps):
    """Deletion curve with a per-row baseline B (n, d)."""
    s_full = score_fn(X)
    s_base = score_fn(B)
    denom = np.where(np.abs(s_full - s_base) < 1e-12, 1e-12, s_full - s_base)
    out = np.ones((len(X), steps + 1))
    Xm = X.copy()
    rows = np.arange(len(X))
    for m in range(1, steps + 1):
        j = order[:, m - 1]
        Xm[rows, j] = B[rows, j]
        out[:, m] = (score_fn(Xm) - s_base) / denom
    return out


def main() -> None:
    for name in CONFIGS:
        cfg = load_config(ROOT / "configs" / f"{name}.yaml")
        prep = get_prepared(cfg)
        seed = int(cfg["seeds"][0])
        det = fit_detector(prep, cfg, seed)
        ex = Explainer.from_config(det, prep.backgrounds[0], prep.feature_names, cfg["explain"], seed=seed)
        sc = score_and_explain(det, ex, prep.test.X.to_numpy(dtype=np.float32), cfg["alert"]["theta"])
        # stability_sample only needs the score bands of the engine
        bands_only = SimpleNamespace(rep=SimpleNamespace(bands=cfg["represent"]["bands"]))
        cache0 = {"detector": det, "explainer": ex, "test": sc, "engines": {"XTriage": bands_only}}
        idx = stability_sample(prep, cache0, int(cfg["eval"]["stability_sample"]))
        # same alerts as faithfulness() in the harness
        n = min(len(idx), int(cfg["eval"]["faithfulness_sample"]))
        rng = np.random.default_rng(seed + 11)
        pick = np.sort(rng.choice(len(idx), n, replace=False))
        X = prep.test.X.to_numpy(dtype=np.float32)[idx[pick]]
        d = X.shape[1]
        steps = min(10, d)
        phi_shap, _ = ex.explain(X)
        lime = Explainer.from_config(det, prep.backgrounds[0], prep.feature_names, cfg["explain"], method="lime",
                                     seed=seed)
        phi_lime, _ = lime.explain(X)
        orders = {
            "SHAP": top_k(np.maximum(phi_shap, 0) + 1e-12 * phi_shap, d),
            "LIME": top_k(np.maximum(phi_lime, 0) + 1e-12 * phi_lime, d),
            "random": np.stack([rng.permutation(d) for _ in range(n)]),
        }
        median_bg = np.median(prep.backgrounds[0], axis=0).astype(np.float32)
        rows = []
        for meth, order in orders.items():
            c = deletion_curve(det.score, X, order, median_bg, steps)
            rows.append({"method": meth, "baseline": "background median", "n": n,
                         "deletion_auc": float(np.trapezoid(np.median(c, axis=0)) / steps),
                         "deletion_auc_mean_rows": float(np.trapezoid(c.mean(0)) / steps)})
            aucs = []
            for k in range(DRAWS):
                drng = np.random.default_rng(100 + k)
                B = prep.cal_X[drng.integers(0, len(prep.cal_X), n)].astype(np.float32)
                c = deletion_rows(det.score, X, order, B, steps)
                # rows whose replacement flow scores like the alert carry no signal; keep the rest
                ok = np.abs(det.score(X) - det.score(B)) > 1e-6
                aucs.append(float(np.trapezoid(np.median(c[ok], axis=0)) / steps))
            rows.append({"method": meth, "baseline": "random benign flows", "n": n,
                         "deletion_auc": float(np.mean(aucs)), "auc_sd": float(np.std(aucs))})
        df = pd.DataFrame(rows)
        print(name)
        print(df.round(3).to_string(index=False), flush=True)
        df.to_csv(run_dir(cfg) / "results" / "faithfulness_marginal.csv", index=False)


if __name__ == "__main__":
    main()
