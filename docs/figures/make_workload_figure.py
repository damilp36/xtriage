"""Fig. 3 of the paper: median examination curves over the seeds, with interquartile bands.

Built from the per-seed curves written by scripts/review_experiments.py --out review2 (see scripts/run_review2.sh):
  python docs/figures/make_workload_figure.py [--run cic2017] [--subset all]
B2 is left out (it ranks its own, larger alert set); B6, the same-label classifier, is shown instead. B6 with a
classifier guard is not in the paper, so it is left out too.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
# method: (label, colour, line style, width, band)
SHOW = {
    "XTriage": ("XTriage", "#1f4e9c", "-", 2.0, True),
    "B1-score-only": ("B1 score", "#d1495b", "-", 1.0, True),
    "B3-raw-rules": ("B3 rules", "#22a39f", "-", 1.0, False),
    "B4-tree-surrogate": ("B4 tree", "#8e6bbf", "-", 1.0, False),
    "B6-supervised-priority": ("B6 XGBoost", "#000000", "--", 1.2, False),
}
GRID = np.linspace(0, 1, 1001)


def on_grid(curve: np.ndarray) -> np.ndarray:
    """Fraction of P1 alerts found after examining each fraction of the queue (step function)."""
    n = len(curve)
    if n == 0:
        return np.full_like(GRID, np.nan)
    k = np.clip(np.floor(GRID * n).astype(int), 0, n)  # alerts examined
    return np.where(k == 0, 0.0, curve[np.maximum(k - 1, 0)])


def w90(curve: np.ndarray) -> float:
    return (np.searchsorted(curve, 0.9 - 1e-12) + 1) / len(curve) if len(curve) else np.nan


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="cic2017")
    ap.add_argument("--subset", default="all")
    ap.add_argument("--out", default=str(ROOT / "docs" / "figures" / "fig_workload_cic2017.pdf"))
    args = ap.parse_args()
    z = np.load(ROOT / "runs" / args.run / "results" / "review2_curves.npz")
    by: dict[str, list[np.ndarray]] = {}
    for key in z.files:
        subset, method, _seed = key.split("|")
        if subset == args.subset:
            by.setdefault(method, []).append(z[key])

    plt.rcParams.update({"font.size": 7, "axes.linewidth": 0.6})
    fig, ax = plt.subplots(figsize=(3.5, 2.45))
    for method, (label, col, ls, lw, band) in SHOW.items():
        if method not in by:
            continue
        g = np.vstack([on_grid(c) for c in by[method]])
        med = np.median([w90(c) for c in by[method]])
        if band:
            ax.fill_between(GRID, *np.percentile(g, [25, 75], axis=0), color=col, alpha=0.18, lw=0, step="post")
        ax.step(GRID, np.median(g, axis=0), where="post", color=col, ls=ls, lw=lw, label=f"{label} ({med:.2f})" if med >= 0.005 else f"{label} (<0.01)")
    ax.axhline(0.9, color="grey", ls=":", lw=0.8)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.01)
    ax.set_xlabel("fraction of queue examined")
    ax.set_ylabel("fraction of P1 alerts found")
    ax.legend(fontsize=6, frameon=False, loc="lower right")
    fig.tight_layout(pad=0.3)
    out = Path(args.out)
    fig.savefig(out)
    fig.savefig(out.with_suffix(".png"), dpi=200)
    print("written", out, "from", sorted(by))


if __name__ == "__main__":
    main()
