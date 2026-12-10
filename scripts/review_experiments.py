"""Experiments added in response to the Phase 3 review.

  * B6, the same-label supervised baseline (``experiments.supervised_priority``), on the original splits;
  * a leakage check for the blocked (CIC) splits: the same methods with a time gap between adjacent tune
    and test blocks, plus the share of test P1 flows whose exact feature vector also occurs in the tune
    window;
  * B6 with the guard adapted to a classifier (B6-band-guard, B6-calibrated-guard; second review);
  * every method also on the deduplicated test set ("nodup": test flows whose exact feature vector does
    not occur in the tune window), next to the full test set ("all").

Usage (from the repository root):
  python scripts/review_experiments.py --config configs/cic2017.yaml --methods B1,B6
  python scripts/review_experiments.py --config configs/cic2017.yaml --gap-minutes 5
  python scripts/review_experiments.py --config configs/cic2017.yaml --gap-minutes 10 --gap-offset 5  # control

  # second review: B6 + guard, deduplicated metrics, curves for Fig. 3 (see scripts/run_review2.sh)
  python scripts/review_experiments.py --config configs/cic2017.yaml --out review2 \
      --methods B1,XTriage,noguard,calibrated,B6,B6tier,B6band,B6cal

Results go to runs/<name>[_gapG]/results/<out>_per_seed.csv (default out: review), <out>_curves.npz and
review_duplicates.json.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from xtriage.config import deep_merge, load_config, run_dir  # noqa: E402
from xtriage.data.loaders import load_dataset  # noqa: E402
from xtriage.data.prepare import Prepared, prepare  # noqa: E402
from xtriage.engine.explain import Explainer  # noqa: E402
from xtriage.engine.pipeline import XTriageEngine, fit_detector, score_and_explain  # noqa: E402
from xtriage.eval.experiments import (VARIANTS, evaluate_engine, evaluate_priority,  # noqa: E402
                                      fit_supervised_priority, resolve_overrides, score_only)
from xtriage.eval.harness import get_prepared  # noqa: E402
from xtriage.eval.metrics import detection_metrics, workload_curve  # noqa: E402

log = logging.getLogger("review")
ALIASES = {"B1": "B1-score-only", "B3": "B3-raw-rules", "B6": "B6-supervised-priority", "XTriage": "XTriage",
           "noguard": "Abl-no-guard", "calibrated": "Fix-calibrated-guard",
           "B4": "B4-tree-surrogate", "B6tier": "B6-tier-order", "B6band": "B6-band-guard", "B6cal": "B6-calibrated-guard"}
# B6 variants: (guard, tier-first queue order)
B6_VARIANTS = {"B6-supervised-priority": (None, False), "B6-tier-order": (None, True),
               "B6-band-guard": ("band", True), "B6-calibrated-guard": ("calibrated", True)}


def _keys(X: pd.DataFrame) -> pd.Series:
    return pd.util.hash_pandas_object(X.round(6), index=False)


def dup_mask(prep: Prepared) -> np.ndarray:
    """Per test flow: does its exact feature vector also occur in the (sampled) tune window?"""
    return _keys(prep.test.X).isin(set(_keys(prep.tune.X))).to_numpy()


def duplicates(prep: Prepared) -> dict:
    """Share of test flows whose exact feature vector also occurs in the (sampled) tune window."""
    keys = _keys
    tk = keys(prep.tune.X)
    tune_all = set(tk)
    tune_p1 = set(tk[prep.tune.meta["priority"].to_numpy() == "P1"])
    ek = keys(prep.test.X).to_numpy()
    pr = prep.test.meta["priority"].to_numpy()
    out = {}
    for name, mask in (("P1", pr == "P1"), ("attack", pr != "P3"), ("benign", pr == "P3")):
        k = ek[mask]
        out[f"test_{name}_flows"] = int(mask.sum())
        out[f"test_{name}_dup_in_tune"] = float(np.mean([x in tune_all for x in k])) if len(k) else float("nan")
    k = ek[pr == "P1"]
    out["test_P1_dup_in_tune_P1"] = float(np.mean([x in tune_p1 for x in k])) if len(k) else float("nan")
    out["tune_priorities"] = pd.Series(prep.tune.meta["priority"]).value_counts().to_dict()
    out["test_priorities"] = pd.Series(pr).value_counts().to_dict()
    out["tune_classes"] = prep.tune.meta["label"].value_counts().to_dict()
    out["test_classes"] = prep.test.meta["label"].value_counts().to_dict()
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--gap-minutes", type=float, default=0.0)
    ap.add_argument("--gap-offset", type=float, default=0.0,
                    help="start of the dropped interval inside each block (control: drop the middle instead)")
    ap.add_argument("--methods", default="B1,XTriage,B3,noguard,calibrated,B6")
    ap.add_argument("--seeds", default=None, help="comma-separated; default: the config's seeds")
    ap.add_argument("--subsets", default="all,nodup",
                    help="all = full test set; nodup = test flows without an exact duplicate in the tune window")
    ap.add_argument("--out", default="review", help="output prefix: <out>_per_seed.csv, <out>_curves.npz")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s", datefmt="%H:%M:%S")
    for noisy in ("xtriage.engine.rules", "xtriage.engine.pipeline", "xtriage.eval.experiments"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    cfg = load_config(args.config)
    if args.gap_minutes:
        g, o = args.gap_minutes, args.gap_offset
        suffix = f"_gap{g:g}" + (f"_at{o:g}" if o else "")
        cfg_run = deep_merge(cfg, {"name": cfg["name"] + suffix, "split": {"gap_minutes": g, "gap_offset_minutes": o}})
        path = run_dir(cfg_run) / "prepared"
        if path.exists():
            prep = Prepared.load(path)
        else:
            prep = prepare(load_dataset(cfg), cfg_run)  # the original name keeps the data cache
            prep.save(path)
    else:
        cfg_run = cfg
        prep = get_prepared(cfg)
    res = run_dir(cfg_run) / "results"
    res.mkdir(parents=True, exist_ok=True)

    dups = duplicates(prep)
    dups["windows"] = prep.info.get("windows")
    with open(res / "review_duplicates.json", "w", encoding="utf-8") as fh:
        json.dump(dups, fh, indent=1, default=str)
    log.info("%s: %.1f%% of test P1 flows have an exact duplicate in the tune window", cfg_run["name"],
             100 * dups["test_P1_dup_in_tune"])

    methods = [ALIASES.get(m, m) for m in args.methods.split(",")]
    seeds = [int(s) for s in args.seeds.split(",")] if args.seeds else list(cfg["seeds"])
    budgets, theta = cfg["eval"]["budgets"], cfg["alert"]["theta"]
    taus = list(cfg["eval"].get("guard_taus", []))
    Xtu = prep.tune.X.to_numpy(dtype=np.float32)
    Xte = prep.test.X.to_numpy(dtype=np.float32)
    truth = prep.test.meta["priority"].to_numpy()
    dup = dup_mask(prep)
    flows = {"all": np.ones(len(truth), dtype=bool), "nodup": ~dup}
    subsets = args.subsets.split(",")
    rows, curves = [], {}
    for seed in seeds:
        t0 = time.perf_counter()
        det = fit_detector(prep, cfg_run, seed)
        ex = Explainer.from_config(det, prep.backgrounds[0], prep.feature_names, cfg_run["explain"], seed=seed)
        tune_sc = score_and_explain(det, ex, Xtu, theta)
        test_sc = score_and_explain(det, ex, Xte, theta)
        ai = test_sc.alert_idx
        engines, b6 = {}, None
        for subset in subsets:
            keep = flows[subset]
            pos = np.flatnonzero(keep[ai])  # alert positions whose flow is in the subset
            total_p1 = int(((truth == "P1") & keep).sum())
            dm = detection_metrics(test_sc.s[keep], test_sc.alert[keep],
                                   prep.test.meta["is_attack"].to_numpy()[keep], truth[keep])
            base = {"seed": seed, "split": cfg_run["name"], "subset": subset, "test_p1_flows": total_p1,
                    **{f"det_{k}": v for k, v in dm.items()}}
            for name in methods:
                if name == "B1-score-only":
                    m, order = score_only(test_sc, truth, total_p1, budgets, alert_subset=pos)
                elif name in B6_VARIANTS:
                    if b6 is None:
                        b6 = fit_supervised_priority(prep, cfg_run, seed, tune_sc, test_sc, Xtu, Xte, calibrate=True)
                    guard, tier_first = B6_VARIANTS[name]
                    m, order = evaluate_priority(b6, test_sc, truth, total_p1, budgets, cfg_run, guard=guard,
                                                 tier_first=tier_first, alert_subset=pos)
                    if guard == "calibrated":  # tau sweep (cheap: thresholds only)
                        for tau in taus:
                            mt, _ = evaluate_priority(b6, test_sc, truth, total_p1, budgets, cfg_run, guard=guard,
                                                      tau=tau, alert_subset=pos)
                            rows.append({**base, "method": f"{name}@tau", "tau": tau, **mt})
                else:
                    if name not in engines:
                        parts, learner, guard, ov = VARIANTS[name]
                        engines[name] = XTriageEngine.fit(prep, cfg_run, seed, detector=det, explainer=ex,
                                                          tune_scored=tune_sc, parts=parts, learner=learner,
                                                          guard=guard, overrides=resolve_overrides(ov, cfg_run))
                    m, order = evaluate_engine(engines[name], Xte, test_sc, truth, total_p1, budgets,
                                               alert_subset=pos)
                rows.append({**base, "method": name, **m})
                curves[f"{subset}|{name}|{seed}"] = workload_curve(order, truth[ai[pos]])
        pd.DataFrame(rows).to_csv(res / f"{args.out}_per_seed.csv", index=False)
        np.savez_compressed(res / f"{args.out}_curves.npz", **curves)
        done = {r["method"]: round(r.get("workload@90_frac", float("nan")), 3) for r in rows
                if r["seed"] == seed and r["subset"] == subsets[0] and "@" not in r["method"]}
        log.info("%s seed %d (%.0fs): W@90 %s", cfg_run["name"], seed, time.perf_counter() - t0, done)
    log.info("results in %s", res)


if __name__ == "__main__":
    main()
