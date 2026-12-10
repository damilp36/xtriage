#!/usr/bin/env bash
# Second-review experiments: B6 + classifier guard, deduplicated ("nodup") metrics, per-seed curves for Fig. 3.
# Reuses the cached prepared splits in runs/<name>/prepared; needs the corpora only if a split is not cached.
# Run from the repository root:  bash scripts/run_review2.sh     (Windows Git Bash: PY=.venv/Scripts/python)
set -euo pipefail
PY=${PY:-.venv/bin/python}
M=B1,XTriage,B3,B4,noguard,calibrated,B6,B6tier,B6band,B6cal
for c in nf_unsw_nb15_v3 nf_cse_cic_ids2018_v3 cic2017; do
  "$PY" scripts/review_experiments.py --config "configs/$c.yaml" --out review2 --methods "$M"
done
# repeat every split variant of the first review that exists, e.g. runs/cic2017_gap10 or runs/cic2017_gap5_at10
shopt -s nullglob
for d in runs/*_gap*/; do
  n=$(basename "$d")
  if [[ $n =~ ^(.+)_gap([0-9.]+)(_at([0-9.]+))?$ ]]; then
    "$PY" scripts/review_experiments.py --config "configs/${BASH_REMATCH[1]}.yaml" --out review2 --methods "$M" \
      --gap-minutes "${BASH_REMATCH[2]}" --gap-offset "${BASH_REMATCH[4]:-0}"
  fi
done
"$PY" scripts/review2_summary.py
"$PY" docs/figures/make_figures.py
