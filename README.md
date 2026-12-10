# XTriage: explainable anomaly detection for digital forensic triage

XTriage turns the alerts of an unsupervised network anomaly detector into documented triage decisions
for the review of retained flow records:

1. **S1 Detection.** An isolation forest, trained on benign traffic only, scores every flow.
2. **S2 Attribution.** Exact interventional TreeSHAP explains each alert.
3. **S3 Representation.** Traffic-value bins, SHAP "top reason" flags and a score band.
4. **S4 Rule induction.** An ordered RIPPER rule list assigns P1 (escalate), P2 (review) or P3 (dismiss).
5. **S5 Guard.** A guard flags decisions the rules should not be trusted with. It may only raise
   attention.
6. **S6 Forensic record.** Every decision is written to a hash-chained, replayable Parquet ledger.

The repository also contains the streaming replay testbed, the evaluation harness (baselines,
ablations, explanation stability, limitation probes, accountability), the **XFT-Bench** exporter and
a Streamlit dashboard. The accompanying paper will be available as a preprint (link to follow); table
and figure numbers below refer to it.

## Install

Python 3.10 or later.

```bash
python -m venv .venv
source .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
```

To get the exact library versions behind the paper's results, which exact replay of recorded decisions
depends on, install from the lock file instead:

```bash
pip install -r requirements-lock.txt && pip install -e . --no-deps
```

## Quick start (synthetic data, about 3 minutes)

```bash
xtriage evaluate --config configs/smoke.yaml    # whole pipeline and all experiments
xtriage verify   --ledger runs/smoke/ledger     # check the hash chain
xtriage replay   --run runs/smoke --n 200       # re-derive 200 recorded decisions
xtriage dashboard --run runs/smoke              # alert queue, explanations, integrity view
```

Outputs go to `runs/<name>/`: `results/summary.md` (all tables), one CSV per experiment, figures,
`ledger/`, `artifacts/` (versioned detector, background sets and rule sets), `accountability.json`
and `xft-bench/`.

## Data

The corpora are not redistributed here. Download them from their providers, follow their terms of
use, and place them as follows:

| Config | Corpus | Files |
|---|---|---|
| `nf_unsw_nb15_v3` | NF-UNSW-NB15-v3 (UQ NetFlow v3) | `data/raw/NF-UNSW-NB15-v3.csv` |
| `nf_cse_cic_ids2018_v3` | NF-CSE-CIC-IDS2018-v3 (UQ NetFlow v3) | `data/raw/NF-CICIDS2018-v3.csv` |
| `cic2017` | CIC-IDS2017, original release | `data/raw/CIC2017/*.pcap_ISCX.csv` |

* **NetFlow v3.** Links are on <https://staff.itee.uq.edu.au/marius/NIDS_datasets/> (UQ Research
  Data Manager, sign-in required). Keep the file names of the download.
* **CIC-IDS2017.** Use the eight `GeneratedLabelledFlows` (TrafficLabelling) CSVs listed in
  `configs/cic2017.yaml`. These are the ones that carry `Flow ID`, addresses and `Timestamp`. For
  the corrected labels of Engelen et al., point `base_dir` and `files` at those CSVs; nothing else
  changes.

Identifiers (addresses, source port, timestamps, flow IDs) are kept in the record but never used as
model features. CSVs are read in chunks and cached as Parquet in `data/cache/`. For
NF-CSE-CIC-IDS2018-v3, `dataset.benign_keep: 0.1` keeps a deterministic 10% of benign rows and every
attack row.

## Reproducing the paper

Each real-data config runs ten seeds. The per-corpus results of the main runs are kept in
`docs/results_*/`; the figures are rebuilt from those copies.

| Paper item | Command | Output |
|---|---|---|
| Table II: B1–B4, XTriage, ablations, calibrated guard; Table IV probes; RQ2, RQ3, RQ5 | `xtriage evaluate --config configs/<corpus>.yaml` | `runs/<corpus>/results/` (`main_summary.csv`, `probe_*.csv`, `stability_*.csv`, `faithfulness.csv`), `accountability.json` |
| Table II: B6 (same-label XGBoost); leakage checks with a time gap and the mid-block control | `python scripts/review_experiments.py --config configs/<corpus>.yaml [--gap-minutes 5 --gap-offset 0]`, then `python scripts/review_summary.py` | `runs/review_summary.csv` |
| Fig. 3; NF-CIC-IDS2018 test flows without a duplicate in the tune window | `bash scripts/run_review2.sh` (Windows Git Bash: `PY=.venv/Scripts/python bash scripts/run_review2.sh`) | `runs/review2_summary.csv`, `docs/figures/fig_workload_cic2017.pdf` |
| Fig. 4 | `python docs/figures/make_figures.py` | `docs/figures/fig_results.pdf` |
| RQ2: correlated features, crowded top-5 boundary; deletion test with held-out baseline | `python scripts/stability_analysis.py`, `python scripts/faithfulness_marginal.py` (need the XFT-Bench export of the main run) | `runs/<corpus>/results/` |
| L7: cross-corpus transfer | `xtriage cross --train configs/nf_unsw_nb15_v3.yaml --test configs/nf_cse_cic_ids2018_v3.yaml` | `runs/nf_unsw_nb15_v3/results/probe_cross_nf_cse_cic_ids2018_v3.csv` |

Useful options: `xtriage evaluate --only main,stability` runs a subset of the experiments, and
`--set '{"seeds": [0]}'` overrides config values.

## XFT-Bench

`xtriage evaluate` exports the explained-triage data behind the results to `runs/<corpus>/xft-bench/`.
For every test flow it holds the score, percentile, fired rule, tier, guard status and oracle
priority. It also holds SHAP values for three detector seeds and five hashed background sets, the
splits, rule sets, priority map and configuration, plus a datasheet (`datasheet.md`) and rebuild
instructions (`regenerate.md`). The export is derived from the upstream corpora, which keep their own
licences, so it can be regenerated locally with the commands above.

## Repository layout

```
src/xtriage/
  data/        loaders (NetFlow v3, CICFlowMeter, synthetic), time-ordered splits, oracle, background sets
  engine/      S1 detector, S2 SHAP, S3 representation, S4 rules, S5 guard, S6 ledger, pipeline + replay
  testbed/     sensor threads -> JSON batches -> queue -> engine -> ledger writer
  eval/        metrics, experiments, stability, probes, accountability, harness
  bench/       XFT-Bench export and datasheet
dashboard/     Streamlit dashboard
configs/       smoke (synthetic), cic2017, nf_unsw_nb15_v3, nf_cse_cic_ids2018_v3
scripts/       follow-up experiments and summaries (B6, leakage, deduplication, stability)
docs/          figures of the paper and their scripts, result tables
tests/         pytest suite
```

## Design notes

* **Isolation-forest score.** The score is s(x) = −E[h(x)], the negative mean isolation depth. It
  ranks flows exactly as scikit-learn's score does and keeps TreeSHAP exact: φ₀ + Σφ = s (tested).
* **Percentile.** Scores are converted to the share of 50,000 held-out benign flows that score
  lower, so the alert threshold (q ≥ 0.95) means the same on every corpus.
* **Background sets.** SHAP is interventional over 100 benign flows from the fit window. The set's
  SHA-256 is stored with every decision.
* **Blocked split for the CIC corpora.** Each attack occupies one block of one day. After a
  benign-heavy fit window, the traffic is cut into 20-minute (CIC-IDS2017) or 30-minute (NF-CIC-IDS2018)
  blocks that alternate between tune and test. Some classes still fall on one side only, which tests
  unseen classes.
* **Multi-class RIPPER.** `wittgenstein`'s RIPPER is binary, so it is applied JRip-style: classes
  are learned from rarest to most frequent, and the most frequent class becomes the default rule.
* **Guard.** The default (`conservative`) may only raise attention. Contested P2/P3 decisions and
  default-rule decisions go to P2; contested P1 decisions stay P1 and are flagged. `calibrated`
  contests a non-escalation decision when its (rule, score band) cell let P1 events through on the
  tune window (smoothed share ≥ `guard.tau`). The send-everything-to-review variant is kept as the
  ablation `Abl-guard-review-tier`.
* **Mitigation variants (Table IV).** These are `Fix-calibrated-guard`, `Fix-SHAP-gated-bins`
  (`represent.gate_disc`), `Fix-no-port-bins` (`represent.exclude`) and `Fix-label-filter`
  (`rules.label_filter`, Brodley & Friedl 1999).
* **Workload@90** counts the P1 events the detector actually alerted on. Detector-level P1 recall
  and the end-to-end miss rate are reported separately.
* **Statistics.** Paired two-sided Wilcoxon tests over ten seeds (smallest attainable p = 0.002) and
  95% bootstrap intervals over seeds. The tests are exploratory and uncorrected.
* **Evasion probe.** Only attacker-controllable features are perturbed (padding, timing, port, within
  protocol limits). No traffic is generated.
* **Ledger integrity.** The hash chain is tamper-evident only against parties who cannot rewrite the
  whole ledger. Anchor the chain head outside the store (trusted timestamps, write-once media).

## Citation

See [CITATION.cff](CITATION.cff).

## License

The code is released under the [MIT License](LICENSE). The datasets are not covered by this licence
and remain under the terms of their providers.
