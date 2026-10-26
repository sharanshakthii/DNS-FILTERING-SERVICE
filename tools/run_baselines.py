"""
Combination-rule baselines on the published datasets. No network access.

    python tools/run_baselines.py

Re-combines the same module outputs with the weighted mean, max and noisy-OR
(see experiments/baselines.py) on:
  - the synthetic set (datasets/eval_dev.csv), all five modules, DGA v1;
  - the real-world set (datasets/real_20261015.csv), TI off, DGA + typosquat
    + RDAP, once with DGA v1 and once with DGA v2.
Writes experiments/results/baselines.json and prints the table.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiments.baselines import RULES, real_world, synthetic   # noqa: E402
from experiments.harness import ALL_MODULES, Harness, load_rows   # noqa: E402
from experiments.real_eval import load                           # noqa: E402

FIXED_NOW = 2_000_000_000.0          # as tools/run_experiments.py
BRANDS = ["google", "paypal", "microsoft", "apple", "amazon", "facebook",
          "instagram", "netflix", "linkedin", "github"]
MODELS = {"v1": ROOT / "models/dga/dga_model.json",
          "v2": ROOT / "models/dga/dga_model_v2.json"}


def main() -> int:
    logging.getLogger("engine.aggregator").setLevel(logging.ERROR)
    out = {"rules": list(RULES), "flag_at": 0.5}

    rows = load_rows(ROOT / "datasets/eval_dev.csv")
    harness = Harness(rows, model_path=str(MODELS["v1"]), now=FIXED_NOW)
    out["synthetic"] = synthetic(harness, ALL_MODULES)

    real_rows, rdap, meta = load(ROOT / "datasets/real_20261015.csv")
    for tag, model in MODELS.items():
        out[f"real_world_dga_{tag}"] = real_world(
            real_rows, rdap, meta, brands=BRANDS,
            official=[f"{b}.com" for b in BRANDS], dga_model_path=str(model))

    path = ROOT / "experiments/results/baselines.json"
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")

    for key in ("synthetic", "real_world_dga_v1", "real_world_dga_v2"):
        pub = out[key]["published_weighted_mean"]
        print(f"\n{key}  (published weighted mean: P {pub['precision']:.3f} "
              f"R {pub['recall']:.3f})")
        print(f"  {'rule':14} {'P':>6} {'R':>6} {'F1':>6} {'FPR':>6}")
        for rule in RULES:
            m = out[key]["rules"][rule]
            print(f"  {rule:14} {m['precision']:6.3f} {m['recall']:6.3f} "
                  f"{m['f1']:6.3f} {m['false_positive_rate']:6.3f}")
    print(f"\nwrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
