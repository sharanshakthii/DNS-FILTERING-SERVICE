"""
Combination-rule baselines.

The paper's main finding is that a weighted mean dilutes a confident signal.
This experiment asks the obvious follow-up: what would two simple
alternatives have done with exactly the same module outputs?

    weighted mean  S = sum(w_i s_i) / sum(w_i)       (shipped RiskAggregator)
    max            S = max(s_i)
    noisy-OR       S = 1 - prod(1 - s_i)

All three use only modules whose status is ok, and a row counts as positive
when S >= 0.5 (the shipped FLAG threshold; BLOCK at 0.8 is also positive, so
the flag threshold alone decides). A row with no usable module is negative,
as UNKNOWN is everywhere else in the evaluation.

Module scores are computed once per row with the production module classes;
the rules only re-combine them. The weighted-mean column is checked against
the published results, so any difference between rules comes from the rule.
Nothing is tuned: weights, thresholds and models are the shipped ones.
"""

from __future__ import annotations

from datetime import datetime
from math import prod

from engine.aggregator import RiskAggregator
from engine.decision import DecisionEngine
from engine.modules.base import STATUS_OK, QueryContext

from .metrics import confusion
from .real_eval import build_modules

FLAG_AT = 0.5
RULES = ("weighted_mean", "max", "noisy_or")


def combine(rule: str, scores: dict[str, float], weights: dict[str, float]) -> float | None:
    """Aggregate score under `rule`, or None when no module was usable."""
    if not scores:
        return None
    if rule == "weighted_mean":
        total = sum(weights[m] for m in scores)
        return sum(weights[m] * s for m, s in scores.items()) / total if total else 0.0
    if rule == "max":
        return max(scores.values())
    if rule == "noisy_or":
        return 1.0 - prod(1.0 - s for s in scores.values())
    raise ValueError(rule)


def score_rules(per_row: list[dict[str, float]], labels: list[int]) -> dict:
    weights = RiskAggregator().weights
    out = {}
    for rule in RULES:
        preds = []
        for scores in per_row:
            s = combine(rule, scores, {m: weights.get(m, 0.5) for m in scores})
            preds.append(int(s is not None and s >= FLAG_AT))
        out[rule] = confusion(labels, preds).as_dict()
    return out


def synthetic(harness, modules: tuple[str, ...]) -> dict:
    """The synthetic ablation set, all five modules."""
    results = harness.run(modules)
    per_row = [r.module_scores for r in results]
    labels = [r.label for r in results]
    published = confusion(labels, [r.predicted for r in results]).as_dict()
    return {"rules": score_rules(per_row, labels),
            "published_weighted_mean": published}


def real_world(rows, rdap, meta, *, brands, official, dga_model_path,
               names=("dga", "typosquat", "rdap")) -> dict:
    """The real-world set, TI off, the given heuristic modules."""
    collected_ts = datetime.fromisoformat(meta["collected_at"]).timestamp()
    modules = build_modules(rdap, collected_ts, brands, official,
                            dga_model_path)
    ctxs = [QueryContext(qname=r.domain, qtype="A", client_id="eval",
                         timestamp=collected_ts) for r in rows]
    per_module = {n: [DecisionEngine([modules[n]]).evaluate(c)[0] for c in ctxs]
                  for n in names}
    per_row = [{n: per_module[n][i].score for n in names
                if per_module[n][i].status == STATUS_OK}
               for i in range(len(rows))]
    labels = [r.label for r in rows]

    aggregator = RiskAggregator()
    published = [int(aggregator.aggregate([per_module[n][i] for n in names])
                     ["verdict"] in ("FLAG", "BLOCK"))
                 for i in range(len(rows))]
    return {"rules": score_rules(per_row, labels),
            "published_weighted_mean": confusion(labels, published).as_dict()}
