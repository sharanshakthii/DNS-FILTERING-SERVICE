"""Combination-rule baselines (experiments/baselines.py)."""

import pytest

from experiments.baselines import combine, score_rules

W = {"ti": 1.0, "nrd": 0.4, "dga": 0.5}


def test_weighted_mean_matches_the_aggregator_formula():
    # one confident module among quiet ones is diluted: 0.5 / 1.9
    s = combine("weighted_mean", {"ti": 0.0, "nrd": 0.0, "dga": 1.0}, W)
    assert s == pytest.approx(0.5 / 1.9)


def test_max_lets_one_confident_signal_stand():
    assert combine("max", {"ti": 0.0, "nrd": 0.0, "dga": 0.9}, W) == 0.9


def test_noisy_or_accumulates_independent_evidence():
    s = combine("noisy_or", {"nrd": 0.5, "dga": 0.5}, W)
    assert s == pytest.approx(0.75)


def test_no_usable_module_gives_no_score():
    for rule in ("weighted_mean", "max", "noisy_or"):
        assert combine(rule, {}, W) is None


def test_unknown_rule_is_rejected():
    with pytest.raises(ValueError):
        combine("median", {"dga": 1.0}, W)


def test_rows_without_evidence_count_as_negative():
    out = score_rules([{}, {"dga": 0.9}], labels=[1, 1])
    assert out["max"]["recall"] == 0.5
    assert out["weighted_mean"]["recall"] == 0.5
