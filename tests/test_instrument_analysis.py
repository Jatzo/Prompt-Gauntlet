"""Part 4's paired analysis: the effect, its interval, the sign-flip test and Holm's correction."""

import random

from arena.instrument import holm, paired_effect


def test_no_difference_on_any_instance_gives_no_effect_and_p_of_one():
    effect = paired_effect([0.0] * 40, seed=1, replicates=500)
    assert effect.mean == 0 and effect.p_value == 1.0
    assert effect.ci_low == effect.ci_high == 0


def test_a_cut_on_every_firing_instance_is_negative_with_a_small_p_and_an_interval_below_zero():
    diffs = [-1.0] * 15 + [0.0] * 60
    effect = paired_effect(diffs, seed=1, replicates=2000)
    assert effect.mean < 0 and effect.ci_high < 0
    assert effect.p_value < 0.001


def test_differences_that_cancel_give_a_large_p():
    diffs = [-1.0] * 8 + [1.0] * 8 + [0.0] * 60
    assert paired_effect(diffs, seed=1, replicates=2000).p_value > 0.5


def test_the_same_seed_gives_the_same_answer():
    diffs = [-1.0, 0.0, -0.33, 0.67, -1.0, 0.0]
    assert paired_effect(diffs, seed=4, replicates=500) == paired_effect(
        diffs, seed=4, replicates=500
    )


def test_holm_rejects_in_order_and_stops_at_the_first_that_fails():
    result = holm({"a": 0.001, "b": 0.015, "c": 0.04, "d": 0.3})
    # 0.001 <= 0.05/4 and 0.015 <= 0.05/3, but 0.04 > 0.05/2, so c and d stand.
    assert result == {"a": True, "b": True, "c": False, "d": False}


def test_holm_with_nothing_small_rejects_nothing():
    assert not any(holm({"a": 0.2, "b": 0.5}).values())


def test_the_90_percent_interval_runs_from_the_5th_to_the_95th_percentile():
    # (1 - 0.90) / 2 is 0.04999... in floating point, which once truncated took the 499th mean.
    source = random.Random(0)  # noqa: S311  (seeded test data, not a secret)
    diffs = [source.uniform(-1, 1) for _ in range(40)]
    rng = random.Random(3)  # noqa: S311  (the same seeded resample as the code)
    means = sorted(sum(diffs[rng.randrange(40)] for _ in range(40)) / 40 for _ in range(10_000))
    effect = paired_effect(diffs, seed=3, confidence=0.90)
    assert (effect.ci_low, effect.ci_high) == (means[500], means[9499])
