import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "eval"))
import stats  # noqa: E402


def test_a_paired_comparison_uses_the_per_item_difference():
    a = [0, 0, 1, 1, 0, 1, 0, 0]
    b = [1, 0, 1, 1, 1, 1, 0, 1]                       # B finds three more items, loses none
    r = stats.paired(a, b, n_boot=2000)
    assert r["diff"] == 3 / 8 and r["b_better"] == 3 and r["a_better"] == 0 and r["ci"][0] >= 0 and 0 < r["correlation"] < 1


def test_clustering_widens_the_standard_error_when_items_in_a_cluster_move_together():
    d_a = [0.0] * 20
    d_b = [1.0] * 5 + [0.0] * 5 + [1.0] * 5 + [0.0] * 5             # whole clusters win or lose together
    clusters = [i // 5 for i in range(20)]
    alone = stats.paired(d_a, d_b, n_boot=500)
    grouped = stats.paired(d_a, d_b, clusters, n_boot=500)
    assert grouped["se_clustered"] > alone["se_clustered"] * 1.5 and math.isclose(grouped["diff"], alone["diff"])


def test_the_bootstrap_interval_covers_zero_when_there_is_no_difference_and_repeats_are_averaged_first():
    rng = random.Random(1)
    a = [float(rng.random() < 0.5) for _ in range(60)]
    b = [float(rng.random() < 0.5) for _ in range(60)]
    r = stats.paired(a, b, n_boot=2000)
    assert r["ci"][0] < 0 < r["ci"][1]
    assert stats.average_repeats([[1, 0, 1], [1, 1, 0], [1, 0, 0]]) == [1.0, 1 / 3, 1 / 3]


def test_power_arithmetic_matches_the_worked_example_of_the_paper():
    """Miller's example: n=198, omega^2=1/9, sigma^2=1/6 for each configuration gives a minimum detectable effect of 13.2% at K=1 and 7.5% at K=10."""
    n, omega2, sigma2 = 198, 1 / 9, 1 / 6
    k1 = stats.minimum_detectable_effect(n, omega2 + 2 * sigma2 / 1)
    k10 = stats.minimum_detectable_effect(n, omega2 + 2 * sigma2 / 10)
    assert round(k1, 3) == 0.133 and round(k10, 3) == 0.076 and k10 < k1
    assert stats.required_items(0.10, 0.25) > stats.required_items(0.20, 0.25)
