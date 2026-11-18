"""Statistics for comparing two configurations on a small labelled set, with no model call.

Why it exists: on 40-200 items only large differences can be told from noise, and the naive interval is too narrow when the items are not independent (the labelled vulnerabilities of one repository,
the cells of one design, share code and style). The method follows Miller, "Adding Error Bars to Evals" (arXiv 2411.00640): compare configurations on the per-item difference (paired), take the
standard error over clusters (repository or design), average K repeated runs of an item before doing anything else, and say what difference the sample could have detected at all.

    from eval.stats import paired, minimum_detectable_effect
    r = paired(a_scores, b_scores, clusters)       # per-item scores of two configurations, same order
    r["diff"], r["ci"], r["se_clustered"], r["se_naive"], r["correlation"]
"""

from __future__ import annotations

import math
import random
from statistics import NormalDist

_N = NormalDist()


def _mean(xs: list[float]) -> float:
    return sum(xs) / len(xs)


def _cluster_se(values: list[float], clusters: list) -> float:
    """Cluster-robust standard error of the mean: the items of a cluster are summed before their deviations from the mean are squared, so items that move together count as one piece of evidence."""
    n, m = len(values), _mean(values)
    by: dict = {}
    for v, c in zip(values, clusters):
        by[c] = by.get(c, 0.0) + (v - m)
    return math.sqrt(sum(s * s for s in by.values())) / n


def paired(a: list[float], b: list[float], clusters: list | None = None, n_boot: int = 10000, seed: int = 0) -> dict:
    """Paired comparison of configurations A and B on the same items (b minus a). `clusters`: a label per item (default: every item alone). Returns the mean difference, the naive and the
    cluster-robust standard errors, a 95% interval from a cluster bootstrap, the correlation of the two score lists, and how many items favour each side."""
    if len(a) != len(b) or not a:
        raise ValueError("the two score lists must have the same, non-zero length")
    clusters = clusters if clusters is not None else list(range(len(a)))
    d = [y - x for x, y in zip(a, b)]
    n, m = len(d), _mean(d)
    var = sum((x - m) ** 2 for x in d) / (n - 1) if n > 1 else 0.0
    groups: dict = {}
    for v, c in zip(d, clusters):
        groups.setdefault(c, []).append(v)
    keys, rng, boots = list(groups), random.Random(seed), []
    for _ in range(n_boot):
        pick = [x for k in (rng.choice(keys) for _ in keys) for x in groups[k]]
        boots.append(_mean(pick))
    boots.sort()
    ma, mb = _mean(a), _mean(b)
    sa, sb = math.sqrt(sum((x - ma) ** 2 for x in a)), math.sqrt(sum((x - mb) ** 2 for x in b))
    corr = (sum((x - ma) * (y - mb) for x, y in zip(a, b)) / (sa * sb)) if sa and sb else float("nan")
    return {"n": n, "clusters": len(keys), "mean_a": ma, "mean_b": mb, "diff": m, "se_naive": math.sqrt(var / n), "se_clustered": _cluster_se(d, clusters),
            "ci": (boots[int(0.025 * n_boot)], boots[int(0.975 * n_boot) - 1]), "correlation": corr, "b_better": sum(x > 0 for x in d), "a_better": sum(x < 0 for x in d)}


def average_repeats(runs: list[list[float]]) -> list[float]:
    """K repeated runs of the same N items (K lists of N scores) -> N per-item means. Do this before any standard error: K x N answers are not K x N independent items."""
    return [_mean(col) for col in zip(*runs)]


def minimum_detectable_effect(n: int, variance_of_difference: float, alpha: float = 0.05, power: float = 0.8) -> float:
    """The smallest true difference between two configurations that n items could show (two-sided test).

    `variance_of_difference` is the variance of the per-item (A - B) score. When each item is run K times and the runs are averaged, it is omega^2 + sigma_A^2/K + sigma_B^2/K, where omega^2 is the
    variance of the true per-item difference and sigma^2 the run-to-run noise of one configuration (Miller's formula), so more repeats shrink only the noise part."""
    z = _N.inv_cdf(1 - alpha / 2) + _N.inv_cdf(power)
    return z * math.sqrt(variance_of_difference / n)


def required_items(delta: float, variance_of_difference: float, alpha: float = 0.05, power: float = 0.8) -> int:
    """How many items to detect a true difference of `delta`."""
    z = _N.inv_cdf(1 - alpha / 2) + _N.inv_cdf(power)
    return math.ceil(z * z * variance_of_difference / (delta * delta))
