"""Phase 9 evaluation machinery — splits, sample-size gates, decision stability.

Used from Phase 4 onward so that no phase can quietly report a metric its data cannot support.
"""

from veritas.eval.experiments import EXPERIMENTS, build_context, run_all
from veritas.eval.splits import (
    MIN_TEST_PER_CLASS,
    SPLITS,
    SplitManifest,
    assess_sufficiency,
    make_splits,
)
from veritas.eval.stability import STABLE_AGREEMENT, measure_stability

__all__ = [
    "EXPERIMENTS",
    "MIN_TEST_PER_CLASS",
    "SPLITS",
    "STABLE_AGREEMENT",
    "SplitManifest",
    "assess_sufficiency",
    "build_context",
    "run_all",
    "make_splits",
    "measure_stability",
]