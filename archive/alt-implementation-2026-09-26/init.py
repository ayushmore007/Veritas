"""Phase 5: conventional ML baseline and explainability on the leak-free feature view."""

from veritas.baselines.dataset import FlowDataset, drop_constant_features, load_dataset
from veritas.baselines.explain import faithfulness_test, global_importance
from veritas.baselines.model import BaselineModel, evaluate_baseline, train_baseline

__all__ = [
    "BaselineModel",
    "FlowDataset",
    "drop_constant_features",
    "evaluate_baseline",
    "faithfulness_test",
    "global_importance",
    "load_dataset",
    "train_baseline",
]