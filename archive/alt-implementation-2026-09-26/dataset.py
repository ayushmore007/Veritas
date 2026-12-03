"""Phase 5 dataset assembly: enriched flow records → leak-free feature matrix.

Everything a model sees passes through `behavioural_features()`. The twin keeps the five-tuple and
the capture clock because replay needs them; a model must never see them, because in this testbed
`dst_port` *is* the label (see `docs/test-plan.md`).

Rows are also tagged with their split assignment and their evasion variant, so Phase 6 can score
evaded flows without retraining and Phase 9 can hold whole variants out.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from veritas.capture.records import EnrichedFlowRegistry
from veritas.features import behavioural_features


@dataclass
class FlowDataset:
    X: np.ndarray
    y: np.ndarray                 # binary: 1 = malicious
    y_attack: np.ndarray          # attack type or "benign"
    feature_names: list[str]
    flow_ids: list[str]
    groups: list[str]             # capture_id — the split unit
    scenarios: list[str]
    variants: list[str]           # evasion variant, "none" for clean traffic

    def __len__(self) -> int:
        return len(self.flow_ids)

    def subset(self, mask: list[bool] | np.ndarray) -> FlowDataset:
        mask = np.asarray(mask, dtype=bool)
        idx = np.where(mask)[0]
        return FlowDataset(
            X=self.X[idx],
            y=self.y[idx],
            y_attack=self.y_attack[idx],
            feature_names=self.feature_names,
            flow_ids=[self.flow_ids[i] for i in idx],
            groups=[self.groups[i] for i in idx],
            scenarios=[self.scenarios[i] for i in idx],
            variants=[self.variants[i] for i in idx],
        )

    def by_flow_ids(self, wanted: set[str]) -> FlowDataset:
        return self.subset([fid in wanted for fid in self.flow_ids])

    def by_variant(self, variant: str) -> FlowDataset:
        return self.subset([v == variant for v in self.variants])

    def class_counts(self) -> dict[str, int]:
        return {
            "benign": int((self.y == 0).sum()),
            "malicious": int((self.y == 1).sum()),
        }


def _clean(value: Any) -> float:
    """CICFlowMeter emits inf for rates on zero-duration flows; models cannot consume those."""
    try:
        f = float(value)
    except (TypeError, ValueError):
        return 0.0
    if np.isnan(f) or np.isinf(f):
        return 0.0
    return f


def load_dataset(
    features_path: Path,
    *,
    feature_names: list[str] | None = None,
) -> FlowDataset:
    records = EnrichedFlowRegistry(features_path).load_all()
    if not records:
        raise FileNotFoundError(f"No enriched flow records in {features_path}")

    if feature_names is None:
        # Intersect across records so a column missing from one capture cannot shift the matrix.
        common: set[str] | None = None
        for rec in records:
            keys = set(behavioural_features(rec.cicflowmeter))
            common = keys if common is None else (common & keys)
        feature_names = sorted(k for k in (common or set()))

    rows = []
    y = []
    y_attack = []
    flow_ids = []
    groups = []
    scenarios = []
    variants = []

    for rec in records:
        feats = behavioural_features(rec.cicflowmeter)
        rows.append([_clean(feats.get(name, 0.0)) for name in feature_names])
        gt = rec.ground_truth
        y.append(1 if gt.get("traffic_class") == "malicious" else 0)
        y_attack.append(gt.get("attack_type") or "benign")
        flow_ids.append(rec.flow_id)
        groups.append(rec.capture_id)
        scenarios.append(str(gt.get("scenario_id")))
        variants.append(str((gt.get("evasion") or {}).get("variant", "none")))

    return FlowDataset(
        X=np.asarray(rows, dtype=float),
        y=np.asarray(y, dtype=int),
        y_attack=np.asarray(y_attack, dtype=object),
        feature_names=list(feature_names),
        flow_ids=flow_ids,
        groups=groups,
        scenarios=scenarios,
        variants=variants,
    )


def drop_constant_features(dataset: FlowDataset) -> FlowDataset:
    """Remove columns with no variance — they carry no signal and break some explainers."""
    keep = [i for i in range(dataset.X.shape[1]) if float(np.std(dataset.X[:, i])) > 0.0]
    return FlowDataset(
        X=dataset.X[:, keep],
        y=dataset.y,
        y_attack=dataset.y_attack,
        feature_names=[dataset.feature_names[i] for i in keep],
        flow_ids=dataset.flow_ids,
        groups=dataset.groups,
        scenarios=dataset.scenarios,
        variants=dataset.variants,
    )