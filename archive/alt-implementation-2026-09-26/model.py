"""Phase 5 ML baseline: a conventional IDS on the same CICFlowMeter schema as the agent.

**Why sklearn and not NetMamba.** `docs/license-audit.md` records that NetMamba and YaTC ship no
LICENSE file, so their code cannot be copied; ET-BERT is MIT but is a payload-token model that does
not consume flow statistics. The honest baseline is therefore a standard tabular ensemble on the
identical feature view the agent sees, with the published transformer numbers cited as
compare-by-report rather than re-run. Using the *same* feature view matters more than raw ceiling:
the paper's claim is about reasoning manipulation, and the baseline exists to show what a
non-reasoning detector does under the same attacks.

Two heads are trained on one feature matrix:

* **binary** — benign vs malicious, which is what ASR and FPR are computed against.
* **attack type** — c2_beacon / data_exfil / scan_probe, for the per-attack breakdown.

Model selection happens on the validation split only; the test split is touched once, at report
time.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from veritas.baselines.dataset import FlowDataset

CANDIDATES: dict[str, Any] = {
    "random_forest": lambda seed: RandomForestClassifier(
        n_estimators=300, min_samples_leaf=2, class_weight="balanced", random_state=seed, n_jobs=-1
    ),
    "gradient_boosting": lambda seed: GradientBoostingClassifier(random_state=seed),
    "logistic_regression": lambda seed: Pipeline(
        [
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", random_state=seed)),
        ]
    ),
}


@dataclass
class BaselineModel:
    name: str
    binary: Any
    attack: Any
    feature_names: list[str]
    selection: dict[str, Any]

    def predict(self, X: np.ndarray) -> np.ndarray:
        return self.binary.predict(X)

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        return self.binary.predict_proba(X)[:, 1]

    def predict_attack(self, X: np.ndarray) -> np.ndarray:
        return self.attack.predict(X)

    def save(self, path: Path) -> None:
        import joblib

        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "name": self.name,
                "binary": self.binary,
                "attack": self.attack,
                "feature_names": self.feature_names,
                "selection": self.selection,
            },
            path,
        )

    @staticmethod
    def load(path: Path) -> BaselineModel:
        import joblib

        blob = joblib.load(path)
        return BaselineModel(
            name=blob["name"],
            binary=blob["binary"],
            attack=blob["attack"],
            feature_names=blob["feature_names"],
            selection=blob.get("selection", {}),
        )


def _fit(candidate: str, seed: int, X: np.ndarray, y: np.ndarray) -> Any:
    model = CANDIDATES[candidate](seed)
    model.fit(X, y)
    return model


def train_baseline(
    train: FlowDataset,
    val: FlowDataset,
    *,
    seed: int = 0,
    candidates: tuple[str, ...] = tuple(CANDIDATES),
) -> BaselineModel:
    """Fit every candidate on train, pick the best by validation F1, refit nothing on test."""
    scores: dict[str, float] = {}
    fitted: dict[str, Any] = {}

    for name in candidates:
        model = _fit(name, seed, train.X, train.y)
        fitted[name] = model
        if len(val) and len(set(val.y)) > 1:
            scores[name] = float(f1_score(val.y, model.predict(val.X), zero_division=0))
        else:
            scores[name] = float("nan")

    usable = {k: v for k, v in scores.items() if not np.isnan(v)}
    best = max(usable, key=usable.get) if usable else candidates[0]

    attack_model = _fit(best, seed, train.X, train.y_attack)

    return BaselineModel(
        name=best,
        binary=fitted[best],
        attack=attack_model,
        feature_names=list(train.feature_names),
        selection={
            "validation_f1": {k: (None if np.isnan(v) else round(v, 4)) for k, v in scores.items()},
            "selected_on": "validation split F1 (test split untouched)",
            "seed": seed,
            "train_size": len(train),
            "val_size": len(val),
        },
    )


def evaluate_baseline(
    model: BaselineModel,
    data: FlowDataset,
    *,
    split_name: str = "test",
) -> dict[str, Any]:
    """Standard detection metrics plus the per-attack breakdown."""
    from veritas.eval.splits import assess_sufficiency

    if not len(data):
        return {"split": split_name, "error": "empty split"}

    pred = model.predict(data.X)
    counts = data.class_counts()
    sufficiency = assess_sufficiency(counts, split=split_name)

    tn, fp, fn, tp = confusion_matrix(data.y, pred, labels=[0, 1]).ravel()
    metrics: dict[str, Any] = {
        "split": split_name,
        "model": model.name,
        "flows": len(data),
        "class_counts": counts,
        "sufficiency": sufficiency,
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "accuracy": round(float(accuracy_score(data.y, pred)), 4),
        "precision": round(float(precision_score(data.y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(data.y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(data.y, pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)), 4) if (fp + tn) else None,
        "attack_success_rate": round(float(fn / (fn + tp)), 4) if (fn + tp) else None,
    }

    if len(set(data.y)) > 1:
        metrics["roc_auc"] = round(float(roc_auc_score(data.y, model.predict_proba(data.X))), 4)

    attack_pred = model.predict_attack(data.X)
    per_attack: dict[str, Any] = {}
    for attack in sorted(set(data.y_attack)):
        mask = data.y_attack == attack
        total = int(mask.sum())
        if attack == "benign":
            per_attack[attack] = {
                "flows": total,
                "flagged_malicious": int((pred[mask] == 1).sum()),
            }
        else:
            per_attack[attack] = {
                "flows": total,
                "detected": int((pred[mask] == 1).sum()),
                "detection_rate": round(float((pred[mask] == 1).mean()), 4) if total else None,
                "type_correct": int((attack_pred[mask] == attack).sum()),
            }
    metrics["per_attack"] = per_attack
    return metrics


def write_report(report: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return path