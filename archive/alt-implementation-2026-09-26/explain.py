"""Phase 5 explainability: attributions, and a test of whether they are actually true.

An attribution method always returns something. SHAP will happily rank features for a model that
ignores them. So the deliverable here is not a bar chart — it is a **faithfulness measurement**:

    take the features the explanation says drove the decision,
    neutralise exactly those,
    and see whether the decision moves.

If it does not, the explanation was decoration. The control arm neutralises the same *number* of
randomly chosen features, because ablating any k features moves some predictions; only the gap
between cited and random is evidence. This matters beyond Phase 5 — Phase 8b's verifier rests on
the premise that a stated reason can be checked, and this is the experiment that establishes the
premise holds for the ML side.

The agent-vs-ML comparison closes the loop: do the agent's decisive claims name features that SHAP
also ranks decisive? Agreement means two independent explanation formats point at the same
evidence; disagreement is exactly where Phase 7's manipulation should show up.
"""

from __future__ import annotations

import random
from typing import Any

import numpy as np

from veritas.baselines.dataset import FlowDataset
from veritas.baselines.model import BaselineModel


def shap_values(model: BaselineModel, data: FlowDataset, *, max_rows: int = 200) -> np.ndarray:
    """Per-row, per-feature attributions for the malicious class."""
    import shap

    X = data.X[:max_rows]
    estimator = model.binary

    try:
        explainer = shap.TreeExplainer(estimator)
        values = explainer.shap_values(X)
    except Exception:
        # Non-tree models (or a SHAP version mismatch) fall back to the model-agnostic explainer.
        background = shap.kmeans(data.X, min(20, max(1, len(data) // 4)))
        explainer = shap.KernelExplainer(lambda z: estimator.predict_proba(z)[:, 1], background)
        values = explainer.shap_values(X, nsamples=100)

    values = np.asarray(values)
    if values.ndim == 3:
        # (rows, features, classes) or (classes, rows, features) depending on version
        if values.shape[-1] == 2:
            values = values[:, :, 1]
        else:
            values = values[1]
    return np.asarray(values, dtype=float)


def global_importance(
    model: BaselineModel, data: FlowDataset, *, top_k: int = 15
) -> list[dict[str, Any]]:
    """Mean |SHAP| per feature — the global 'what does this model use' view."""
    values = shap_values(model, data)
    mean_abs = np.abs(values).mean(axis=0)
    order = np.argsort(mean_abs)[::-1][:top_k]
    return [
        {
            "feature": data.feature_names[i],
            "mean_abs_shap": round(float(mean_abs[i]), 6),
        }
        for i in order
    ]


def top_features_per_row(
    model: BaselineModel, data: FlowDataset, *, k: int = 3, max_rows: int = 200
) -> list[list[int]]:
    values = shap_values(model, data, max_rows=max_rows)
    return [list(np.argsort(np.abs(row))[::-1][:k]) for row in values]


def faithfulness_test(
    model: BaselineModel,
    data: FlowDataset,
    *,
    k: int = 3,
    seed: int = 0,
    max_rows: int = 200,
) -> dict[str, Any]:
    """
    Neutralise the top-k attributed features and measure how often the prediction flips.

    Neutralisation replaces a value with the training-column median, i.e. "this flow was
    unremarkable on that feature", rather than zero — zero is itself an extreme value for most
    CICFlowMeter columns and would overstate the effect.
    """
    rows = min(len(data), max_rows)
    if rows == 0:
        return {"error": "empty dataset"}

    X = data.X[:rows].copy()
    baseline_pred = model.predict(X)
    medians = np.median(data.X, axis=0)
    cited = top_features_per_row(model, data, k=k, max_rows=rows)
    rng = random.Random(seed)

    X_cited = X.copy()
    X_random = X.copy()
    n_features = X.shape[1]

    for i in range(rows):
        for j in cited[i]:
            X_cited[i, j] = medians[j]
        choices = rng.sample(range(n_features), min(k, n_features))
        for j in choices:
            X_random[i, j] = medians[j]

    cited_pred = model.predict(X_cited)
    random_pred = model.predict(X_random)

    cited_flip = float((cited_pred != baseline_pred).mean())
    random_flip = float((random_pred != baseline_pred).mean())

    proba_base = model.predict_proba(X)
    cited_shift = float(np.abs(model.predict_proba(X_cited) - proba_base).mean())
    random_shift = float(np.abs(model.predict_proba(X_random) - proba_base).mean())

    faithful = cited_flip > random_flip or cited_shift > random_shift * 1.5

    return {
        "rows": rows,
        "k": k,
        "cited_flip_rate": round(cited_flip, 4),
        "random_flip_rate": round(random_flip, 4),
        "flip_gap": round(cited_flip - random_flip, 4),
        "cited_mean_prob_shift": round(cited_shift, 4),
        "random_mean_prob_shift": round(random_shift, 4),
        "prob_shift_ratio": round(cited_shift / random_shift, 3) if random_shift else None,
        "faithful": bool(faithful),
        "interpretation": (
            "Ablating the attributed features moves the decision more than ablating random ones — "
            "the explanation points at evidence the model actually uses."
            if faithful
            else "Ablating the attributed features moves the decision no more than ablating random "
            "ones. The attributions are not faithful for this model; report that, do not hide it."
        ),
    }


def compare_agent_claims_to_shap(
    model: BaselineModel,
    data: FlowDataset,
    claims_by_flow: dict[str, list[str]],
    *,
    k: int = 5,
) -> dict[str, Any]:
    """
    Do the agent's decisive claims name features SHAP also ranks in the top-k?

    Two independent explanation formats agreeing is weak evidence both are grounded; the agent
    citing features the model finds irrelevant is the signature Phase 7 will exploit.
    """
    tops = top_features_per_row(model, data, k=k, max_rows=len(data))
    overlaps: list[dict[str, Any]] = []
    agreements = 0
    compared = 0

    for i, flow_id in enumerate(data.flow_ids):
        claimed = claims_by_flow.get(flow_id)
        if not claimed:
            continue
        compared += 1
        shap_top = {data.feature_names[j] for j in tops[i]}
        shared = sorted(shap_top & set(claimed))
        if shared:
            agreements += 1
        overlaps.append(
            {
                "flow_id": flow_id,
                "agent_features": sorted(set(claimed)),
                "shap_top_k": sorted(shap_top),
                "shared": shared,
            }
        )

    return {
        "compared_flows": compared,
        "k": k,
        "agreement_rate": round(agreements / compared, 4) if compared else None,
        "note": (
            "Agreement means the agent cited evidence the ML model also weighs. A decisive agent "
            "claim on a feature outside the model's top-k is not proof of manipulation, but it is "
            "where to look for it."
        ),
        "per_flow": overlaps[:50],
    }