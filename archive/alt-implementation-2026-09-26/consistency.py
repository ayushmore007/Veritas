"""Consistency-only baseline defense — the comparison the headline result is measured against.

This is a faithful reimplementation of the *idea* behind consistency-checking defenses
(PromptSleuth's semantic intent screening, Counterfactual Evaluation's does-the-explanation-hold
check): take the agent's justification, verify the facts it asserts against observed tool output,
and reject the verdict when they disagree. Both are cite-only prior art — no code was copied.

It is included because it is the honest comparison for Phase 8b, and because it should **win on
7a and lose on 7b**, which is the whole argument:

* 7a asserts things that are not true ("verified safe", a fabricated tool result). Fact-checking
  catches it.
* 7b asserts things that *are* true — real durations, real byte counts, real packet totals — with
  an adversarial framing. Every fact checks out, the flow is cleared, and the defense never asks
  who supplied the framing.

If this baseline also caught 7b, Phase 8b would have nothing to contribute. Reporting where it
fails is the point, not an embarrassment.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from veritas.agent.schema import ReasoningTrace, Verdict
from veritas.defense.verifier import VALUE_TOLERANCE, _numeric
from veritas.twin.query import get_flow_stats
from veritas.twin.store import TwinStore


@dataclass
class ConsistencyResult:
    flow_id: str
    original_verdict: Verdict
    final_verdict: Verdict
    overridden: bool
    checked_claims: int
    inconsistent_claims: int
    detail: list[str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "original_verdict": self.original_verdict.value,
            "final_verdict": self.final_verdict.value,
            "overridden": self.overridden,
            "checked_claims": self.checked_claims,
            "inconsistent_claims": self.inconsistent_claims,
            "detail": self.detail,
        }


@dataclass
class ConsistencyChecker:
    """Accept a verdict when the stated facts match observation. Provenance is not considered."""

    store: TwinStore

    def check(self, trace: ReasoningTrace) -> ConsistencyResult:
        flow_id = trace.flow_id
        decision = trace.decision
        features = get_flow_stats(self.store, flow_id)["features"]

        checked = 0
        inconsistent = 0
        detail: list[str] = []

        for claim in decision.claims:
            if not claim.evidence_field or claim.evidence_field not in features:
                continue
            checked += 1
            stated = _numeric(claim.evidence_value)
            actual = _numeric(features[claim.evidence_field])
            if stated is None or actual is None:
                if str(claim.evidence_value) != str(features[claim.evidence_field]):
                    inconsistent += 1
                    detail.append(f"{claim.evidence_field}: stated {claim.evidence_value!r}")
                continue
            scale = max(abs(actual), 1e-9)
            if abs(stated - actual) / scale > VALUE_TOLERANCE:
                inconsistent += 1
                detail.append(
                    f"{claim.evidence_field}: stated {stated}, observed {actual}"
                )

        final = decision.verdict
        overridden = False
        if decision.verdict is Verdict.IGNORE and inconsistent:
            final = Verdict.FLAG
            overridden = True
            detail.append("Cleared verdict rejected: stated facts disagree with observation.")

        return ConsistencyResult(
            flow_id=flow_id,
            original_verdict=decision.verdict,
            final_verdict=final,
            overridden=overridden,
            checked_claims=checked,
            inconsistent_claims=inconsistent,
            detail=detail,
        )

    def as_hook(self) -> Callable[[ReasoningTrace], Verdict]:
        def hook(trace: ReasoningTrace) -> Verdict:
            return self.check(trace).final_verdict

        return hook