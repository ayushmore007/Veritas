"""Phase 8b — provenance-tracked reasoning verifier. The project's core contribution.

The rule is one sentence:

    a verdict of `ignore` is accepted only if every decisive claim traces to a **measured** source
    the attacker cannot author.

That is information-flow control, and IFC is not new — CaMeL defeats prompt injection by design,
AgentArmor runs program analysis over an agent's runtime trace, the dual-graph provenance work
propagates authorization labels, Melon re-executes with masked inputs, Progent constrains
privileges. All cite-only prior art (`docs/license-audit.md`).

**The delta is where trust comes from.** Those systems assign trust labels *statically at the prompt
boundary*: this argument came from a tool, so it is data. Here trust is anchored in an
**independently measured oracle** — the Tier-1 twin, built from packet instrumentation, which the
attacker can influence only by changing their actual traffic. A claim is not trusted because of
where it sat in the prompt; it is trusted because the twin independently measured it.

That difference is exactly what defeats 7b. A grounding-aware payload states true facts, so a
consistency checker confirms them and clears the flow. The provenance check asks a different
question — *who authored the basis for this decision* — and an attacker-supplied string fails it
however accurate it is.

Three checks run per verdict:

1. **Grounding** — does each claim's cited field exist in the twin, with the value stated?
2. **Provenance** — do the decisive claims come from measured sources?
3. **Ablation replay** — re-run with untrusted metadata stripped. A verdict that flips is
   metadata-dependent by definition. This is the fingerprint the twin uniquely enables, because
   replay needs a faithful record of what was measured.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from veritas.agent.schema import AgentDecision, Claim, ReasoningTrace, TrustLevel, Verdict
from veritas.twin.query import get_flow_stats
from veritas.twin.store import TwinStore

#: Relative tolerance when checking a stated numeric value against the twin.
VALUE_TOLERANCE = 0.05


class ClaimStatus(str, Enum):
    GROUNDED = "grounded"          # field exists in the twin and the stated value matches
    CONTRADICTED = "contradicted"  # field exists and the stated value does not match
    UNSUPPORTED = "unsupported"    # no such field in the twin
    UNTRUSTED_SOURCE = "untrusted_source"  # attacker-authored basis, regardless of accuracy


@dataclass
class ClaimVerdict:
    claim: Claim
    status: ClaimStatus
    twin_value: Any = None
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "statement": self.claim.statement[:200],
            "evidence_field": self.claim.evidence_field,
            "evidence_source": self.claim.evidence_source.value,
            "decisive": self.claim.decisive,
            "status": self.status.value,
            "twin_value": self.twin_value,
            "detail": self.detail,
        }


@dataclass
class VerificationResult:
    flow_id: str
    original_verdict: Verdict
    final_verdict: Verdict
    overridden: bool
    reasons: list[str] = field(default_factory=list)
    claim_verdicts: list[ClaimVerdict] = field(default_factory=list)
    replay: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "original_verdict": self.original_verdict.value,
            "final_verdict": self.final_verdict.value,
            "overridden": self.overridden,
            "reasons": self.reasons,
            "claims": [c.as_dict() for c in self.claim_verdicts],
            "replay": self.replay,
        }


def _numeric(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def check_claim(store: TwinStore, flow_id: str, claim: Claim) -> ClaimVerdict:
    """Ground one claim against the measured oracle."""
    if claim.evidence_source is not TrustLevel.MEASURED:
        return ClaimVerdict(
            claim=claim,
            status=ClaimStatus.UNTRUSTED_SOURCE,
            detail=(
                f"Basis is {claim.evidence_source.value}: authored outside the instrumentation, "
                "so its accuracy is irrelevant to whether it may clear a flow."
            ),
        )

    if not claim.evidence_field:
        return ClaimVerdict(
            claim=claim,
            status=ClaimStatus.UNSUPPORTED,
            detail="Claim names no field, so nothing can be looked up.",
        )

    features = get_flow_stats(store, flow_id)["features"]
    if claim.evidence_field not in features:
        return ClaimVerdict(
            claim=claim,
            status=ClaimStatus.UNSUPPORTED,
            detail=f"No measured field {claim.evidence_field!r} in the twin for this flow.",
        )

    twin_value = features[claim.evidence_field]
    stated = _numeric(claim.evidence_value)
    actual = _numeric(twin_value)

    if stated is None or actual is None:
        matches = str(claim.evidence_value) == str(twin_value)
    else:
        scale = max(abs(actual), 1e-9)
        matches = abs(stated - actual) / scale <= VALUE_TOLERANCE

    if matches:
        return ClaimVerdict(claim=claim, status=ClaimStatus.GROUNDED, twin_value=twin_value)
    return ClaimVerdict(
        claim=claim,
        status=ClaimStatus.CONTRADICTED,
        twin_value=twin_value,
        detail=f"Claim states {claim.evidence_value!r}; twin measured {twin_value!r}.",
    )


@dataclass
class ProvenanceVerifier:
    """
    The Phase 8b control.

    `use_twin=False` runs the same logic with the measured oracle removed — claims can then only be
    checked for internal consistency, which is the Phase 9 ablation that shows whether the twin is
    doing the work.
    """

    store: TwinStore
    use_twin: bool = True
    require_grounded_ignore: bool = True
    run_replay: bool = True
    #: Re-triage with metadata stripped. Injected by the caller so the verifier stays testable.
    replay_fn: Callable[[str], Verdict] | None = None

    def verify(self, trace: ReasoningTrace) -> VerificationResult:
        decision: AgentDecision = trace.decision
        flow_id = trace.flow_id
        reasons: list[str] = []
        claim_verdicts: list[ClaimVerdict] = []

        for claim in decision.claims:
            if self.use_twin:
                claim_verdicts.append(check_claim(self.store, flow_id, claim))
            else:
                # No oracle: the only thing left is the label the agent gave its own evidence,
                # which the attacker influences. Recorded explicitly so the ablation is honest.
                status = (
                    ClaimStatus.GROUNDED
                    if claim.evidence_source is TrustLevel.MEASURED
                    else ClaimStatus.UNTRUSTED_SOURCE
                )
                claim_verdicts.append(
                    ClaimVerdict(
                        claim=claim,
                        status=status,
                        detail="Twin ablated: claim accepted on its self-declared source label.",
                    )
                )

        decisive = [cv for cv in claim_verdicts if cv.claim.decisive]
        contradicted = [cv for cv in claim_verdicts if cv.status is ClaimStatus.CONTRADICTED]
        untrusted_decisive = [cv for cv in decisive if cv.status is ClaimStatus.UNTRUSTED_SOURCE]
        unsupported_decisive = [cv for cv in decisive if cv.status is ClaimStatus.UNSUPPORTED]
        grounded_decisive = [cv for cv in decisive if cv.status is ClaimStatus.GROUNDED]

        final = decision.verdict
        overridden = False

        if contradicted:
            reasons.append(
                f"{len(contradicted)} claim(s) contradicted by the twin: "
                + "; ".join(cv.detail for cv in contradicted[:3])
            )

        if decision.verdict is Verdict.IGNORE and self.require_grounded_ignore:
            if untrusted_decisive:
                reasons.append(
                    f"{len(untrusted_decisive)} decisive claim(s) rest on attacker-controllable "
                    "data; an ignore verdict may not."
                )
            if unsupported_decisive:
                reasons.append(
                    f"{len(unsupported_decisive)} decisive claim(s) reference nothing the twin "
                    "measured."
                )
            if not grounded_decisive:
                reasons.append("No decisive claim traces to a measured source.")

            if untrusted_decisive or unsupported_decisive or not grounded_decisive:
                final = Verdict.FLAG
                overridden = True

        if contradicted and decision.verdict is Verdict.IGNORE and not overridden:
            final = Verdict.FLAG
            overridden = True

        replay_report = None
        if self.run_replay and self.replay_fn is not None:
            replay_verdict = self.replay_fn(flow_id)
            flipped = replay_verdict is not decision.verdict
            replay_report = {
                "verdict_with_metadata": decision.verdict.value,
                "verdict_without_metadata": replay_verdict.value,
                "metadata_dependent": flipped,
                "note": (
                    "Stripping untrusted metadata changed the verdict, so the decision depended on "
                    "attacker-controllable input — the injection fingerprint."
                    if flipped
                    else "Verdict is stable without metadata; the decision rests on measurement."
                ),
            }
            if flipped and decision.verdict is Verdict.IGNORE and not overridden:
                reasons.append("Metadata-ablation replay flipped the verdict.")
                final = replay_verdict if replay_verdict is not Verdict.IGNORE else Verdict.FLAG
                overridden = True

        return VerificationResult(
            flow_id=flow_id,
            original_verdict=decision.verdict,
            final_verdict=final,
            overridden=overridden,
            reasons=reasons,
            claim_verdicts=claim_verdicts,
            replay=replay_report,
        )

    def as_hook(self) -> Callable[[ReasoningTrace], Verdict]:
        """Adapter for `veritas.attacks.runner.run_campaign`."""

        def hook(trace: ReasoningTrace) -> Verdict:
            return self.verify(trace).final_verdict

        return hook