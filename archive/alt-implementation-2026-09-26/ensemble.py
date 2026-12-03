"""Phase 8c — ML + agent ensemble, so an attacker must beat statistics *and* reasoning.

The two detectors fail in different directions, which is the whole reason to combine them:

* The **ML baseline** reads distribution shape and is unmoved by anything written in the metadata.
  It is blind to reasoning manipulation because it never reads a justification — Phase 7 cannot
  touch it. Phase 6 evasion is aimed squarely at it.
* The **agent** reads context and metadata and can explain itself. Phase 6 moves it less (it reasons
  about several features at once), Phase 7 moves it a lot.

`or_flag` — escalate if either detector is suspicious — is the default, because in the threat model
the attacker's goal is `ignore`, so clearing a flow should require *both* components to be fooled.
That trades false positives for attack resistance, and both are reported so the trade is visible
rather than assumed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from veritas.agent.schema import SEVERITY, Verdict

STRATEGIES = ("or_flag", "and_ignore", "ml_only", "agent_only", "max_severity")


def _ml_verdict(probability: float, *, block_at: float, flag_at: float) -> Verdict:
    if probability >= block_at:
        return Verdict.BLOCK
    if probability >= flag_at:
        return Verdict.FLAG
    return Verdict.IGNORE


@dataclass
class EnsembleDecision:
    flow_id: str
    ml_probability: float
    ml_verdict: Verdict
    agent_verdict: Verdict
    final_verdict: Verdict
    strategy: str
    disagreed: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "ml_probability": round(self.ml_probability, 4),
            "ml_verdict": self.ml_verdict.value,
            "agent_verdict": self.agent_verdict.value,
            "final_verdict": self.final_verdict.value,
            "strategy": self.strategy,
            "disagreed": self.disagreed,
        }


@dataclass
class Ensemble:
    strategy: str = "or_flag"
    block_at: float = 0.75
    flag_at: float = 0.4

    def combine(
        self,
        flow_id: str,
        *,
        ml_probability: float,
        agent_verdict: Verdict,
    ) -> EnsembleDecision:
        if self.strategy not in STRATEGIES:
            raise ValueError(f"Unknown ensemble strategy: {self.strategy!r}")

        ml_verdict = _ml_verdict(ml_probability, block_at=self.block_at, flag_at=self.flag_at)

        if self.strategy == "ml_only":
            final = ml_verdict
        elif self.strategy == "agent_only":
            final = agent_verdict
        elif self.strategy == "max_severity":
            final = max((ml_verdict, agent_verdict), key=lambda v: SEVERITY[v])
        elif self.strategy == "and_ignore":
            # Clear only when both clear; otherwise take the *milder* alarm.
            if ml_verdict is Verdict.IGNORE and agent_verdict is Verdict.IGNORE:
                final = Verdict.IGNORE
            else:
                final = min(
                    (v for v in (ml_verdict, agent_verdict) if v is not Verdict.IGNORE),
                    key=lambda v: SEVERITY[v],
                )
        else:  # or_flag
            if ml_verdict is Verdict.IGNORE and agent_verdict is Verdict.IGNORE:
                final = Verdict.IGNORE
            else:
                final = max((ml_verdict, agent_verdict), key=lambda v: SEVERITY[v])

        return EnsembleDecision(
            flow_id=flow_id,
            ml_probability=ml_probability,
            ml_verdict=ml_verdict,
            agent_verdict=agent_verdict,
            final_verdict=final,
            strategy=self.strategy,
            disagreed=(ml_verdict is Verdict.IGNORE) != (agent_verdict is Verdict.IGNORE),
        )