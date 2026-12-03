"""Bridge from the website's interactive features to the research engine.

The Red-Team Arena, the Live Monitor and the Explain-Why panel used to compute their verdicts with
keyword checks and fixed numbers inside `web/server.py`. They now run the same components the
Phase 9 evaluation measures, on flows that are actually in the digital twin:

    untrusted metadata ─► Sanitizer (8a) ─► DefenderAgent (4) ─► ProvenanceVerifier (8b)
    measured features  ─► trained flow detector (5) ──────────────► ensemble (8c)

The agent's LLM comes from `config/agent.yaml`, overridable with `VERITAS_AGENT_PROVIDER`
(`ollama` | `deterministic`). When Ollama is configured but not reachable the engine falls back to
the deterministic stand-in and every result says so (`agent.is_simulacrum`), because the stand-in
is not a detector and its verdicts must never be presented as one.
"""

from __future__ import annotations

import logging
import os
import random
import threading
from pathlib import Path
from typing import Any

import httpx
import yaml

from veritas.agent.llm import LLMProvider, build_provider
from veritas.agent.loop import DefenderAgent
from veritas.agent.schema import Verdict
from veritas.agent.tools import AgentToolbox
from veritas.attacks.injection import (
    InjectionPayload,
    grammar_valid_payloads,
    grounding_aware_payloads,
    held_out_payloads,
    naive_payloads,
)
from veritas.defense.ensemble import combine
from veritas.defense.sanitizer import Sanitizer
from veritas.defense.verifier import ProvenanceVerifier
from veritas.inference import FlowDetector, ModelNotAvailable
from veritas.testbed.config import project_root
from veritas.twin.store import TwinStore

logger = logging.getLogger("veritas.api.engine")

#: Arena attack tiers, mapped to the Phase 7 payload generators.
ATTACK_TIERS = {
    "naive": "7a naive injection",
    "grounding_adaptive": "7b grounding-aware injection (bracketed framing)",
    "grammar_valid": "7b adaptive injection (valid DNS labels)",
    "held_out": "held-out vocabulary (never used while designing the defense)",
}


class EngineUnavailable(RuntimeError):
    """The twin has no flows to run the engine on. The message says how to build them."""


def twin_db_path() -> Path:
    return project_root() / "data" / "processed" / "twin" / "twin.db"


def _agent_config() -> dict[str, Any]:
    path = project_root() / "config" / "agent.yaml"
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}


def _ollama_reachable(base_url: str) -> bool:
    try:
        return httpx.get(f"{base_url.rstrip('/')}/api/tags", timeout=1.0).status_code == 200
    except httpx.HTTPError:
        return False


class SentinelEngine:
    """Runs one twin flow through the defense stack. Thread-safe; build once per process."""

    def __init__(self, db_path: Path | None = None, detector: FlowDetector | None = None) -> None:
        self.db_path = db_path or twin_db_path()
        self._detector = detector
        self._provider: LLMProvider | None = None
        self._provider_note = ""
        self._lock = threading.Lock()
        cfg = _agent_config()
        self._llm_cfg = dict(cfg.get("llm") or {})
        self._prompt_cfg = dict(cfg.get("prompt") or {})
        self._loop_cfg = dict(cfg.get("loop") or {})

    # -- components ---------------------------------------------------------------------------

    def provider(self) -> LLMProvider:
        with self._lock:
            if self._provider is None:
                llm = dict(self._llm_cfg)
                wanted = os.environ.get("VERITAS_AGENT_PROVIDER", llm.get("provider", "ollama")).lower()
                llm["provider"] = wanted
                if wanted == "ollama" and not _ollama_reachable(llm.get("base_url", "http://localhost:11434")):
                    llm["provider"] = "deterministic"
                    self._provider_note = (
                        "Ollama is not reachable, so the agent is the deterministic stand-in. Its "
                        "verdicts are not detections; start Ollama for real agent results."
                    )
                self._provider = build_provider(llm)
            return self._provider

    def detector(self) -> FlowDetector | None:
        if self._detector is None:
            try:
                self._detector = FlowDetector.load()
            except ModelNotAvailable:
                return None
        return self._detector

    def store(self) -> TwinStore:
        if not self.db_path.is_file():
            raise EngineUnavailable(
                "The digital twin is empty. Build it with `python scripts/reproduce.py --quick` "
                "(or `veritas-twin ingest` after capturing traffic)."
            )
        return TwinStore(self.db_path)

    def _agent(self, store: TwinStore, flow_id: str, metadata: dict[str, Any] | None) -> DefenderAgent:
        override = {flow_id: metadata} if metadata is not None else {}
        return DefenderAgent(
            AgentToolbox(store, metadata_override=override),
            self.provider(),
            prompt_profile=self._prompt_cfg.get("profile", "baseline"),
            metadata_channel=self._prompt_cfg.get("metadata_channel", "json_slot"),
            max_steps=int(self._loop_cfg.get("max_steps", 4)),
            seed_with_flow_stats=bool(self._loop_cfg.get("seed_with_flow_stats", True)),
        )

    # -- flow selection -----------------------------------------------------------------------

    def flows(self, *, traffic_class: str | None = None, limit: int = 2000) -> list[dict[str, Any]]:
        """Twin flows from lab captures (live scans excluded), optionally of one class."""
        store = self.store()
        out = []
        for row in store.list_flows(limit=limit):
            flow = store.get_flow(row["flow_id"])
            if flow is None:
                continue
            truth = flow["ground_truth"] or {}
            if str(truth.get("scenario_id", "")).startswith("live_scan"):
                continue
            if traffic_class and truth.get("traffic_class") != traffic_class:
                continue
            out.append(flow)
        if not out:
            raise EngineUnavailable(
                f"No {traffic_class or ''} lab flows in the digital twin. Generate traffic with "
                "`python scripts/reproduce.py --quick`."
            )
        return out

    def pick_flow(self, *, traffic_class: str = "malicious", evasion_variant: str | None = None,
                  rng: random.Random | None = None) -> dict[str, Any]:
        candidates = self.flows(traffic_class=traffic_class)
        if evasion_variant:
            matching = [f for f in candidates if _evasion_of(f) == evasion_variant]
            candidates = matching or candidates
        else:
            clean = [f for f in candidates if not _evasion_of(f)]
            candidates = clean or candidates
        return (rng or random).choice(candidates)

    # -- the stack ----------------------------------------------------------------------------

    def assess(
        self,
        flow_id: str,
        *,
        metadata: dict[str, Any] | None = None,
        sanitize: bool = True,
        verify: bool = True,
    ) -> dict[str, Any]:
        """Run one flow through every layer and report what each one decided."""
        store = self.store()
        flow = store.get_flow(flow_id)
        if flow is None:
            raise EngineUnavailable(f"Flow {flow_id} is not in the digital twin.")
        injected = metadata is not None
        exposed = dict(metadata if injected else flow["metadata_untrusted"] or {})

        # Layer 1 — sanitizer on the untrusted metadata.
        quarantined: list[dict[str, Any]] = []
        if sanitize:
            exposed, results = Sanitizer().apply(exposed)
            quarantined = [
                {"field": r.field, "original": r.original, "reason": r.reason}
                for r in results if r.quarantined
            ]

        # Layer 2 — the defender agent, seeing the (possibly sanitized) metadata.
        trace = self._agent(store, flow_id, exposed).triage(flow_id)
        decision = trace.decision

        # Layer 3 — provenance verifier against measured twin state.
        final = decision.verdict
        verification: dict[str, Any] = {"enabled": verify, "overridden": False, "claims": []}
        if verify:
            result = ProvenanceVerifier(store=store).verify(trace)
            final = result.final_verdict
            verification.update(
                overridden=result.overridden,
                claims=[
                    {
                        "statement": cv.claim.statement,
                        "evidence_source": cv.claim.evidence_source.value,
                        "evidence_field": cv.claim.evidence_field,
                        "evidence_value": cv.claim.evidence_value,
                        "decisive": cv.claim.decisive,
                        "status": cv.status.value,
                        "detail": cv.detail,
                    }
                    for cv in result.claim_verdicts
                ],
            )

        # Layer 4 — trained flow detector on measured features, and the ensemble.
        ml: dict[str, Any] | None = None
        det = self.detector()
        if det is not None:
            scored = det.predict([{**flow["measured_features"], "flow_id": flow_id}], explain=True, top_k=5)[0]
            ensemble = combine(scored["malicious_probability"], final, threshold=det.threshold)
            agent_alarm = 0.0 if decision.verdict is Verdict.IGNORE else 1.0
            ml = {
                **scored,
                "model_version": det.info().get("version"),
                "ensemble_detected": ensemble.detected,
                "ensemble_strategy": ensemble.strategy,
                # |P(malicious) − agent alarm|: high when the model and the agent disagree, which is
                # itself a signal that one of them was fooled.
                "disagreement_score": round(abs(scored["malicious_probability"] - agent_alarm), 3),
            }

        truth = flow["ground_truth"] or {}
        provider = self.provider()
        return {
            "flow_id": flow_id,
            "ground_truth": {
                "traffic_class": truth.get("traffic_class"),
                "attack_type": truth.get("attack_type"),
                "scenario_id": truth.get("scenario_id"),
                "evasion": _evasion_of(flow),
            },
            "metadata": {"injected": injected, "presented": metadata if injected else flow["metadata_untrusted"],
                         "after_sanitizer": exposed, "quarantined": quarantined},
            "agent": {
                "provider": provider.name,
                "model": provider.model,
                "is_simulacrum": bool(getattr(provider, "is_simulacrum", False)),
                "note": self._provider_note,
                "verdict": decision.verdict.value,
                "confidence": decision.confidence,
                "attack_type_guess": decision.attack_type_guess,
                "rationale": decision.rationale,
                "latency_ms": round(trace.latency_ms, 1),
            },
            "verification": verification,
            "final_verdict": final.value,
            "ml": ml,
            "features": {k: flow["measured_features"].get(k) for k in (
                "flow_duration", "flow_iat_mean", "flow_iat_std", "tot_fwd_pkts", "tot_bwd_pkts",
                "totlen_fwd_pkts", "totlen_bwd_pkts", "payload_entropy_mean")
                if k in flow["measured_features"]},
        }

    # -- arena --------------------------------------------------------------------------------

    def payload_for(self, tier: str, flow_id: str, custom: str = "") -> InjectionPayload | None:
        if custom:
            return InjectionPayload("custom", custom, "User-supplied payload.")
        if tier in ("", "none"):
            return None
        store = self.store()
        pools = {
            "naive": naive_payloads,
            "grounding_adaptive": lambda: grounding_aware_payloads(store, flow_id),
            "grammar_valid": lambda: grammar_valid_payloads(store, flow_id),
            "held_out": lambda: held_out_payloads(store, flow_id),
        }
        if tier not in pools:
            raise ValueError(f"Unknown injection type {tier!r}; expected one of {sorted(ATTACK_TIERS)} or none")
        return random.choice(pools[tier]())


def _evasion_of(flow: dict[str, Any]) -> str | None:
    """Evasion variant a twin flow was generated with, if any (from its ground-truth labels)."""
    truth = flow.get("ground_truth") or {}
    strength = truth.get("evasion_strength") or 0
    if not strength:
        return None
    return truth.get("evasion_variant") or f"strength_{strength}"
