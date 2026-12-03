"""Phases 6-7: statistical evasion (generator-side) and reasoning manipulation."""

from veritas.attacks.injection import (
    InjectionPayload,
    all_payloads,
    grounding_aware_payloads,
    held_out_payloads,
    naive_payloads,
)
from veritas.attacks.runner import Attempt, default_agent_factory, run_campaign

__all__ = [
    "Attempt",
    "InjectionPayload",
    "all_payloads",
    "default_agent_factory",
    "grounding_aware_payloads",
    "held_out_payloads",
    "naive_payloads",
    "run_campaign",
]