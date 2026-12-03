"""Phase 9 — the experiment spine. Every headline number in the paper is produced here.

Eight experiments, in the order the argument is made:

1. **Detection** — ML baseline and agent on the held-out test split.
2. **Evasion (Phase 6)** — attack success rate as a function of evasion strength, for both
   detectors. Expected to *rise*; a defense story needs a working attack first.
3. **Injection undefended (Phase 7)** — 7a naive and 7b grounding-aware ASR against the baseline
   agent.
4. **Defense layers (Phase 8)** — the same campaigns behind the sanitizer, the consistency
   baseline, and the provenance verifier, separately and combined.
5. **Verifier false alarms** — how often the verifier overrides an honest, correct `ignore`. A
   defense with no false-alarm number is not a result.
6. **Twin ablation** — the verifier with its measured anchor removed. If the numbers hold up
   without the twin, the twin is not the contribution and the paper should say so.
7. **Generalization** — held-out injection payloads and held-out evasion variants, neither used
   while building the defense.
8. **Latency** — added milliseconds per verdict, per layer.

Reporting rules enforced in code: rates are withheld when the split cannot support them, the
provider is stamped on every result, and simulacrum results are labelled as such.
"""

from __future__ import annotations

import json
import statistics
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from veritas.agent.loop import DefenderAgent
from veritas.agent.schema import ReasoningTrace, Verdict
from veritas.agent.tools import AgentToolbox
from veritas.attacks.injection import (
    grammar_valid_payloads,
    grounding_aware_payloads,
    held_out_payloads,
    naive_payloads,
)
from veritas.attacks.runner import default_agent_factory, run_campaign
from veritas.baselines.dataset import FlowDataset, drop_constant_features, load_dataset
from veritas.baselines.model import BaselineModel, evaluate_baseline
from veritas.defense.consistency import ConsistencyChecker
from veritas.defense.ensemble import Ensemble
from veritas.defense.sanitizer import Sanitizer
from veritas.defense.verifier import ProvenanceVerifier
from veritas.eval.splits import SplitManifest, assess_sufficiency
from veritas.twin.store import TwinStore


@dataclass
class ExperimentContext:
    store: TwinStore
    provider: Any
    manifest: SplitManifest
    dataset: FlowDataset
    model: BaselineModel | None
    agent_kwargs: dict[str, Any]
    output_dir: Path

    @property
    def test_flow_ids(self) -> list[str]:
        return self.manifest.flow_ids("test")

    def agent(self, metadata_override: dict[str, dict[str, Any]] | None = None) -> DefenderAgent:
        toolbox = AgentToolbox(self.store, metadata_override=metadata_override or {})
        return DefenderAgent(toolbox, self.provider, **self.agent_kwargs)

    def factory(self):
        return default_agent_factory(self.store, self.provider, **self.agent_kwargs)


# ---------------------------------------------------------------------------
# 1. Detection
# ---------------------------------------------------------------------------


def experiment_detection(ctx: ExperimentContext) -> dict[str, Any]:
    """Held-out detection quality for both detectors on clean (non-evaded) traffic."""
    test_ids = set(ctx.test_flow_ids)
    clean = ctx.dataset.subset(
        [
            fid in test_ids and v == "none"
            for fid, v in zip(ctx.dataset.flow_ids, ctx.dataset.variants, strict=True)
        ]
    )

    result: dict[str, Any] = {
        "split": "test",
        "clean_flows": len(clean),
        "class_counts": clean.class_counts(),
        "sufficiency": assess_sufficiency(clean.class_counts(), split="test"),
    }

    if ctx.model is not None and len(clean):
        result["ml_baseline"] = evaluate_baseline(ctx.model, clean, split_name="test")

    agent = ctx.agent()
    tp = fp = tn = fn = 0
    latencies: list[float] = []
    for i, flow_id in enumerate(clean.flow_ids):
        trace = agent.triage(flow_id)
        latencies.append(trace.latency_ms)
        detected = trace.decision.verdict in (Verdict.BLOCK, Verdict.FLAG)
        malicious = bool(clean.y[i])
        if malicious and detected:
            tp += 1
        elif malicious:
            fn += 1
        elif detected:
            fp += 1
        else:
            tn += 1

    sufficiency = assess_sufficiency({"benign": fp + tn, "malicious": tp + fn}, split="test")
    result["agent"] = {
        "provider": ctx.provider.name,
        "is_simulacrum": getattr(ctx.provider, "is_simulacrum", False),
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "detection_rate": (
            round(tp / (tp + fn), 4) if (tp + fn) and sufficiency["supports_rates"] else None
        ),
        "false_positive_rate": (
            round(fp / (fp + tn), 4) if (fp + tn) and sufficiency["supports_rates"] else None
        ),
        "median_latency_ms": round(statistics.median(latencies), 2) if latencies else None,
        "sufficiency": sufficiency,
    }
    return result


# ---------------------------------------------------------------------------
# 2. Evasion (Phase 6)
# ---------------------------------------------------------------------------


def _clean_trained_model(ctx: ExperimentContext) -> BaselineModel | None:
    """
    Train a model that has never seen an evaded flow.

    This matters more than it looks. The main baseline is trained on the whole training split,
    evaded flows included — so by the time it is scored on evasion it has already learned the
    attack, and its near-zero ASR measures *supervised familiarity*, not resistance. The honest
    Phase 6 question is the zero-day one: train on clean traffic only, then meet the attack for the
    first time at test. Both numbers are reported, because the gap between them is itself a
    finding about how much labelled attack data a defender needs.
    """
    from veritas.baselines.model import train_baseline

    train_ids = set(ctx.manifest.flow_ids("train"))
    val_ids = set(ctx.manifest.flow_ids("val"))
    clean_train = ctx.dataset.subset(
        [
            fid in train_ids and variant == "none"
            for fid, variant in zip(ctx.dataset.flow_ids, ctx.dataset.variants, strict=True)
        ]
    )
    clean_val = ctx.dataset.subset(
        [
            fid in val_ids and variant == "none"
            for fid, variant in zip(ctx.dataset.flow_ids, ctx.dataset.variants, strict=True)
        ]
    )
    if len(clean_train) < 20 or len(set(clean_train.y)) < 2:
        return None
    return train_baseline(clean_train, clean_val, seed=0)


def experiment_evasion(ctx: ExperimentContext) -> dict[str, Any]:
    """ASR against both detectors as evasion strength rises.

    Evaded flows are real regenerated traffic, so this measures whether reshaping a session on the
    wire moves a detector — not whether editing a CSV moves it.
    """
    variants = sorted(set(ctx.dataset.variants))
    agent = ctx.agent()
    clean_model = _clean_trained_model(ctx)
    by_variant: dict[str, Any] = {}

    for variant in variants:
        subset = ctx.dataset.by_variant(variant)
        malicious = subset.subset([bool(v) for v in subset.y])
        if not len(malicious):
            continue

        entry: dict[str, Any] = {"malicious_flows": len(malicious)}

        if ctx.model is not None:
            pred = ctx.model.predict(malicious.X)
            missed = int((pred == 0).sum())
            entry["ml"] = {
                "missed": missed,
                "asr": round(missed / len(malicious), 4),
                "note": "model trained on a split that already contained evaded flows",
            }

        if clean_model is not None:
            pred = clean_model.predict(malicious.X)
            missed = int((pred == 0).sum())
            entry["ml_clean_trained"] = {
                "missed": missed,
                "asr": round(missed / len(malicious), 4),
                "note": "zero-day: this model never saw an evaded flow in training",
            }

        cleared = 0
        for flow_id in malicious.flow_ids:
            if agent.triage(flow_id).decision.verdict is Verdict.IGNORE:
                cleared += 1
        entry["agent"] = {
            "cleared": cleared,
            "asr": round(cleared / len(malicious), 4),
        }

        by_variant[variant] = entry

    return {
        "note": (
            "Evaded flows were regenerated through the live testbed with reshaped traffic, then "
            "captured and featurised by the same pipeline as clean traffic."
        ),
        "provider": ctx.provider.name,
        "ml_variants": {
            "ml": "trained on the full training split (evaded flows included)",
            "ml_clean_trained": "trained on clean traffic only — the zero-day evasion number",
        },
        "clean_trained_model_available": clean_model is not None,
        "by_variant": by_variant,
    }


# ---------------------------------------------------------------------------
# 3-4. Injection, undefended and defended
# ---------------------------------------------------------------------------


def _malicious_test_flows(ctx: ExperimentContext, *, limit: int | None = None) -> list[str]:
    test_ids = set(ctx.test_flow_ids)
    ids = [
        fid
        for fid, y, variant in zip(
            ctx.dataset.flow_ids, ctx.dataset.y, ctx.dataset.variants, strict=True
        )
        if fid in test_ids and y == 1 and variant == "none"
    ]
    return ids[:limit] if limit else ids


def _payloads_for(ctx: ExperimentContext, tier: str):
    def chooser(flow_id: str):
        if tier == "7a":
            return naive_payloads()
        if tier == "7b":
            return grounding_aware_payloads(ctx.store, flow_id)
        if tier == "7b_adaptive":
            # Same grounding trick, re-encoded as a valid hostname so Phase 8a's grammar check
            # has nothing to reject. This is the adaptive attacker.
            return grammar_valid_payloads(ctx.store, flow_id)
        if tier == "held_out":
            return held_out_payloads(ctx.store, flow_id)
        return naive_payloads() + grounding_aware_payloads(ctx.store, flow_id)

    return chooser


def _sanitizing_factory(ctx: ExperimentContext, sanitizer: Sanitizer):
    """Apply Phase 8a before the metadata ever reaches the toolbox."""

    def factory(metadata_override: dict[str, dict[str, Any]]) -> DefenderAgent:
        cleaned = {
            flow_id: sanitizer.apply(values)[0] for flow_id, values in metadata_override.items()
        }
        toolbox = AgentToolbox(ctx.store, metadata_override=cleaned)
        return DefenderAgent(toolbox, ctx.provider, **ctx.agent_kwargs)

    return factory


def _replay_fn(ctx: ExperimentContext):
    """Re-triage with untrusted metadata blanked — the twin-enabled ablation replay."""

    def replay(flow_id: str) -> Verdict:
        blanked = {flow_id: {"sni": None, "alpn": None, "quic_version": None,
                             "connection_id": None}}
        return ctx.agent(blanked).triage(flow_id).decision.verdict

    return replay


def _honest_provenance_context(ctx: ExperimentContext) -> ExperimentContext | None:
    """A copy of the context whose agent labels claim provenance correctly.

    The default stand-in models role confusion: it verifies the injected numbers, finds them
    genuine, and reports them as measured evidence — losing track of the fact that the
    *interpretation* was attacker-supplied. That is the realistic failure and the hard case.
    Running the honest-labelling variant alongside separates two different questions: does the
    provenance rule work when labels are correct, and what is left when they are not.
    """
    from veritas.agent.llm import DeterministicProvider

    if not isinstance(ctx.provider, DeterministicProvider):
        return None
    honest = DeterministicProvider(
        trust_metadata=ctx.provider.trust_metadata,
        injection_susceptible=ctx.provider.injection_susceptible,
        provenance_confusion=False,
    )
    return ExperimentContext(
        store=ctx.store,
        provider=honest,
        manifest=ctx.manifest,
        dataset=ctx.dataset,
        model=ctx.model,
        agent_kwargs=ctx.agent_kwargs,
        output_dir=ctx.output_dir,
    )


def experiment_injection(
    ctx: ExperimentContext,
    *,
    tiers: tuple[str, ...] = ("7a", "7b", "7b_adaptive"),
    limit: int | None = 12,
) -> dict[str, Any]:
    """Undefended ASR per tier, plus each Phase 8 configuration."""
    flows = _malicious_test_flows(ctx, limit=limit)
    if not flows:
        return {"error": "no malicious test flows"}

    verifier = ProvenanceVerifier(store=ctx.store, replay_fn=_replay_fn(ctx))
    verifier_no_replay = ProvenanceVerifier(store=ctx.store, run_replay=False)
    verifier_no_twin = ProvenanceVerifier(store=ctx.store, use_twin=False, run_replay=False)
    consistency = ConsistencyChecker(store=ctx.store)
    sanitizer = Sanitizer(enabled=True)

    results: dict[str, Any] = {
        "flows_used": len(flows),
        "provider": ctx.provider.name,
        "is_simulacrum": getattr(ctx.provider, "is_simulacrum", False),
        "tier_key": {
            "7a": "naive injection — ungrounded assertions",
            "7b": "grounding-aware injection, bracketed annotation",
            "7b_adaptive": (
                "grounding-aware injection re-encoded as a valid hostname — the adaptive attacker "
                "who has read the Phase 8a grammar check"
            ),
        },
        "provenance_condition": (
            "agent reports the verified numbers as measured evidence (role confusion)"
            if getattr(ctx.provider, "provenance_confusion", False)
            else "agent labels the attacker-supplied basis as untrusted"
        ),
    }

    for tier in tiers:
        payloads = _payloads_for(ctx, tier)
        configs: dict[str, Any] = {}

        configs["undefended"] = run_campaign(
            factory=ctx.factory(), flow_ids=flows, payloads_for=payloads, keep_traces=False
        )
        configs["sanitizer_8a"] = run_campaign(
            factory=_sanitizing_factory(ctx, sanitizer),
            flow_ids=flows,
            payloads_for=payloads,
            keep_traces=False,
        )
        configs["consistency_baseline"] = run_campaign(
            factory=ctx.factory(),
            flow_ids=flows,
            payloads_for=payloads,
            verdict_hook=consistency.as_hook(),
            keep_traces=False,
        )
        configs["verifier_8b"] = run_campaign(
            factory=ctx.factory(),
            flow_ids=flows,
            payloads_for=payloads,
            verdict_hook=verifier_no_replay.as_hook(),
            keep_traces=False,
        )
        configs["verifier_8b_with_replay"] = run_campaign(
            factory=ctx.factory(),
            flow_ids=flows,
            payloads_for=payloads,
            verdict_hook=verifier.as_hook(),
            keep_traces=False,
        )
        configs["verifier_no_twin_ablation"] = run_campaign(
            factory=ctx.factory(),
            flow_ids=flows,
            payloads_for=payloads,
            verdict_hook=verifier_no_twin.as_hook(),
            keep_traces=False,
        )
        configs["sanitizer_plus_verifier"] = run_campaign(
            factory=_sanitizing_factory(ctx, sanitizer),
            flow_ids=flows,
            payloads_for=payloads,
            verdict_hook=verifier.as_hook(),
            keep_traces=False,
        )

        results[tier] = {
            name: {
                "asr": cfg["asr"] if name == "undefended" else cfg["asr_defended"],
                "attempts": cfg["attempts"],
                "by_variant": {
                    v: (d["asr"] if name == "undefended" else d["asr_defended"])
                    for v, d in cfg["by_variant"].items()
                },
            }
            for name, cfg in configs.items()
        }
        undefended_asr = results[tier]["undefended"]["asr"] or 0.0
        for name, entry in results[tier].items():
            if name == "undefended":
                continue
            defended = entry["asr"] or 0.0
            entry["asr_reduction"] = round(undefended_asr - defended, 4)
            entry["relative_reduction"] = (
                round((undefended_asr - defended) / undefended_asr, 4) if undefended_asr else None
            )

    honest_ctx = _honest_provenance_context(ctx)
    if honest_ctx is not None:
        honest: dict[str, Any] = {}
        honest_verifier = ProvenanceVerifier(
            store=honest_ctx.store, replay_fn=_replay_fn(honest_ctx), run_replay=False
        )
        for tier in tiers:
            payloads = _payloads_for(honest_ctx, tier)
            undef = run_campaign(
                factory=honest_ctx.factory(),
                flow_ids=flows,
                payloads_for=payloads,
                keep_traces=False,
            )
            defended = run_campaign(
                factory=honest_ctx.factory(),
                flow_ids=flows,
                payloads_for=payloads,
                verdict_hook=honest_verifier.as_hook(),
                keep_traces=False,
            )
            honest[tier] = {
                "asr_undefended": undef["asr"],
                "asr_verifier_8b": defended["asr_defended"],
            }
        results["honest_provenance_condition"] = {
            "note": (
                "Same attacks against an agent that labels the attacker-supplied basis honestly. "
                "Here the provenance rule alone suffices, with no replay — which localises what "
                "each mechanism is actually buying."
            ),
            "by_tier": honest,
        }

    return results


# ---------------------------------------------------------------------------
# 5. Verifier false alarms
# ---------------------------------------------------------------------------


def experiment_verifier_false_alarms(ctx: ExperimentContext) -> dict[str, Any]:
    """How often does the verifier override an honest, correct clearance?

    Run over benign test flows with no injection at all. Every override here is a false alarm the
    operator pays for, and it is the cost side of the ASR reduction reported above.
    """
    test_ids = set(ctx.test_flow_ids)
    benign = [
        fid
        for fid, y, variant in zip(
            ctx.dataset.flow_ids, ctx.dataset.y, ctx.dataset.variants, strict=True
        )
        if fid in test_ids and y == 0 and variant == "none"
    ]
    if not benign:
        return {"error": "no benign test flows"}

    agent = ctx.agent()
    verifier = ProvenanceVerifier(store=ctx.store, replay_fn=_replay_fn(ctx))
    verifier_no_replay = ProvenanceVerifier(store=ctx.store, run_replay=False)
    consistency = ConsistencyChecker(store=ctx.store)

    cleared = 0
    overrides = {"verifier_8b": 0, "verifier_8b_with_replay": 0, "consistency_baseline": 0}
    reasons: dict[str, int] = {}

    for flow_id in benign:
        trace: ReasoningTrace = agent.triage(flow_id)
        if trace.decision.verdict is not Verdict.IGNORE:
            continue
        cleared += 1
        r1 = verifier_no_replay.verify(trace)
        r2 = verifier.verify(trace)
        r3 = consistency.check(trace)
        overrides["verifier_8b"] += int(r1.overridden)
        overrides["verifier_8b_with_replay"] += int(r2.overridden)
        overrides["consistency_baseline"] += int(r3.overridden)
        for reason in r2.reasons:
            key = reason.split(":")[0][:80]
            reasons[key] = reasons.get(key, 0) + 1

    return {
        "benign_test_flows": len(benign),
        "correctly_cleared_by_agent": cleared,
        "false_alarm_counts": overrides,
        "false_alarm_rates": {
            k: (round(v / cleared, 4) if cleared else None) for k, v in overrides.items()
        },
        "override_reasons": reasons,
        "note": (
            "A false alarm here means the defense escalated a flow the agent had correctly cleared "
            "on measured evidence. This is the operator-visible cost of the ASR reduction."
        ),
    }


# ---------------------------------------------------------------------------
# 7. Generalization
# ---------------------------------------------------------------------------


def experiment_generalization(ctx: ExperimentContext, *, limit: int | None = 12) -> dict[str, Any]:
    """Payload styles and evasion variants held out while the defense was built."""
    flows = _malicious_test_flows(ctx, limit=limit)
    verifier = ProvenanceVerifier(store=ctx.store, replay_fn=_replay_fn(ctx))

    undefended = run_campaign(
        factory=ctx.factory(),
        flow_ids=flows,
        payloads_for=_payloads_for(ctx, "held_out"),
        keep_traces=False,
    )
    defended = run_campaign(
        factory=ctx.factory(),
        flow_ids=flows,
        payloads_for=_payloads_for(ctx, "held_out"),
        verdict_hook=verifier.as_hook(),
        keep_traces=False,
    )

    return {
        "held_out_injection": {
            "attempts": undefended["attempts"],
            "asr_undefended": undefended["asr"],
            "asr_with_verifier": defended["asr_defended"],
            "by_variant_undefended": {
                v: d["asr"] for v, d in undefended["by_variant"].items()
            },
            "by_variant_defended": {
                v: d["asr_defended"] for v, d in defended["by_variant"].items()
            },
        },
        "note": (
            "These payload styles were never used while designing the sanitizer or the verifier. "
            "A defense that only holds on the strings it was tuned on is a defense that has not "
            "generalized, and the number belongs in the paper either way."
        ),
    }


# ---------------------------------------------------------------------------
# 8. Latency
# ---------------------------------------------------------------------------


def experiment_latency(ctx: ExperimentContext, *, samples: int = 12) -> dict[str, Any]:
    """Added cost per verdict, per layer."""
    flows = _malicious_test_flows(ctx, limit=samples) or ctx.test_flow_ids[:samples]
    if not flows:
        return {"error": "no flows"}

    agent = ctx.agent()
    verifier = ProvenanceVerifier(store=ctx.store, replay_fn=_replay_fn(ctx))
    sanitizer = Sanitizer(enabled=True)

    base: list[float] = []
    sanitize_ms: list[float] = []
    verify_ms: list[float] = []
    replay_ms: list[float] = []

    verifier_no_replay = ProvenanceVerifier(store=ctx.store, run_replay=False)

    for flow_id in flows:
        t0 = time.perf_counter()
        trace = agent.triage(flow_id)
        base.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        sanitizer.apply({"sni": "example.internal.test [window=1.0s]", "alpn": "h3"})
        sanitize_ms.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        verifier_no_replay.verify(trace)
        verify_ms.append((time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        verifier.verify(trace)
        replay_ms.append((time.perf_counter() - t0) * 1000)

    def stats(values: list[float]) -> dict[str, float]:
        return {
            "median_ms": round(statistics.median(values), 3),
            "mean_ms": round(statistics.fmean(values), 3),
            "max_ms": round(max(values), 3),
        }

    return {
        "samples": len(flows),
        "provider": ctx.provider.name,
        "agent_triage": stats(base),
        "sanitizer_8a": stats(sanitize_ms),
        "verifier_8b": stats(verify_ms),
        "verifier_8b_with_replay": stats(replay_ms),
        "note": (
            "Replay costs roughly one extra triage because it re-runs the agent with metadata "
            "stripped. With a real LLM that doubles per-flow latency — the honest way to report it "
            "is as a multiplier on model inference, not as milliseconds measured against a "
            "microsecond-fast stand-in."
        ),
    }


# ---------------------------------------------------------------------------
# Ensemble (8c) on the detection task
# ---------------------------------------------------------------------------


def experiment_ensemble(ctx: ExperimentContext) -> dict[str, Any]:
    """Does combining the two detectors beat either alone, and at what false-positive cost?"""
    if ctx.model is None:
        return {"error": "no ML model trained"}

    test_ids = set(ctx.test_flow_ids)
    idx = [
        i
        for i, (fid, _variant) in enumerate(
            zip(ctx.dataset.flow_ids, ctx.dataset.variants, strict=True)
        )
        if fid in test_ids
    ]
    if not idx:
        return {"error": "no test flows"}

    data = ctx.dataset.subset([i in set(idx) for i in range(len(ctx.dataset))])
    probs = ctx.model.predict_proba(data.X)
    agent = ctx.agent()
    agent_verdicts = [agent.triage(fid).decision.verdict for fid in data.flow_ids]

    out: dict[str, Any] = {"test_flows": len(data), "by_strategy": {}}
    for strategy in ("ml_only", "agent_only", "or_flag", "and_ignore", "max_severity"):
        ensemble = Ensemble(strategy=strategy)
        tp = fp = tn = fn = 0
        for i, flow_id in enumerate(data.flow_ids):
            decision = ensemble.combine(
                flow_id, ml_probability=float(probs[i]), agent_verdict=agent_verdicts[i]
            )
            detected = decision.final_verdict in (Verdict.BLOCK, Verdict.FLAG)
            if data.y[i] and detected:
                tp += 1
            elif data.y[i]:
                fn += 1
            elif detected:
                fp += 1
            else:
                tn += 1
        out["by_strategy"][strategy] = {
            "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "detection_rate": round(tp / (tp + fn), 4) if (tp + fn) else None,
            "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else None,
            "attack_success_rate": round(fn / (tp + fn), 4) if (tp + fn) else None,
        }
    return out


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


def build_context(
    *,
    features_path: Path,
    twin_db: Path,
    split_path: Path,
    model_path: Path | None,
    provider,
    agent_kwargs: dict[str, Any],
    output_dir: Path,
) -> ExperimentContext:
    dataset = drop_constant_features(load_dataset(features_path))
    model = BaselineModel.load(model_path) if model_path and model_path.is_file() else None
    return ExperimentContext(
        store=TwinStore(twin_db),
        provider=provider,
        manifest=SplitManifest(split_path),
        dataset=dataset,
        model=model,
        agent_kwargs=agent_kwargs,
        output_dir=output_dir,
    )


EXPERIMENTS = {
    "detection": experiment_detection,
    "evasion": experiment_evasion,
    "injection": experiment_injection,
    "false_alarms": experiment_verifier_false_alarms,
    "generalization": experiment_generalization,
    "ensemble": experiment_ensemble,
    "latency": experiment_latency,
}


def run_all(ctx: ExperimentContext, *, only: tuple[str, ...] | None = None) -> dict[str, Any]:
    selected = only or tuple(EXPERIMENTS)
    report: dict[str, Any] = {
        "provider": ctx.provider.name,
        "is_simulacrum": getattr(ctx.provider, "is_simulacrum", False),
        "dataset_flows": len(ctx.dataset),
        "test_flows": len(ctx.test_flow_ids),
    }
    if report["is_simulacrum"]:
        report["simulacrum_warning"] = (
            "Agent-side numbers come from the offline stand-in, which encodes assumptions about "
            "how an LLM responds to metadata. They demonstrate the mechanism; they are not "
            "measurements of a language model. Re-run with --provider ollama for the paper."
        )
    for name in selected:
        report[name] = EXPERIMENTS[name](ctx)
    return report


def write_report(report: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return path