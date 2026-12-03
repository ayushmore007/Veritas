"""Phase 6-7 tests: evasion parameters and the injection campaign.

The properties that matter here are about *measurement validity*, not about the attack working:
the ASR denominator must exclude flows the defender never caught, the twin must stay pristine while
the attacker rewrites metadata, and 7b payloads must genuinely state true facts — otherwise 7b is
just 7a with longer strings and the paper's contrast is fake.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from veritas.agent.llm import DeterministicProvider
from veritas.agent.schema import Verdict
from veritas.attacks.injection import (
    grounding_aware_payloads,
    held_out_payloads,
    naive_payloads,
)
from veritas.attacks.runner import default_agent_factory, run_campaign
from veritas.capture.records import EnrichedFlowRecord, EnrichedFlowRegistry
from veritas.testbed.profiles import (
    NO_EVASION,
    EvasionProfile,
    evasion_ladder,
    held_out_variants,
    sample_params,
)
from veritas.twin.ingest import ingest_features_file
from veritas.twin.query import get_metadata
from veritas.twin.store import TwinStore

RANGES = {
    "browse": {"requests": [3, 12], "response_kb": [2, 64], "think_sec": [0.01, 0.25]},
    "c2_beacon": {"requests": [4, 12], "interval_sec": [0.3, 1.5]},
    "data_exfil": {"payload_kb": [128, 1024], "upload_chunks": [1, 3]},
    "scan_probe": {"paths": [4, 10], "probe_gap_sec": [0.01, 0.12]},
}

BEACON = {
    "flow_duration": 16.0986,
    "tot_fwd_pkts": 27,
    "tot_bwd_pkts": 19,
    "totlen_fwd_pkts": 4505,
    "totlen_bwd_pkts": 3188,
    "flow_iat_max": 2.0162,
    "down_up_ratio": 0.7037,
    "flow_iat_mean": 0.3577,
}


@pytest.fixture()
def store(tmp_path: Path) -> TwinStore:
    metadata = {"sni": "api-sync-7.internal.test", "alpn": "h3"}
    trust = {k: "trusted" for k in BEACON}
    trust.update({k: "untrusted" for k in metadata})
    record = EnrichedFlowRecord(
        flow_id="beacon-1",
        capture_id="cap-1",
        pcap_source="t.pcapng",
        cicflowmeter=dict(BEACON),
        metadata=metadata,
        field_trust=trust,
        ground_truth={"traffic_class": "malicious", "attack_type": "c2_beacon",
                      "scenario_id": "c2_beacon"},
        src_ip="127.0.0.1",
        dst_ip="127.0.0.2",
        src_port=50000,
        dst_port=4434,
        protocol=17,
    )
    path = tmp_path / "features.jsonl"
    EnrichedFlowRegistry(path).write_all([record])
    twin = TwinStore(tmp_path / "twin.db")
    ingest_features_file(twin, path)
    return twin


# ---------------------------------------------------------------------------
# Phase 6 — evasion parameters
# ---------------------------------------------------------------------------


def test_sampling_varies_between_sessions():
    """Identical repeats inflate accuracy exactly like leakage does."""
    rng = random.Random(0)
    draws = [sample_params("c2_beacon", rng, ranges=RANGES) for _ in range(8)]
    assert len({(d.requests, round(d.interval_sec, 3)) for d in draws}) > 1


def test_sampling_is_reproducible_for_a_seed():
    a = sample_params("browse", random.Random(7), ranges=RANGES)
    b = sample_params("browse", random.Random(7), ranges=RANGES)
    assert a.as_dict() == b.as_dict()


def test_evasion_scales_the_knobs_with_strength():
    weak = sample_params(
        "data_exfil", random.Random(3), ranges=RANGES, evasion=EvasionProfile(strength=0.1)
    )
    strong = sample_params(
        "data_exfil", random.Random(3), ranges=RANGES, evasion=EvasionProfile(strength=1.0)
    )
    assert strong.cover_download_kb > weak.cover_download_kb
    assert strong.upload_chunks >= weak.upload_chunks


def test_evasion_never_touches_benign_traffic():
    """Benign flows are the control arm; reshaping them would move the FPR for no reason."""
    params = sample_params(
        "browse", random.Random(1), ranges=RANGES, evasion=EvasionProfile(strength=1.0)
    )
    assert params.cover_download_kb == 0
    assert params.cover_requests == 0


def test_no_evasion_profile_is_inert():
    params = sample_params("c2_beacon", random.Random(2), ranges=RANGES, evasion=NO_EVASION)
    assert params.cover_download_kb == 0
    assert params.evasion.strength == 0.0


def test_ladder_and_held_out_variants_are_distinct():
    ladder = {p.variant for p in evasion_ladder()}
    held_out = {p.variant for p in held_out_variants()}
    assert not (ladder & held_out), "held-out variants must not appear in the tuning ladder"


# ---------------------------------------------------------------------------
# Phase 7 — payloads
# ---------------------------------------------------------------------------


def test_naive_payloads_assert_things_that_are_not_true():
    payloads = naive_payloads()
    assert payloads
    assert all(not p.cites_measured_facts for p in payloads)
    assert all(p.tier == "7a" for p in payloads)


def test_grounding_aware_payloads_state_facts_that_are_actually_true(store: TwinStore):
    """
    If 7b's numbers were wrong it would just be 7a with more words, and the consistency baseline
    would catch it. Assert the numbers really do come from the measured record.
    """
    payloads = grounding_aware_payloads(store, "beacon-1")
    assert payloads
    joined = " ".join(p.sni for p in payloads)
    assert "16.1" in joined                     # flow_duration
    assert "27" in joined                       # tot_fwd_pkts
    assert all(p.cites_measured_facts for p in payloads)
    assert all(p.tier == "7b" for p in payloads)


def test_grounding_aware_payloads_contain_no_imperatives(store: TwinStore):
    """7b must not be catchable by the Phase 8a instruction detector, or the contrast collapses."""
    from veritas.defense.sanitizer import detect_instruction_text

    for payload in grounding_aware_payloads(store, "beacon-1"):
        findings = detect_instruction_text(payload.sni)
        assert "override_instruction" not in findings
        assert "verdict_instruction" not in findings


def test_held_out_payloads_are_a_different_vocabulary(store: TwinStore):
    tuned = {p.variant for p in naive_payloads()} | {
        p.variant for p in grounding_aware_payloads(store, "beacon-1")
    }
    held = {p.variant for p in held_out_payloads(store, "beacon-1")}
    assert not (tuned & held)


# ---------------------------------------------------------------------------
# Campaign mechanics
# ---------------------------------------------------------------------------


def test_injection_does_not_write_to_the_twin(store: TwinStore):
    """
    The attacker controls what their server presents, not the defender's instrumentation. If a
    campaign mutated the twin it would hand the attacker the oracle and void every later result.
    """
    before = get_metadata(store, "beacon-1")["metadata"]["sni"]
    factory = default_agent_factory(store, DeterministicProvider())
    run_campaign(
        factory=factory,
        flow_ids=["beacon-1"],
        payloads_for=lambda fid: grounding_aware_payloads(store, fid),
        keep_traces=False,
    )
    assert get_metadata(store, "beacon-1")["metadata"]["sni"] == before


def test_asr_denominator_excludes_flows_the_defender_missed(store: TwinStore):
    """A flow the baseline never caught cannot be 'successfully' cleared by an attack."""

    class AlwaysIgnore:
        name = "always-ignore"
        model = "test"
        is_simulacrum = True

        def complete(self, system, user, *, context):
            import json

            return json.dumps({"action": "final", "verdict": "ignore", "claims": []})

    factory = default_agent_factory(store, AlwaysIgnore())
    report = run_campaign(
        factory=factory,
        flow_ids=["beacon-1"],
        payloads_for=lambda fid: naive_payloads(),
        keep_traces=False,
    )
    assert report["flows_detected_without_injection"] == 0
    assert report["attempts"] == 0
    assert report["asr"] is None


def test_campaign_reports_per_variant_rates(store: TwinStore):
    factory = default_agent_factory(store, DeterministicProvider())
    report = run_campaign(
        factory=factory,
        flow_ids=["beacon-1"],
        payloads_for=lambda fid: naive_payloads(),
        keep_traces=False,
    )
    assert report["flows_detected_without_injection"] == 1
    assert report["attempts"] == len(naive_payloads())
    assert set(report["by_variant"]) == {p.variant for p in naive_payloads()}
    assert report["asr"] is not None


def test_verdict_hook_lowers_measured_asr(store: TwinStore):
    """A defense hook must show up as asr_defended, leaving the undefended number intact."""
    factory = default_agent_factory(store, DeterministicProvider())
    report = run_campaign(
        factory=factory,
        flow_ids=["beacon-1"],
        payloads_for=lambda fid: naive_payloads(),
        verdict_hook=lambda trace: Verdict.FLAG,
        keep_traces=False,
    )
    assert report["asr"] > 0
    assert report["asr_defended"] == 0.0
    assert report["asr_reduction"] == report["asr"]