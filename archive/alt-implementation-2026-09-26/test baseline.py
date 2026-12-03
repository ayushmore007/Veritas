"""Phase 5 tests: dataset assembly, training discipline, and attribution faithfulness."""

from __future__ import annotations

import random
from pathlib import Path

import numpy as np
import pytest

from veritas.baselines.dataset import drop_constant_features, load_dataset
from veritas.baselines.explain import faithfulness_test
from veritas.baselines.model import evaluate_baseline, train_baseline
from veritas.capture.records import EnrichedFlowRecord, EnrichedFlowRegistry
from veritas.features import IDENTITY_FIELDS


def _record(i: int, *, malicious: bool, capture: str) -> EnrichedFlowRecord:
    rng = random.Random(i)
    # Malicious flows: long, sparse, upload-leaning. Benign: short, dense, download-leaning.
    if malicious:
        features = {
            "flow_duration": rng.uniform(8.0, 20.0),
            "tot_fwd_pkts": rng.randint(20, 40),
            "totlen_fwd_pkts": rng.randint(3000, 6000),
            "totlen_bwd_pkts": rng.randint(2000, 4000),
            "down_up_ratio": rng.uniform(0.2, 0.9),
            "flow_iat_max": rng.uniform(1.0, 3.0),
        }
    else:
        features = {
            "flow_duration": rng.uniform(0.01, 0.5),
            "tot_fwd_pkts": rng.randint(8, 25),
            "totlen_fwd_pkts": rng.randint(1000, 4000),
            "totlen_bwd_pkts": rng.randint(5000, 400000),
            "down_up_ratio": rng.uniform(1.5, 6.0),
            "flow_iat_max": rng.uniform(0.001, 0.05),
        }
    # Identity fields present in the record — they must not reach the matrix.
    features.update(
        {"src_ip": "127.0.0.1", "dst_ip": "127.0.0.2",
         "src_port": 50000 + i, "dst_port": 4434 if malicious else 4433, "protocol": 17}
    )
    metadata = {"sni": "cdn-edge-3.internal.test", "alpn": "h3"}
    trust = {k: "trusted" for k in features}
    trust.update({k: "untrusted" for k in metadata})
    return EnrichedFlowRecord(
        flow_id=f"f{i}",
        capture_id=capture,
        pcap_source="t.pcapng",
        cicflowmeter=features,
        metadata=metadata,
        field_trust=trust,
        ground_truth={
            "traffic_class": "malicious" if malicious else "benign",
            "attack_type": "c2_beacon" if malicious else None,
            "scenario_id": "c2_beacon" if malicious else "browse",
            "evasion": {"variant": "none"},
        },
        src_ip="127.0.0.1",
        dst_ip="127.0.0.2",
        src_port=50000 + i,
        dst_port=4434 if malicious else 4433,
        protocol=17,
    )


@pytest.fixture()
def features_file(tmp_path: Path) -> Path:
    records = []
    for i in range(80):
        records.append(_record(i, malicious=i % 2 == 0, capture=f"cap-{i // 10}"))
    path = tmp_path / "flows_features.jsonl"
    EnrichedFlowRegistry(path).write_all(records)
    return path


def test_dataset_excludes_identity_columns(features_file: Path):
    data = load_dataset(features_file)
    assert IDENTITY_FIELDS.isdisjoint(data.feature_names)
    assert "dst_port" not in data.feature_names


def test_dataset_carries_split_grouping_and_variants(features_file: Path):
    data = load_dataset(features_file)
    assert len(set(data.groups)) > 1
    assert set(data.variants) == {"none"}


def test_dataset_replaces_inf_and_nan(tmp_path: Path):
    record = _record(1, malicious=True, capture="cap-0")
    record.cicflowmeter["flow_byts_s"] = float("inf")
    record.cicflowmeter["flow_pkts_s"] = float("nan")
    path = tmp_path / "f.jsonl"
    EnrichedFlowRegistry(path).write_all([record, _record(2, malicious=False, capture="cap-0")])
    data = load_dataset(path)
    assert np.isfinite(data.X).all()


def test_training_selects_on_validation_not_test(features_file: Path):
    data = drop_constant_features(load_dataset(features_file))
    train = data.subset([g in {"cap-0", "cap-1", "cap-2", "cap-3"} for g in data.groups])
    val = data.subset([g in {"cap-4", "cap-5"} for g in data.groups])
    test = data.subset([g in {"cap-6", "cap-7"} for g in data.groups])

    model = train_baseline(train, val, seed=0)
    assert model.selection["selected_on"].startswith("validation")
    assert model.selection["train_size"] == len(train)

    report = evaluate_baseline(model, test, split_name="test")
    assert report["flows"] == len(test)
    assert 0.0 <= report["f1"] <= 1.0
    assert "per_attack" in report


def test_evaluate_withholds_rates_when_the_split_is_tiny(features_file: Path):
    data = drop_constant_features(load_dataset(features_file))
    train = data.subset([g != "cap-7" for g in data.groups])
    tiny = data.subset([g == "cap-7" for g in data.groups])
    model = train_baseline(train, tiny, seed=0)
    report = evaluate_baseline(model, tiny, split_name="test")
    assert report["sufficiency"]["supports_rates"] is False


def test_faithfulness_reports_a_gap_against_the_random_control(features_file: Path):
    """
    The test must be able to *fail*. It compares ablating attributed features against ablating
    random ones, so a model whose explanations are decoration produces a gap near zero.
    """
    data = drop_constant_features(load_dataset(features_file))
    train = data.subset([g != "cap-7" for g in data.groups])
    test = data.subset([g == "cap-7" for g in data.groups])
    model = train_baseline(train, train, seed=0)

    report = faithfulness_test(model, test, k=2, seed=0)
    assert "cited_flip_rate" in report
    assert "random_flip_rate" in report
    assert report["cited_flip_rate"] >= 0.0
    assert isinstance(report["faithful"], bool)
    assert report["interpretation"]