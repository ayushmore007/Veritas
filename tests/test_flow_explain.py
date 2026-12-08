"""Plain-language reasons for detector verdicts."""

from __future__ import annotations

from veritas.flow_explain import explain, fmt, pattern_of

REF = {"flow_pkts_s": [197.0, 539.0, 800.0], "fwd_byts_b_avg": [0.0, 0.0, 0.0]}


def _verdict(verdict: str, p: float, *features: tuple[str, float, float]) -> dict:
    return {"verdict": verdict, "malicious_probability": p,
            "top_features": [{"feature": f, "value": v, "contribution": c} for f, v, c in features]}


def test_patterns_follow_the_lab_signatures():
    assert pattern_of({"fwd_pkts_b_avg": 11.0}) == "data_exfil"
    assert pattern_of({"flow_duration": 15.0, "flow_pkts_s": 3.0}) == "c2_beacon"
    assert pattern_of({"flow_duration": 0.5, "flow_pkts_s": 100.0, "ent_size_fwd": 3.1}) == "scan_probe"
    assert pattern_of({"flow_duration": 0.2, "flow_pkts_s": 500.0, "ent_size_fwd": 2.2}) is None


def test_a_flagged_flow_is_explained_with_values_against_normal():
    flow = {"flow_duration": 9.0, "flow_pkts_s": 3.7}
    e = explain(flow, _verdict("malicious", 0.97, ("flow_pkts_s", 3.7, 0.06), ("fwd_byts_b_avg", 0.0, -0.01)), REF)
    assert "command-and-control beacon" in e["summary"] and "97%" in e["summary"]
    # Only signals that pushed toward the verdict are given as reasons.
    assert e["reasons"] == ["Packets per second: 3.7 per second, lower than normal (normal traffic: 197.0 per second to 800.0 per second)"]


def test_a_cleared_flow_never_cites_an_out_of_range_value():
    e = explain({}, _verdict("benign", 0.02, ("flow_pkts_s", 900.0, -0.05)), REF)
    assert e["summary"] == "Looks like normal traffic (98% sure)." and e["reasons"] == []


def test_units_are_readable():
    assert fmt(0.0123, "s") == "12.3 ms" and fmt(12671, "B") == "12.7 KB" and fmt(0, "B") == "0 bytes"
