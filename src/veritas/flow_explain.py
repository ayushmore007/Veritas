"""Say in plain words why the detector flagged (or cleared) a flow.

The detector's SHAP attributions name features such as `fwd_iat_std`; that explains nothing to a
site owner. This turns each flow's strongest attributions into sentences with the measured value,
compared with what normal traffic looks like (the benign flows of the lab twin, shipped next to
the model as `benign_reference.json`), and names the attack pattern the flow most resembles.

The detector only flags; nothing here blocks traffic.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

#: feature -> (plain label, unit). Units: s, B, B/s, /s, ratio, count, bits.
FEATURES: dict[str, tuple[str, str]] = {
    "flow_duration": ("How long the connection lasted", "s"),
    "flow_byts_s": ("Data rate", "B/s"),
    "flow_pkts_s": ("Packets per second", "/s"),
    "fwd_pkts_s": ("Packets sent per second", "/s"),
    "bwd_pkts_s": ("Packets received per second", "/s"),
    "tot_fwd_pkts": ("Packets sent", "count"),
    "tot_bwd_pkts": ("Packets received", "count"),
    "totlen_fwd_pkts": ("Data sent", "B"),
    "totlen_bwd_pkts": ("Data received", "B"),
    "fwd_pkt_len_mean": ("Average size of packets sent", "B"),
    "fwd_pkt_len_std": ("Variation in the size of packets sent", "B"),
    "bwd_pkt_len_min": ("Smallest packet received", "B"),
    "bwd_pkt_len_mean": ("Average size of packets received", "B"),
    "bwd_pkt_len_std": ("Variation in the size of packets received", "B"),
    "pkt_len_mean": ("Average packet size", "B"),
    "pkt_len_std": ("Variation in packet size", "B"),
    "pkt_len_var": ("Variation in packet size (variance)", "count"),
    "fwd_header_len": ("Header bytes sent", "B"),
    "bwd_header_len": ("Header bytes received", "B"),
    "fwd_act_data_pkts": ("Packets sent that carried data", "count"),
    "flow_iat_mean": ("Average gap between packets", "s"),
    "flow_iat_max": ("Longest gap between packets", "s"),
    "flow_iat_min": ("Shortest gap between packets", "s"),
    "flow_iat_std": ("Variation in the gaps between packets", "s"),
    "fwd_iat_tot": ("Time spent sending", "s"),
    "fwd_iat_max": ("Longest gap between packets sent", "s"),
    "fwd_iat_min": ("Shortest gap between packets sent", "s"),
    "fwd_iat_mean": ("Average gap between packets sent", "s"),
    "fwd_iat_std": ("Variation in the gaps between packets sent", "s"),
    "bwd_iat_tot": ("Time spent receiving", "s"),
    "bwd_iat_max": ("Longest gap between packets received", "s"),
    "bwd_iat_min": ("Shortest gap between packets received", "s"),
    "bwd_iat_mean": ("Average gap between packets received", "s"),
    "bwd_iat_std": ("Variation in the gaps between packets received", "s"),
    "down_up_ratio": ("Download-to-upload ratio", "ratio"),
    "pkt_size_avg": ("Average packet size", "B"),
    "fwd_byts_b_avg": ("Size of bulk uploads", "B"),
    "fwd_pkts_b_avg": ("Packets per bulk upload", "count"),
    "bwd_byts_b_avg": ("Size of bulk downloads", "B"),
    "bwd_pkts_b_avg": ("Packets per bulk download", "count"),
    "fwd_blk_rate_avg": ("Bulk upload rate", "B/s"),
    "bwd_blk_rate_avg": ("Bulk download rate", "B/s"),
    "fwd_seg_size_avg": ("Average size of packets sent", "B"),
    "bwd_seg_size_avg": ("Average size of packets received", "B"),
    "subflow_fwd_pkts": ("Packets sent per burst", "count"),
    "subflow_bwd_pkts": ("Packets received per burst", "count"),
    "subflow_fwd_byts": ("Data sent per burst", "B"),
    "subflow_bwd_byts": ("Data received per burst", "B"),
    "ent_size": ("Variety of packet sizes", "bits"),
    "ent_size_fwd": ("Variety of the sizes of packets sent", "bits"),
    "ent_size_bwd": ("Variety of the sizes of packets received", "bits"),
    "ent_size_norm": ("Variety of packet sizes (normalised)", "ratio"),
    "ent_distinct_sizes": ("Number of different packet sizes", "count"),
    "ent_top_size_share": ("Share taken by the most common packet size", "ratio"),
    "ent_iat": ("Variety in the timing between packets", "bits"),
}

#: Attack patterns, each with the measured signature it matches in the lab twin.
PATTERNS = {
    "data_exfil": ("a data-exfiltration upload",
                   "a large one-way upload, as when stolen data is copied out of a network"),
    "c2_beacon": ("a command-and-control beacon",
                  "slow, spaced-out check-ins, as when malware phones home for instructions"),
    "scan_probe": ("a probe or scan",
                   "a short burst of many differently sized requests, as when someone maps what a server runs"),
}


def load_reference(directory: Path) -> dict[str, list[float]]:
    path = directory / "benign_reference.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))["features"]
    except (OSError, ValueError, KeyError):
        return {}


def fmt(value: float, unit: str) -> str:
    v = float(value)
    if unit == "s":
        return f"{v:.2f} s" if v >= 1 else f"{v * 1000:.1f} ms"
    if unit in ("B", "B/s"):
        suffix = "/s" if unit == "B/s" else ""
        for size, name in ((1e6, "MB"), (1e3, "KB")):
            if abs(v) >= size:
                return f"{v / size:.1f} {name}{suffix}"
        return f"{v:.0f} bytes{suffix}"
    if unit == "/s":
        return f"{v:.1f} per second"
    if unit == "bits":
        return f"{v:.2f} bits"
    if unit == "ratio":
        return f"{v:.2f}"
    return f"{v:,.0f}" if abs(v) >= 10 else f"{v:.1f}"


def pattern_of(flow: dict[str, Any]) -> str | None:
    """The lab attack pattern a flagged flow's measurements match, if any (see the module doc)."""
    def f(name: str) -> float:
        value = flow.get(name)
        return float(value) if isinstance(value, (int, float)) else 0.0

    if f("fwd_pkts_b_avg") > 0 or (f("down_up_ratio") < 0.5 and f("totlen_fwd_pkts") > 100_000):
        return "data_exfil"
    if f("flow_duration") > 3 and f("flow_pkts_s") < 20:
        return "c2_beacon"
    if f("ent_size_fwd") > 2.6 or 0.005 <= f("flow_iat_mean") <= 0.05:
        return "scan_probe"
    return None


def explain(flow: dict[str, Any], verdict: dict[str, Any], reference: dict[str, list[float]]) -> dict[str, Any]:
    """Plain-language reasons for one scored flow: a summary, the attack pattern, and evidence."""
    flagged = verdict["verdict"] == "malicious"
    sure = round(verdict["malicious_probability"] * 100 if flagged else (1 - verdict["malicious_probability"]) * 100)
    reasons = []
    for t in verdict.get("top_features") or []:
        # Only the signals that pushed toward this verdict explain it.
        if (t["contribution"] > 0) != flagged or t["feature"] not in FEATURES:
            continue
        label, unit = FEATURES[t["feature"]]
        text = f"{label}: {fmt(t['value'], unit)}"
        ref = reference.get(t["feature"])
        if ref:
            low, _, high = ref
            outside = not low <= t["value"] <= high
            if outside and not flagged:
                continue  # an odd value that still pushed toward benign would only confuse
            normal = ("normal traffic has none" if low == high == 0 else
                      f"normal traffic: {fmt(low, unit)}" if low == high else
                      f"normal traffic: {fmt(low, unit)} to {fmt(high, unit)}")
            if t["value"] < low:
                text += f", lower than normal ({normal})"
            elif t["value"] > high:
                text += f", higher than normal ({normal})"
            else:
                text += f", within the normal range ({normal})" + (
                    ", but unusual together with the signals above" if flagged else "")
        reasons.append(text)
        if len(reasons) == 3:
            break

    if not flagged:
        return {"pattern": None, "summary": f"Looks like normal traffic ({sure}% sure).", "reasons": reasons}
    key = pattern_of(flow)
    if key:
        name, looks = PATTERNS[key]
        summary = f"Flagged: this looks like {name} ({sure}% sure). It shows {looks}."
    else:
        name = None
        summary = f"Flagged as suspicious ({sure}% sure): its measurements match the attack traffic the detector learned from."
    return {"pattern": name, "summary": summary, "reasons": reasons}
