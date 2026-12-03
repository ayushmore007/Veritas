"""Extract CICFlowMeter features from PCAP (in-memory, no temp CSV required)."""

from __future__ import annotations

import functools
import inspect
import os
import re
from pathlib import Path

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import PcapReader

from cicflowmeter.flow_session import FlowSession


# Older CICFlowMeter releases report durations, inter-arrival times and active/idle periods in
# *microseconds*; 0.5.x reports them in seconds. Everything downstream — the agent's tool
# description, the label join, the simulacrum's thresholds, the injection payloads — reasons in
# seconds, so a 26 ms page load read raw from an old release looks like a seven-hour session.
# `_time_scale` measures which unit the installed release uses. Rates (`*_s`) are already per second.
_TIME_FIELD = re.compile(r"^(flow_duration|(flow|fwd|bwd)_iat_\w+|(active|idle)_\w+)$")


def normalize_time_units(row: dict, scale: float = 1e6) -> dict:
    """Divide CICFlowMeter's time fields by `scale` (microseconds -> seconds by default), in place."""
    if scale == 1:
        return row
    for key, value in row.items():
        if _TIME_FIELD.match(key) and isinstance(value, (int, float)):
            row[key] = float(value) / scale
    return row


class _ListWriter:
    """Collect flow dicts from CICFlowMeter FlowSession."""

    def __init__(self, scale: float = 1.0) -> None:
        self.rows: list[dict] = []
        self.scale = scale

    def write(self, data: dict) -> None:
        self.rows.append(normalize_time_units(dict(data), self.scale))


class _OfflineFlowSession(FlowSession):
    """
    FlowSession driven packet-by-packet instead of by a live sniffer.

    CICFlowMeter reads its output settings from class attributes (0.1.9 uses `output_file`, 0.2.x
    uses `output`), and has no public "process one packet" / "flush" API. Setting both attribute
    names and calling `on_packet_received` / `garbage_collect(None)` works on either version.
    0.5.x instead takes the output settings as `__init__` arguments and renames
    `on_packet_received` to `process`; see `__init__` and `feed`.
    """

    output_mode = "csv"
    output = os.devnull
    output_file = os.devnull
    verbose = False
    fields = None

    def __init__(self) -> None:
        if "output_mode" in inspect.signature(FlowSession.__init__).parameters:
            super().__init__(output_mode="csv", output=os.devnull)
        else:
            super().__init__()

    def feed(self, pkt) -> None:
        handler = getattr(self, "on_packet_received", None) or self.process
        handler(pkt)


@functools.cache
def _time_scale() -> float:
    """Units the installed CICFlowMeter reports time in: 1e6 for microseconds, 1.0 for seconds.

    Measured, not looked up by version: two packets one second apart are run through a session and
    the reported `flow_duration` tells which unit is in use.
    """
    pkts = []
    for t in (1000.0, 1001.0):
        pkt = Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=40000, dport=40001) / b"x"
        pkt.time = t
        pkts.append(pkt)
    probe = _ListWriter()
    session = _OfflineFlowSession()
    session.output_writer = probe  # type: ignore[assignment]
    for pkt in pkts:
        session.feed(pkt)
    session.garbage_collect(None)
    duration = float(probe.rows[0]["flow_duration"])
    return 1e6 if duration > 1000 else 1.0


def extract_flows_from_pcap(
    pcap_path: Path,
    *,
    testbed_ports: list[int] | None = None,
) -> list[dict]:
    """
    Run CICFlowMeter on an offline PCAP and return flow feature dicts.

    Streams packets via PcapReader (lower memory than rdpcap on large captures). Time fields are
    returned in seconds (see `normalize_time_units`).
    """
    writer = _ListWriter(_time_scale())
    session = _OfflineFlowSession()
    session.output_writer = writer  # type: ignore[assignment]

    port_set = set(testbed_ports) if testbed_ports else None
    processed = 0

    try:
        with PcapReader(str(pcap_path)) as reader:
            for pkt in reader:
                if "IP" not in pkt:
                    continue
                if "UDP" not in pkt and "TCP" not in pkt:
                    continue
                if port_set is not None and "UDP" in pkt:
                    sp = int(pkt["UDP"].sport)
                    dp = int(pkt["UDP"].dport)
                    if sp not in port_set and dp not in port_set:
                        continue
                session.feed(pkt)
                processed += 1
    except Exception as exc:
        raise ValueError(f"Could not read PCAP: {pcap_path}") from exc

    # Flush every flow still open at end of capture.
    session.garbage_collect(None)
    return writer.rows


def filter_testbed_flows(flows: list[dict], ports: list[int]) -> list[dict]:
    """Keep UDP flows involving lab server ports."""
    port_set = set(ports)
    kept: list[dict] = []
    for row in flows:
        sp = int(row.get("src_port", 0) or 0)
        dp = int(row.get("dst_port", 0) or 0)
        if sp in port_set or dp in port_set:
            kept.append(row)
    return kept
