"""Phase 8c — entropy features computed from packets, not from the flow summary.

Phase 6's evasion works by moving *aggregate* statistics: add a cover download and the byte ratio
looks benign, jitter the gaps and the mean inter-arrival time stops looking like a metronome. What
those knobs cannot easily fake at the same time is the **shape of the distribution**. A padded
beacon still emits a small number of distinct packet sizes; a chunked upload still repeats one
chunk size; genuine browsing produces a messy mixture.

So this module reads the PCAP again and derives, per flow:

* Shannon entropy of the packet-size distribution (forward, backward, combined)
* Normalised entropy (entropy / log2(distinct sizes)) — scale-free, so it survives padding
* Distinct-size count and the share taken by the single most common size
* Shannon entropy of quantised inter-arrival times — periodicity survives mean-shifting

These are **measured** fields: they come from instrumentation, so they are trusted in the sense of
`docs/threat-model.md` and admissible in a decision. They are not identity fields.

Cost: one extra pass over each PCAP. That is why it is opt-in (`--entropy`) rather than always on.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ENTROPY_FEATURE_NAMES: tuple[str, ...] = (
    "pkt_size_entropy",
    "pkt_size_entropy_norm",
    "fwd_pkt_size_entropy",
    "bwd_pkt_size_entropy",
    "pkt_size_distinct",
    "pkt_size_top_share",
    "iat_entropy",
    "iat_entropy_norm",
)

#: Inter-arrival quantisation, in seconds. Coarse enough that timing jitter does not simply
#: randomise every packet into its own bucket, fine enough to keep a beacon's period visible.
_IAT_BUCKET_S = 0.01


def shannon_entropy(counts: list[int]) -> float:
    total = sum(counts)
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count <= 0:
            continue
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _normalised(entropy: float, distinct: int) -> float:
    if distinct <= 1:
        return 0.0
    return entropy / math.log2(distinct)


def extract_entropy_features(
    pcap_path: Path,
    *,
    testbed_ports: list[int] | None = None,
) -> dict[tuple[str, str, int, int, int], dict[str, Any]]:
    """
    Per-flow entropy features, keyed by the CICFlowMeter five-tuple.

    Both directions of a connection are folded into one key, oriented the same way CICFlowMeter
    orients it (first packet seen defines "forward"), so the keys line up on merge.
    """
    from scapy.utils import PcapReader

    port_set = set(testbed_ports) if testbed_ports else None
    sizes: dict[tuple, list[int]] = defaultdict(list)
    fwd_sizes: dict[tuple, list[int]] = defaultdict(list)
    bwd_sizes: dict[tuple, list[int]] = defaultdict(list)
    times: dict[tuple, list[float]] = defaultdict(list)
    canonical: dict[frozenset, tuple] = {}

    with PcapReader(str(pcap_path)) as reader:
        for pkt in reader:
            if "IP" not in pkt or "UDP" not in pkt:
                continue
            ip = pkt["IP"]
            udp = pkt["UDP"]
            sp, dp = int(udp.sport), int(udp.dport)
            if port_set is not None and sp not in port_set and dp not in port_set:
                continue

            pair = frozenset({(ip.src, sp), (ip.dst, dp)})
            key = canonical.get(pair)
            if key is None:
                key = (ip.src, ip.dst, sp, dp, 17)
                canonical[pair] = key

            size = len(pkt)
            sizes[key].append(size)
            times[key].append(float(pkt.time))
            if (ip.src, sp) == (key[0], key[2]):
                fwd_sizes[key].append(size)
            else:
                bwd_sizes[key].append(size)

    out: dict[tuple, dict[str, Any]] = {}
    for key, all_sizes in sizes.items():
        counter = Counter(all_sizes)
        entropy = shannon_entropy(list(counter.values()))
        distinct = len(counter)
        top_share = max(counter.values()) / len(all_sizes) if all_sizes else 0.0

        stamps = sorted(times[key])
        gaps = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
        buckets = Counter(int(g / _IAT_BUCKET_S) for g in gaps)
        iat_entropy = shannon_entropy(list(buckets.values()))

        out[key] = {
            "pkt_size_entropy": round(entropy, 6),
            "pkt_size_entropy_norm": round(_normalised(entropy, distinct), 6),
            "fwd_pkt_size_entropy": round(
                shannon_entropy(list(Counter(fwd_sizes[key]).values())), 6
            ),
            "bwd_pkt_size_entropy": round(
                shannon_entropy(list(Counter(bwd_sizes[key]).values())), 6
            ),
            "pkt_size_distinct": distinct,
            "pkt_size_top_share": round(top_share, 6),
            "iat_entropy": round(iat_entropy, 6),
            "iat_entropy_norm": round(_normalised(iat_entropy, max(1, len(buckets))), 6),
        }
    return out


def lookup(
    table: dict[tuple, dict[str, Any]],
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
) -> dict[str, Any]:
    """Fetch a flow's entropy features regardless of which direction the table keyed it by."""
    for key in ((src_ip, dst_ip, src_port, dst_port, 17), (dst_ip, src_ip, dst_port, src_port, 17)):
        if key in table:
            return table[key]
    return {name: 0.0 for name in ENTROPY_FEATURE_NAMES}