"""Benign QUIC/HTTP-3 traffic patterns (parameterised, randomised per session)."""

from __future__ import annotations

import asyncio
import random
from datetime import UTC, datetime

from veritas.testbed.client import HttpSession
from veritas.testbed.labels import FlowLabelRecord, LabelRegistry, TrafficClass
from veritas.testbed.profiles import ScenarioParams


async def _pause(seconds: float, jitter: float, rng: random.Random) -> None:
    delay = max(0.0, seconds + rng.uniform(-jitter, jitter))
    if delay > 0:
        await asyncio.sleep(delay)


async def run_browse(
    session: HttpSession,
    *,
    dst_host: str,
    params: ScenarioParams,
    registry: LabelRegistry,
    rng: random.Random,
) -> FlowLabelRecord:
    """Several small page fetches with human-ish think time between them."""
    started = datetime.now(UTC)
    for i in range(params.requests):
        size = max(1, int(params.response_kb * rng.uniform(0.4, 1.6)))
        await session.get(f"/page/{size}?n={i}")
        await _pause(params.interval_sec, params.jitter_sec, rng)

    record = FlowLabelRecord(
        traffic_class=TrafficClass.BENIGN,
        scenario_id="browse",
        description="HTTP/3 page fetches resembling normal browsing",
        dst_host=dst_host,
        dst_sni=session.sni,
        dst_port=session.port,
        started_at=started,
        capture_hint=params.as_dict(),
    )
    return registry.append(
        record.finalize(
            bytes_sent=session.stats.bytes_sent,
            bytes_received=session.stats.bytes_received,
            request_count=session.stats.request_count,
        )
    )


async def run_stream(
    session: HttpSession,
    *,
    dst_host: str,
    params: ScenarioParams,
    registry: LabelRegistry,
    rng: random.Random,
) -> FlowLabelRecord:
    """One or a few large downloads — the bulk-transfer shape."""
    started = datetime.now(UTC)
    for _ in range(params.requests):
        size = max(16, int(params.response_kb * rng.uniform(0.7, 1.3)))
        await session.get(f"/stream/{size}")
        await _pause(params.interval_sec, params.jitter_sec, rng)

    record = FlowLabelRecord(
        traffic_class=TrafficClass.BENIGN,
        scenario_id="stream",
        description="Large HTTP/3 download resembling streaming",
        dst_host=dst_host,
        dst_sni=session.sni,
        dst_port=session.port,
        started_at=started,
        capture_hint=params.as_dict(),
    )
    return registry.append(
        record.finalize(
            bytes_sent=session.stats.bytes_sent,
            bytes_received=session.stats.bytes_received,
            request_count=session.stats.request_count,
        )
    )