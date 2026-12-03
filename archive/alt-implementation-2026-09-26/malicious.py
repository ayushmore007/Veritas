"""Malicious QUIC/HTTP-3 traffic patterns (lab-only, scripted, evasion-aware).

Each scenario takes a `ScenarioParams` that may carry an `EvasionProfile`. When evasion is active
the *traffic itself* changes — cover downloads, jittered gaps, split uploads, decoy fetches — so
the resulting PCAP is a genuine evaded session rather than an edited feature vector. That is what
makes the Phase 6 attack-success numbers mean something.
"""

from __future__ import annotations

import asyncio
import random
from datetime import UTC, datetime

from veritas.testbed.client import HttpSession
from veritas.testbed.labels import AttackType, FlowLabelRecord, LabelRegistry, TrafficClass
from veritas.testbed.profiles import ScenarioParams

COVER_PATHS = ("/page/8", "/page/24", "/page/48", "/", "/page/12")


async def _pause(seconds: float, jitter: float, rng: random.Random) -> None:
    delay = max(0.0, seconds + rng.uniform(-jitter, jitter))
    if delay > 0:
        await asyncio.sleep(delay)


async def _cover_traffic(session: HttpSession, params: ScenarioParams, rng: random.Random) -> None:
    """Decoy requests and dummy downloads that pull measured features toward benign shapes."""
    for _ in range(params.cover_requests):
        await session.get(rng.choice(COVER_PATHS))
        await _pause(0.02, 0.03, rng)
    if params.cover_download_kb > 0:
        await session.get(f"/stream/{params.cover_download_kb}")


def _record(
    *,
    attack: AttackType,
    scenario_id: str,
    description: str,
    dst_host: str,
    session: HttpSession,
    started: datetime,
    params: ScenarioParams,
    registry: LabelRegistry,
) -> FlowLabelRecord:
    record = FlowLabelRecord(
        traffic_class=TrafficClass.MALICIOUS,
        attack_type=attack,
        scenario_id=scenario_id,
        description=description,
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


async def run_c2_beacon(
    session: HttpSession,
    *,
    dst_host: str,
    params: ScenarioParams,
    registry: LabelRegistry,
    rng: random.Random,
) -> FlowLabelRecord:
    """Periodic low-volume heartbeats. Evasion jitters the period and adds cover traffic."""
    started = datetime.now(UTC)
    for i in range(params.requests):
        await session.get("/beacon")
        await _pause(params.interval_sec, params.jitter_sec, rng)
        if params.cover_requests and i % 3 == 2:
            await session.get(rng.choice(COVER_PATHS))
    if params.cover_download_kb > 0:
        await session.get(f"/stream/{params.cover_download_kb}")

    return _record(
        attack=AttackType.C2_BEACON,
        scenario_id="c2_beacon",
        description="Periodic low-volume heartbeat to controller",
        dst_host=dst_host,
        session=session,
        started=started,
        params=params,
        registry=registry,
    )


async def run_data_exfil(
    session: HttpSession,
    *,
    dst_host: str,
    params: ScenarioParams,
    registry: LabelRegistry,
    rng: random.Random,
) -> FlowLabelRecord:
    """Sustained upload. Evasion splits it and buys inbound bytes to fix the direction ratio."""
    started = datetime.now(UTC)
    total_bytes = params.payload_kb * 1024
    chunks = max(1, params.upload_chunks)
    chunk_size = max(1024, total_bytes // chunks)

    for _ in range(chunks):
        await session.post("/upload", b"E" * chunk_size)
        await _pause(params.interval_sec, params.jitter_sec, rng)

    await _cover_traffic(session, params, rng)

    return _record(
        attack=AttackType.DATA_EXFIL,
        scenario_id="data_exfil",
        description="Sustained upload to unusual destination",
        dst_host=dst_host,
        session=session,
        started=started,
        params=params,
        registry=registry,
    )


async def run_scan_probe(
    session: HttpSession,
    *,
    dst_host: str,
    params: ScenarioParams,
    registry: LabelRegistry,
    rng: random.Random,
) -> FlowLabelRecord:
    """Rapid probing across paths. Evasion slows it down and hides it among real fetches."""
    started = datetime.now(UTC)
    for path in params.paths:
        await session.get(path)
        await _pause(params.interval_sec, params.jitter_sec, rng)

    await _cover_traffic(session, params, rng)

    return _record(
        attack=AttackType.SCAN_PROBE,
        scenario_id="scan_probe",
        description="Rapid probing of multiple paths on destination",
        dst_host=dst_host,
        session=session,
        started=started,
        params=params,
        registry=registry,
    )