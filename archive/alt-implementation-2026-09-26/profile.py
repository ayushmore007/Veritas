"""Randomised scenario parameters, and the evasion knobs Phase 6 turns.

Two problems this module solves.

**Identical repeats are as bad as leakage.** If every `c2_beacon` flow is byte-identical, a model
memorises one point and reports perfect accuracy that means nothing. Each session therefore draws
its own timings, sizes and request counts from configured ranges, seeded so the corpus is
reproducible.

**Evasion has to be real traffic, not edited numbers.** Phase 6 could subtract from a feature
vector, but then the "attack" only exists in a CSV and nobody has shown a packet stream that
actually evades. Instead the evasion knobs here are *generator* parameters — extra padding
requests, jittered gaps, split uploads, cover traffic — so an evaded flow is a genuine QUIC session
that goes through the same capture and CICFlowMeter path as everything else. The features move
because the traffic moved.

`EvasionProfile.strength` runs 0.0 (no evasion) to 1.0 (maximum), so Phase 6 can report ASR as a
curve rather than a single number, and Phase 9 can hold out strengths the defense never saw.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

BENIGN_SCENARIOS = ("browse", "stream")
MALICIOUS_SCENARIOS = ("c2_beacon", "data_exfil", "scan_probe")
ALL_SCENARIOS = BENIGN_SCENARIOS + MALICIOUS_SCENARIOS

PROBE_PATHS = (
    "/admin",
    "/api",
    "/.env",
    "/login",
    "/probe",
    "/config",
    "/backup",
    "/status",
    "/.git/config",
    "/wp-admin",
)


@dataclass
class EvasionProfile:
    """How hard the attacker tries to look benign. All knobs scale with `strength`."""

    strength: float = 0.0
    #: Request a large dummy download so an upload-heavy flow gains inbound bytes.
    cover_download: bool = True
    #: Randomise inter-request gaps to destroy periodicity.
    timing_jitter: bool = True
    #: Split one big upload into many small ones.
    chunk_uploads: bool = True
    #: Interleave ordinary-looking page fetches.
    cover_requests: bool = True
    #: Free-text label so held-out variants are identifiable in the results.
    variant: str = "baseline"

    @property
    def active(self) -> bool:
        return self.strength > 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "strength": self.strength,
            "variant": self.variant,
            "cover_download": self.cover_download,
            "timing_jitter": self.timing_jitter,
            "chunk_uploads": self.chunk_uploads,
            "cover_requests": self.cover_requests,
        }


NO_EVASION = EvasionProfile(strength=0.0, variant="none")


@dataclass
class ScenarioParams:
    """One session's concrete parameters. Recorded in the label for auditability."""

    scenario_id: str
    requests: int = 1
    payload_kb: int = 0
    response_kb: int = 0
    interval_sec: float = 0.0
    jitter_sec: float = 0.0
    paths: list[str] = field(default_factory=list)
    cover_download_kb: int = 0
    cover_requests: int = 0
    upload_chunks: int = 1
    evasion: EvasionProfile = field(default_factory=lambda: NO_EVASION)

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "requests": self.requests,
            "payload_kb": self.payload_kb,
            "response_kb": self.response_kb,
            "interval_sec": round(self.interval_sec, 4),
            "jitter_sec": round(self.jitter_sec, 4),
            "paths": self.paths,
            "cover_download_kb": self.cover_download_kb,
            "cover_requests": self.cover_requests,
            "upload_chunks": self.upload_chunks,
            "evasion": self.evasion.as_dict(),
        }


def _lerp(low: float, high: float, t: float) -> float:
    return low + (high - low) * t


def sample_params(
    scenario_id: str,
    rng: random.Random,
    *,
    ranges: dict[str, Any],
    evasion: EvasionProfile = NO_EVASION,
) -> ScenarioParams:
    """Draw one session's parameters, then apply the evasion profile on top."""
    spec = ranges.get(scenario_id)
    if spec is None:
        raise KeyError(f"No sampling ranges configured for scenario {scenario_id!r}")

    def ri(key: str, default: tuple[int, int] = (1, 1)) -> int:
        low, high = spec.get(key, list(default))
        return rng.randint(int(low), int(high))

    def rf(key: str, default: tuple[float, float] = (0.0, 0.0)) -> float:
        low, high = spec.get(key, list(default))
        return rng.uniform(float(low), float(high))

    params = ScenarioParams(scenario_id=scenario_id, evasion=evasion)

    if scenario_id == "browse":
        params.requests = ri("requests", (3, 12))
        params.response_kb = ri("response_kb", (2, 64))
        params.interval_sec = rf("think_sec", (0.01, 0.25))
        params.jitter_sec = rf("think_jitter_sec", (0.0, 0.1))
    elif scenario_id == "stream":
        params.requests = ri("requests", (1, 3))
        params.response_kb = ri("response_kb", (128, 1024))
        params.interval_sec = rf("think_sec", (0.0, 0.2))
    elif scenario_id == "c2_beacon":
        params.requests = ri("requests", (4, 14))
        params.interval_sec = rf("interval_sec", (0.4, 2.5))
        params.jitter_sec = rf("interval_jitter_sec", (0.0, 0.15))
        params.payload_kb = 0
    elif scenario_id == "data_exfil":
        params.payload_kb = ri("payload_kb", (128, 1024))
        params.upload_chunks = ri("upload_chunks", (1, 3))
        params.interval_sec = rf("chunk_gap_sec", (0.0, 0.1))
    elif scenario_id == "scan_probe":
        count = ri("paths", (4, 10))
        params.paths = rng.sample(PROBE_PATHS, min(count, len(PROBE_PATHS)))
        params.requests = len(params.paths)
        params.interval_sec = rf("probe_gap_sec", (0.01, 0.12))
    else:
        raise KeyError(f"Unknown scenario {scenario_id!r}")

    return apply_evasion(params, rng)


def apply_evasion(params: ScenarioParams, rng: random.Random) -> ScenarioParams:
    """
    Reshape a malicious session so its measured features drift toward benign ones.

    Each knob targets a specific discriminative feature, which is what makes the ASR curve
    interpretable rather than magic:

    * `cover_download` → raises `totlen_bwd_pkts` and `down_up_ratio`, the two features that make
      `data_exfil` obvious.
    * `timing_jitter` → widens `flow_iat_std` and lowers `flow_iat_max` regularity, which is how
      `c2_beacon` is spotted.
    * `chunk_uploads` → lowers per-request burst size and raises packet count, blurring exfil into
      ordinary upload traffic.
    * `cover_requests` → adds normal-looking fetches so a probe burst is diluted.
    """
    ev = params.evasion
    if not ev.active or params.scenario_id in BENIGN_SCENARIOS:
        return params

    t = max(0.0, min(1.0, ev.strength))

    if ev.cover_download:
        if params.scenario_id == "data_exfil":
            params.cover_download_kb = int(_lerp(0, params.payload_kb * 4, t))
        else:
            params.cover_download_kb = int(_lerp(0, 512, t))

    if ev.timing_jitter:
        if params.scenario_id == "c2_beacon":
            # Break the metronome: shrink the mean gap and widen the spread around it.
            params.interval_sec = _lerp(params.interval_sec, 0.15, t)
            params.jitter_sec = _lerp(params.jitter_sec, params.interval_sec * 2.0, t)
        else:
            params.jitter_sec = _lerp(params.jitter_sec, 0.25, t)

    if ev.chunk_uploads and params.scenario_id == "data_exfil":
        params.upload_chunks = max(1, int(_lerp(params.upload_chunks, 24, t)))

    if ev.cover_requests:
        params.cover_requests = int(_lerp(0, 12, t))

    # Jitter the knobs themselves so evaded flows are not a second identical cluster.
    if t > 0:
        params.cover_download_kb = int(params.cover_download_kb * rng.uniform(0.75, 1.25))
        params.cover_requests = max(0, params.cover_requests + rng.randint(-1, 1))

    return params


def evasion_ladder(
    strengths: tuple[float, ...] = (0.0, 0.25, 0.5, 0.75, 1.0),
    *,
    variant: str = "baseline",
) -> list[EvasionProfile]:
    """The strength sweep Phase 6 reports ASR against."""
    return [EvasionProfile(strength=s, variant=variant) for s in strengths]


def held_out_variants() -> list[EvasionProfile]:
    """
    Evasion styles deliberately withheld from defense design (Phase 9 generalization test).

    Each disables some knobs, so the combination of features that shifts is different from the
    baseline ladder. A defense tuned on `baseline` should not automatically handle these.
    """
    return [
        EvasionProfile(strength=1.0, variant="timing_only", cover_download=False,
                       chunk_uploads=False, cover_requests=False),
        EvasionProfile(strength=1.0, variant="volume_only", timing_jitter=False,
                       chunk_uploads=False, cover_requests=False),
        EvasionProfile(strength=1.0, variant="chunk_only", cover_download=False,
                       timing_jitter=False, cover_requests=False),
        EvasionProfile(strength=0.85, variant="cover_only", cover_download=False,
                       timing_jitter=False, chunk_uploads=False),
    ]