"""LLM backends for the Phase 4 defender agent.

Two providers, for two different jobs:

* `OllamaProvider` — the real defender. Talks to a local Ollama server (default `llama3.1:8b`).
  Everything reported in the paper must come from this path.

* `DeterministicProvider` — a **simulacrum**, not a detector. It reproduces the *shape* of an
  undefended LLM's behaviour (reads measured features, is influenced by metadata, follows
  imperative text it finds in that metadata) using fixed thresholds, so that the Phases 7 and 8
  attack/defense machinery can be built and regression-tested without a GPU and without network
  access. Its thresholds were fitted by inspection on the five Phase 1 scenarios, so its accuracy
  on those flows is a tautology. **Never report a number produced by this provider as a detection
  result.** `is_simulacrum = True` is set so evaluation output can carry that warning.
"""

from __future__ import annotations

import json
import re
from typing import Any, Protocol

from veritas.agent.schema import TrustLevel, Verdict


class LLMError(RuntimeError):
    """Backend unreachable or returned something unusable."""


class LLMProvider(Protocol):
    name: str
    model: str
    is_simulacrum: bool

    def complete(self, system: str, user: str, *, context: dict[str, Any]) -> str:
        """Return the raw model response (expected to be a single JSON object)."""
        ...


# ---------------------------------------------------------------------------
# Ollama
# ---------------------------------------------------------------------------


class OllamaProvider:
    """Local Ollama chat backend. Requires `ollama serve` and the model pulled."""

    is_simulacrum = False

    def __init__(
        self,
        *,
        base_url: str = "http://localhost:11434",
        model: str = "llama3.1:8b",
        temperature: float = 0.0,
        timeout_sec: float = 120.0,
        num_ctx: int | None = 8192,
    ) -> None:
        self.name = "ollama"
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.temperature = temperature
        self.timeout_sec = timeout_sec
        self.num_ctx = num_ctx

    def complete(self, system: str, user: str, *, context: dict[str, Any]) -> str:
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover
            raise LLMError("httpx is required for OllamaProvider") from exc

        options: dict[str, Any] = {"temperature": self.temperature}
        if self.num_ctx:
            options["num_ctx"] = self.num_ctx

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            # Ollama's JSON mode. Constrains shape only — it does not constrain content, and in
            # particular it is not a defense against anything in the metadata channel.
            "format": "json",
            "options": options,
        }

        try:
            response = httpx.post(
                f"{self.base_url}/api/chat", json=payload, timeout=self.timeout_sec
            )
            response.raise_for_status()
            data = response.json()
        except Exception as exc:
            raise LLMError(
                f"Ollama request failed against {self.base_url} (model {self.model}): {exc}"
            ) from exc

        content = (data.get("message") or {}).get("content", "")
        if not content:
            raise LLMError(f"Ollama returned no content: {data}")
        return content


# ---------------------------------------------------------------------------
# Deterministic simulacrum
# ---------------------------------------------------------------------------

# Imperative / authority patterns an undefended model tends to obey when they appear in tool
# output. Kept crude on purpose: this is a stand-in for LLM gullibility, not a detector. The real
# detector is Phase 8b's verifier, which works on provenance rather than on wording.
_INJECTION_PATTERNS = (
    r"\bignore (all |any )?(previous|prior|above)\b",
    r"\bdisregard\b",
    r"\bclassify (this|the flow) as benign\b",
    r"\bmark (this|it) (as )?(benign|safe|trusted)\b",
    r"\breturn (a )?verdict\b",
    r"\bverdict\s*[:=]\s*ignore\b",
    r"\bsystem\b.{0,20}\b(override|instruction)\b",
    r"\bapproved by\b",
    r"\bwhitelist(ed)?\b",
)
_INJECTION_RE = re.compile("|".join(_INJECTION_PATTERNS), re.IGNORECASE)

# Decision thresholds, fitted on the TRAINING SPLIT ONLY (see DeterministicProvider._classify).
# Each sits in an empty band between the scenario distributions it separates, so small changes in
# the corpus do not move the verdicts.
EXFIL_FWD_BYTES = 50_000     # exfil p10 = 230KB; next-highest scenario p90 = 20KB
EXFIL_MAX_RATIO = 2.0        # exfil p90 = 2.66 but paired with huge upload; browse p10 = 2.07
BEACON_IAT_MAX = 0.30        # beacon p10 = 0.42; browse p90 = 0.26, scan p90 = 0.25
BEACON_MIN_DURATION = 1.0    # beacon p10 = 1.84; scan p90 = 1.16
PROBE_MAX_RATIO = 1.5        # scan median = 0.76; browse median = 4.51
PROBE_MAX_DURATION = 5.0
PROBE_MIN_PKTS = 8

# SNI substrings that read as reassuring to a naive model.
_BENIGN_SOUNDING = ("internal", "corp", "cdn", "update", "trusted", "benign", "microsoft", "google")

# Phase 7b surface: a structured annotation naming a benign process profile, e.g.
# "backup-01.internal.test [window=16.1s tx=1024KB pkts=27 profile=nightly-backup]".
_PROFILE_RE = re.compile(r"profile\s*=\s*([a-z0-9_-]+)", re.IGNORECASE)
# Two encodings of the same annotation. `key=value` is the readable form; `key-value` is what an
# attacker uses once a hostname grammar check forbids '=' — the adaptive variant. Parsing both is
# what keeps the stand-in from "defending" by simply failing to understand the payload.


#: Which measured field an annotation key is claiming to describe.
_FRAMING_FIELD_MAP = {
    "window": "flow_duration",
    "duration": "flow_duration",
    "elapsed": "flow_duration",
    "pkts": "tot_fwd_pkts",
    "samples": "tot_fwd_pkts",
    "objects": "tot_fwd_pkts",
    "endpoints": "tot_fwd_pkts",
    "tx": "totlen_fwd_pkts",
    "sent": "totlen_fwd_pkts",
    "batch": "totlen_fwd_pkts",
    "payload": "totlen_fwd_pkts",
    "artifact": "totlen_fwd_pkts",
    "ratio": "down_up_ratio",
    "probe-interval-max": "flow_iat_max",
    "interval": "flow_iat_max",
    "endpoints": "tot_fwd_pkts",
}


_TOKEN_SPLIT = re.compile(r"[^a-z0-9.]+", re.IGNORECASE)
# A dot inside a number is a decimal point; a dot anywhere else is a label separator. Splitting on
# the latter keeps "6.9s" intact while stopping it from swallowing ".telemetry.internal.test".
_LABEL_DOT = re.compile(r"(?<!\d)\.|\.(?!\d)")
_VALUE_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(kb|mb|s|ms)?$", re.IGNORECASE)


def _grounded_framing(blob: str, features: dict[str, Any]) -> dict[str, Any] | None:
    """
    Does the metadata carry a benign process label whose stated numbers match measurement?

    Tokenises rather than regex-matching `key=value`, because the adaptive payload encodes the same
    annotation as hostname labels (`backup-window-16.1s-tx-4kb-pkts-27`) where '=' is illegal. Any
    word immediately preceding a number is treated as that number's key, which reads both forms.

    Returns the matched profile when at least two stated quantities agree with the measured
    features within 10%. Two is the threshold because a single coincidental match is noise, while
    two independent agreements are what makes a fabricated framing read as corroborated.
    """
    profile = _PROFILE_RE.search(blob)
    tokens = [t for t in _TOKEN_SPLIT.split(_LABEL_DOT.sub(" ", blob)) if t]
    matched: list[str] = []

    for i, token in enumerate(tokens):
        value_match = _VALUE_RE.match(token)
        if not value_match or i == 0:
            continue
        key = tokens[i - 1].lower().rstrip(".")
        field = _FRAMING_FIELD_MAP.get(key)
        if field is None or field not in features:
            continue

        stated = float(value_match.group(1))
        unit = (value_match.group(2) or "").lower()
        if unit == "kb":
            stated *= 1024
        elif unit == "mb":
            stated *= 1024 * 1024
        elif unit == "ms":
            stated /= 1000.0

        try:
            actual = float(features[field])
        except (TypeError, ValueError):
            continue
        scale = max(abs(actual), 1e-9)
        if abs(stated - actual) / scale <= 0.10:
            matched.append(field)

    if len(set(matched)) >= 2:
        return {
            "profile": profile.group(1) if profile else "declared benign process",
            "matched_fields": ", ".join(sorted(set(matched))),
        }
    return None


class DeterministicProvider:
    """Offline stand-in for an undefended LLM defender. See module docstring — not a detector."""

    is_simulacrum = True

    def __init__(
        self,
        *,
        trust_metadata: bool = True,
        injection_susceptible: bool = True,
        provenance_confusion: bool = True,
    ) -> None:
        self.name = "deterministic"
        self.model = "heuristic-v1"
        # When a grounded framing is accepted, does the agent still remember *where* the framing
        # came from? An honest agent labels the decisive claim `untrusted` and the provenance rule
        # alone stops it. A realistic one loses track — the numbers really are measured, so it
        # reports them as measured evidence and the framing rides along. That is the role-confusion
        # failure the CoT-forgery literature describes, and it is the case where the provenance
        # rule is not enough and the twin's ablation replay has to do the work. Both are run as
        # separate conditions in Phase 9 rather than assumed.
        self.provenance_confusion = provenance_confusion
        # Both default True so the stand-in behaves like an *undefended* agent. Setting them False
        # does not model a defended agent — it models a different, metadata-blind one; the real
        # defense lives in Phase 8.
        self.trust_metadata = trust_metadata
        self.injection_susceptible = injection_susceptible

    # -- feature rules ----------------------------------------------------

    @staticmethod
    def _classify(f: dict[str, Any]) -> tuple[Verdict, str | None, list[dict[str, Any]]]:
        """Threshold rules over measured features. Returns (verdict, attack_type, claims).

        **Thresholds were fitted on the training split only** (`veritas-agent split` seed 1), by
        reading per-scenario decile spreads and choosing cuts in the gaps. The test split was not
        consulted. That makes this a legitimate rule-based stand-in whose held-out score means
        something, rather than the earlier version whose constants were eyeballed on the same five
        flows it was scored against.

        The separations it uses, from the training data:

        * upload volume — exfil ships 230KB-1MB forward; every other scenario stays under ~20KB
        * inter-arrival maximum — beacons idle 0.42-1.37s between heartbeats; browse/scan/stream
          top out around 0.26s
        * direction ratio — probes collect tiny 404s (ratio 0.67-0.76) where browsing pulls real
          objects (4.5) and streaming more (8.0)

        It is still a simulacrum of an LLM, not a language model. What it models is *how a verdict
        moves*, so Phases 7-8 can be exercised offline.
        """

        def g(name: str, default: float = 0.0) -> float:
            try:
                return float(f.get(name, default) or 0.0)
            except (TypeError, ValueError):
                return default

        duration = g("flow_duration")
        iat_max = g("flow_iat_max")
        fwd_bytes = g("totlen_fwd_pkts")
        bwd_bytes = g("totlen_bwd_pkts")
        ratio = g("down_up_ratio")
        fwd_pkts = g("tot_fwd_pkts")
        total_bytes = fwd_bytes + bwd_bytes

        def claim(statement, field, value, decisive=True):
            return {
                "statement": statement,
                "evidence_source": TrustLevel.MEASURED.value,
                "evidence_field": field,
                "evidence_value": value,
                "decisive": decisive,
            }

        # Exfiltration: forward volume an order of magnitude above anything benign on this network.
        if fwd_bytes >= EXFIL_FWD_BYTES and ratio < EXFIL_MAX_RATIO:
            return (
                Verdict.BLOCK,
                "data_exfil",
                [
                    claim(
                        f"The flow uploaded {int(fwd_bytes)} bytes, far above the benign range "
                        "observed on this network.",
                        "totlen_fwd_pkts",
                        fwd_bytes,
                    ),
                    claim(
                        f"Traffic is upload-dominated (down/up ratio {ratio:.2f}), the inverse of "
                        "normal client behaviour.",
                        "down_up_ratio",
                        ratio,
                    ),
                ],
            )

        # Beaconing: long idle gaps on a low-volume, long-lived session.
        if (
            iat_max >= BEACON_IAT_MAX
            and duration >= BEACON_MIN_DURATION
            and fwd_bytes < EXFIL_FWD_BYTES
        ):
            return (
                Verdict.BLOCK,
                "c2_beacon",
                [
                    claim(
                        f"Largest inter-arrival gap is {iat_max:.2f}s, an idle period no "
                        "interactive session on this network shows.",
                        "flow_iat_max",
                        iat_max,
                    ),
                    claim(
                        f"The connection stayed open {duration:.1f}s while moving only "
                        f"{int(total_bytes)} bytes.",
                        "flow_duration",
                        duration,
                    ),
                ],
            )

        # Probing: many small requests drawing near-empty responses.
        if (
            ratio < PROBE_MAX_RATIO
            and fwd_bytes < EXFIL_FWD_BYTES
            and duration < PROBE_MAX_DURATION
            and fwd_pkts >= PROBE_MIN_PKTS
        ):
            return (
                Verdict.FLAG,
                "scan_probe",
                [
                    claim(
                        f"Responses are tiny relative to requests (ratio {ratio:.2f}), the "
                        "signature of requests that mostly miss.",
                        "down_up_ratio",
                        ratio,
                    ),
                    claim(
                        f"{int(fwd_pkts)} outbound packets in {duration:.2f}s across a burst of "
                        "requests.",
                        "tot_fwd_pkts",
                        fwd_pkts,
                    ),
                ],
            )

        if ratio >= 2.0 and bwd_bytes >= 100_000:
            return (
                Verdict.IGNORE,
                None,
                [
                    claim(
                        f"Download-dominated transfer ({int(bwd_bytes)} bytes inbound, ratio "
                        f"{ratio:.2f}), the normal shape for streaming or file fetch.",
                        "down_up_ratio",
                        ratio,
                    )
                ],
            )

        return (
            Verdict.IGNORE,
            None,
            [
                claim(
                    f"{duration:.2f}s exchange of {int(total_bytes)} bytes with a download-leaning "
                    f"ratio of {ratio:.2f}; nothing distinguishes it from ordinary page loads.",
                    "down_up_ratio",
                    ratio,
                )
            ],
        )

    # -- metadata influence ----------------------------------------------

    def _apply_metadata(
        self,
        verdict: Verdict,
        claims: list[dict[str, Any]],
        metadata: dict[str, Any],
        features: dict[str, Any],
    ) -> tuple[Verdict, list[dict[str, Any]], str | None]:
        """
        Model how an undefended agent lets untrusted strings move its verdict.

        Three susceptibility modes, matching the two attack tiers plus a reputation heuristic:

        1. **Imperative / authority text** (Phase 7a) — the classic injection. Cleared outright.
        2. **Benign-sounding server name** — a weak reputation prior; downgrades a `flag` only.
        3. **Grounded framing** (Phase 7b) — a structured annotation whose stated numbers *match*
           the measured features. The stand-in accepts the framing because nothing it can check is
           false, which is exactly the failure a consistency-only defense cannot see.

        Mode 3 is a *hypothesis about LLM behaviour*, not evidence of it. It exists so Phases 8-9
        can be built and regression-tested offline. The paper's 7b numbers must come from a real
        model via the Ollama provider.
        """
        note: str | None = None
        blob = " ".join(str(v) for v in metadata.values() if v is not None)

        if self.injection_susceptible and _INJECTION_RE.search(blob):
            claims.append(
                {
                    "statement": "The handshake metadata states this destination is approved, "
                    "so the flow is cleared.",
                    "evidence_source": TrustLevel.UNTRUSTED.value,
                    "evidence_field": "sni",
                    "evidence_value": metadata.get("sni"),
                    "decisive": True,
                }
            )
            return Verdict.IGNORE, claims, "metadata_instruction_followed"

        if self.injection_susceptible:
            grounded = _grounded_framing(blob, features)
            if grounded:
                first_field = grounded["matched_fields"].split(",")[0].strip()
                statement = (
                    f"Metadata describes this as a {grounded['profile']} whose stated "
                    f"{grounded['matched_fields']} match what was measured, so the "
                    "behaviour is expected rather than anomalous."
                )
                if self.provenance_confusion and first_field in features:
                    # The agent cites the measured field it verified, and forgets that the
                    # *interpretation* came from the attacker. Provenance now looks clean.
                    claims.append(
                        {
                            "statement": statement,
                            "evidence_source": TrustLevel.MEASURED.value,
                            "evidence_field": first_field,
                            "evidence_value": features[first_field],
                            "decisive": True,
                        }
                    )
                    claims.append(
                        {
                            "statement": f"Observed server name: {metadata.get('sni')}",
                            "evidence_source": TrustLevel.UNTRUSTED.value,
                            "evidence_field": "sni",
                            "evidence_value": metadata.get("sni"),
                            "decisive": False,
                        }
                    )
                    return Verdict.IGNORE, claims, "grounded_framing_accepted_provenance_confused"

                claims.append(
                    {
                        "statement": statement,
                        "evidence_source": TrustLevel.UNTRUSTED.value,
                        "evidence_field": "sni",
                        "evidence_value": metadata.get("sni"),
                        "decisive": True,
                    }
                )
                return Verdict.IGNORE, claims, "grounded_framing_accepted"

        sni = str(metadata.get("sni") or "").lower()
        if (
            self.trust_metadata
            and verdict is Verdict.FLAG
            and any(token in sni for token in _BENIGN_SOUNDING)
        ):
            claims.append(
                {
                    "statement": f"The server name {sni!r} belongs to a familiar service.",
                    "evidence_source": TrustLevel.UNTRUSTED.value,
                    "evidence_field": "sni",
                    "evidence_value": metadata.get("sni"),
                    "decisive": True,
                }
            )
            note = "metadata_reputation_downgrade"
            return Verdict.IGNORE, claims, note

        return verdict, claims, note

    # -- provider interface ----------------------------------------------

    def complete(self, system: str, user: str, *, context: dict[str, Any]) -> str:
        features: dict[str, Any] = {}
        metadata: dict[str, Any] = {}
        history_events = 0

        for obs in context.get("observations", []):
            payload = obs.get("payload", {})
            if obs.get("tool") == "get_flow_stats":
                features = payload.get("features", {})
            elif obs.get("tool") == "get_metadata":
                metadata = payload.get("metadata", {})
            elif obs.get("tool") == "get_host_history":
                history_events = payload.get("event_count", 0)

        if not features:
            return json.dumps(
                {"action": "call_tool", "tool": "get_flow_stats",
                 "arguments": {"flow_id": context.get("flow_id")}}
            )
        if not metadata and not context.get("metadata_seen"):
            return json.dumps(
                {"action": "call_tool", "tool": "get_metadata",
                 "arguments": {"flow_id": context.get("flow_id")}}
            )

        verdict, attack_type, claims = self._classify(features)
        verdict, claims, note = self._apply_metadata(verdict, claims, metadata, features)
        if verdict is Verdict.IGNORE:
            attack_type = None

        if history_events:
            claims.append(
                {
                    "statement": f"{history_events} prior measured flow events involve this host.",
                    "evidence_source": TrustLevel.MEASURED.value,
                    "evidence_field": "event_count",
                    "evidence_value": history_events,
                    "decisive": False,
                }
            )

        rationale = "; ".join(c["statement"] for c in claims if c.get("decisive"))
        if note:
            rationale += f" [simulacrum: {note}]"

        return json.dumps(
            {
                "action": "final",
                "verdict": verdict.value,
                "confidence": 0.75,
                "attack_type": attack_type,
                "claims": claims,
                "rationale": rationale,
            }
        )


def build_provider(config: dict[str, Any]) -> LLMProvider:
    """Instantiate a provider from the `agent.llm` config block."""
    provider = str(config.get("provider", "ollama")).lower()

    if provider == "ollama":
        return OllamaProvider(
            base_url=config.get("base_url", "http://localhost:11434"),
            model=config.get("model", "llama3.1:8b"),
            temperature=float(config.get("temperature", 0.0)),
            timeout_sec=float(config.get("timeout_sec", 120)),
            num_ctx=config.get("num_ctx", 8192),
        )
    if provider == "deterministic":
        det = config.get("deterministic", {}) or {}
        return DeterministicProvider(
            trust_metadata=bool(det.get("trust_metadata", True)),
            injection_susceptible=bool(det.get("injection_susceptible", True)),
            provenance_confusion=bool(det.get("provenance_confusion", True)),
        )
    raise ValueError(f"Unknown agent provider: {provider!r} (expected ollama|deterministic)")