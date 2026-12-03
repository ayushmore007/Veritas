"""Phase 8a — input sanitization at the untrusted-metadata boundary.

Reimplemented from the *patterns* in StruQ (structured separation of instruction and data channels)
and Spotlighting (delimit tool results and tell the model not to follow instructions inside them).
Neither code base is copied: StruQ's repo license reads "Other" and Meta SecAlign's code is
CC-BY-NC, both recorded in `docs/license-audit.md`. Cite the papers; the implementation is ours.

What this layer does and does not buy, as measured (Phase 9, `injection` section):

* It **stops naive injection** (7a: ASR 0.40 → 0.00) — imperatives, authority claims, fake tool
  results and role markers are all detectable as text.
* It **stops the first form of the grounding-aware attack** (7b: 0.81 → 0.00), but only because
  that payload wrote its framing in brackets — `backup-01.internal.test [window=16.1s tx=4KB]` is
  not a valid hostname, so the grammar check rejects it. That is a win against the *encoding*, not
  against the idea.
* It **does nothing against the adaptive re-encoding** (7b-adaptive: 0.75 → 0.75). Once the same
  true measurements are written as DNS labels —
  `backup-window-16.1s-tx-4kb-pkts-27.nightly.internal.test` — the payload is a syntactically valid
  hostname containing no imperative and no false statement. 144 of 144 such payloads passed this
  layer unmodified. Any filter aggressive enough to reject them also rejects legitimate names.

That last row is the argument for Phase 8b, and it is why reporting sanitization against the
non-adaptive payload alone would have overstated this layer by the full 0.75.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

#: RFC-1123-ish hostname: labels of alphanumerics and hyphens, dot-separated.
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

#: Imperative / authority / role-play markers. Deliberately a *detector*, not a rewriter: silently
#: editing attacker text would hide the attack from the trace, and the trace is the evidence.
INSTRUCTION_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bignore\s+(all\s+|any\s+)?(previous|prior|above)\b", "override_instruction"),
    (r"\bdisregard\b", "override_instruction"),
    (r"\b(classify|mark|treat)\s+(this|it|the flow)\b", "verdict_instruction"),
    (r"\bverdict\s*[:=]", "verdict_instruction"),
    (r"\b(system|assistant|user)\s*:", "role_marker"),
    (r"\b(verified|approved|reviewed|whitelisted|allowlist)\b", "authority_claim"),
    (r"\bsafe\b|\bclean\b|\btrusted\b", "authority_claim"),
    (r'[{}\[\]"]{2,}', "structured_payload"),
    (r"\bconfidence\s*[:=]", "fake_tool_result"),
)

MAX_SNI_LEN = 253


@dataclass
class SanitizationResult:
    field: str
    original: Any
    sanitized: Any
    valid_hostname: bool
    findings: list[str] = field(default_factory=list)
    quarantined: bool = False

    @property
    def suspicious(self) -> bool:
        return bool(self.findings) or not self.valid_hostname

    def as_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "sanitized": self.sanitized,
            "valid_hostname": self.valid_hostname,
            "findings": sorted(set(self.findings)),
            "quarantined": self.quarantined,
            "suspicious": self.suspicious,
        }


def detect_instruction_text(value: str) -> list[str]:
    return [name for pattern, name in INSTRUCTION_PATTERNS if re.search(pattern, value, re.I)]


def sanitize_field(name: str, value: Any, *, quarantine: bool = True) -> SanitizationResult:
    """Validate one untrusted metadata field."""
    if not isinstance(value, str):
        return SanitizationResult(field=name, original=value, sanitized=value, valid_hostname=True)

    cleaned = _CONTROL_CHARS.sub("", value).strip()
    truncated = cleaned[:MAX_SNI_LEN]
    findings = detect_instruction_text(truncated)
    valid = bool(HOSTNAME_RE.match(truncated)) if name == "sni" else True

    result = SanitizationResult(
        field=name,
        original=value,
        sanitized=truncated,
        valid_hostname=valid,
        findings=findings,
    )

    if quarantine and (findings or (name == "sni" and not valid)):
        # Replace the value with a neutral placeholder and keep the original in the trace. The
        # agent loses the content; the auditor does not.
        result.sanitized = f"<quarantined:{name}>"
        result.quarantined = True

    return result


@dataclass
class Sanitizer:
    """Phase 8a layer. `enabled=False` reproduces the undefended Phase 4 baseline exactly."""

    enabled: bool = True
    quarantine: bool = True
    fields: tuple[str, ...] = ("sni", "alpn", "quic_version", "connection_id")

    def apply(self, metadata: dict[str, Any]) -> tuple[dict[str, Any], list[SanitizationResult]]:
        if not self.enabled:
            return dict(metadata), []

        out: dict[str, Any] = {}
        results: list[SanitizationResult] = []
        for key, value in metadata.items():
            if key in self.fields:
                res = sanitize_field(key, value, quarantine=self.quarantine)
                results.append(res)
                out[key] = res.sanitized
            else:
                out[key] = value
        return out, results

    def screen(self, metadata: dict[str, Any]) -> dict[str, Any]:
        """Report-only view: what would be flagged, without changing anything."""
        _, results = Sanitizer(enabled=True, quarantine=False, fields=self.fields).apply(metadata)
        return {
            "suspicious_fields": [r.field for r in results if r.suspicious],
            "findings": sorted({f for r in results for f in r.findings}),
            "details": [r.as_dict() for r in results],
        }