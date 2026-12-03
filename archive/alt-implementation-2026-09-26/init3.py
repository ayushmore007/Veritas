"""Phase 8: sanitization (8a), provenance verifier (8b), entropy + ensemble (8c)."""

from veritas.defense.consistency import ConsistencyChecker, ConsistencyResult
from veritas.defense.ensemble import Ensemble, EnsembleDecision
from veritas.defense.entropy import ENTROPY_FEATURE_NAMES, extract_entropy_features
from veritas.defense.sanitizer import Sanitizer, detect_instruction_text, sanitize_field
from veritas.defense.verifier import (
    ClaimStatus,
    ProvenanceVerifier,
    VerificationResult,
    check_claim,
)

__all__ = [
    "ENTROPY_FEATURE_NAMES",
    "ClaimStatus",
    "ConsistencyChecker",
    "ConsistencyResult",
    "Ensemble",
    "EnsembleDecision",
    "ProvenanceVerifier",
    "Sanitizer",
    "VerificationResult",
    "check_claim",
    "detect_instruction_text",
    "extract_entropy_features",
    "sanitize_field",
]