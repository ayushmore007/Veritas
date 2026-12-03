"""Tamper-evident audit ledger: a SHA-256 hash chain whose blocks are Ed25519-signed.

The hash chain detects an edit to any block's fields (the block's hash no longer matches) and a
re-ordering or deletion (the next block's `prev_hash` no longer matches). Re-hashing the whole chain
after an edit would defeat the chain alone; the signature stops that, because forging it needs the
private key, which never leaves `data/processed/twin/ledger_signing_key.pem` on the server.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from veritas.testbed.config import project_root

logger = logging.getLogger("veritas.api.ledger")

GENESIS_TIMESTAMP = "2026-09-01T00:00:00Z"
_FIELDS = ("prev_hash", "block_index", "timestamp", "target", "security_score", "posture_verdict",
           "tripwire_triggered")


def default_dir() -> Path:
    return project_root() / "data" / "processed" / "twin"


def _block_hash(block: dict[str, Any]) -> str:
    raw = "|".join(str(block[f]) for f in _FIELDS)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class ForensicLedger:
    def __init__(self, directory: Path | None = None) -> None:
        directory = directory or default_dir()
        self.path = directory / "forensic_ledger.json"
        self.key_path = directory / "ledger_signing_key.pem"
        self._lock = threading.Lock()
        self._key: Ed25519PrivateKey | None = None

    # -- keys ---------------------------------------------------------------------------------

    def _private_key(self) -> Ed25519PrivateKey:
        if self._key is None:
            if self.key_path.is_file():
                key = serialization.load_pem_private_key(self.key_path.read_bytes(), password=None)
                assert isinstance(key, Ed25519PrivateKey)
                self._key = key
            else:
                self._key = Ed25519PrivateKey.generate()
                self.key_path.parent.mkdir(parents=True, exist_ok=True)
                self.key_path.write_bytes(
                    self._key.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                )
        return self._key

    def public_key_hex(self) -> str:
        return self._private_key().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    def _seal(self, block: dict[str, Any]) -> dict[str, Any]:
        block["block_hash"] = _block_hash(block)
        block["signature"] = self._private_key().sign(bytes.fromhex(block["block_hash"])).hex()
        return block

    # -- storage ------------------------------------------------------------------------------

    def _load_unlocked(self) -> list[dict[str, Any]]:
        if self.path.is_file():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(data, list) and data:
                    return data
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Could not read %s: %s", self.path, exc)
        genesis = self._seal({
            "block_index": 0,
            "timestamp": GENESIS_TIMESTAMP,
            "target": "genesis.veritas.internal",
            "security_score": 100,
            "posture_verdict": "GENESIS",
            "tripwire_triggered": False,
            "prev_hash": "0" * 64,
        })
        self._save_unlocked([genesis])
        return [genesis]

    def _save_unlocked(self, ledger: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(ledger, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def load(self) -> list[dict[str, Any]]:
        with self._lock:
            return self._load_unlocked()

    def save(self, ledger: list[dict[str, Any]]) -> None:
        with self._lock:
            self._save_unlocked(ledger)

    # -- operations ---------------------------------------------------------------------------

    def record(self, report: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            ledger = self._load_unlocked()
            block = self._seal({
                "block_index": len(ledger),
                "timestamp": report.get("scan_timestamp") or datetime.now(UTC).isoformat(),
                "target": report.get("hostname", "unknown"),
                "security_score": int(report.get("security_score", 0) or 0),
                "posture_verdict": str(report.get("posture_verdict", "UNKNOWN")),
                "tripwire_triggered": bool((report.get("tripwire_event") or {}).get("triggered", False)),
                "prev_hash": ledger[-1]["block_hash"],
            })
            ledger.append(block)
            self._save_unlocked(ledger)
            return block

    def verify(self) -> dict[str, Any]:
        ledger = self.load()
        public: Ed25519PublicKey = self._private_key().public_key()
        for i, block in enumerate(ledger):
            if i and block.get("prev_hash") != ledger[i - 1].get("block_hash"):
                return {"valid": False, "broken_block": i,
                        "error": f"Hash chain broken at block {i}: prev_hash mismatch"}
            try:
                expected = _block_hash(block)
            except KeyError as exc:
                return {"valid": False, "broken_block": i, "error": f"Block {i} is missing field {exc}"}
            if block.get("block_hash") != expected:
                return {"valid": False, "broken_block": i,
                        "error": f"Tampering detected at block {i}: block_hash content mismatch"}
            try:
                public.verify(bytes.fromhex(block.get("signature", "")), bytes.fromhex(expected))
            except (InvalidSignature, ValueError):
                return {"valid": False, "broken_block": i,
                        "error": f"Tampering detected at block {i}: Ed25519 signature invalid"}
        return {
            "valid": True,
            "blocks_verified": len(ledger),
            "head_block_index": ledger[-1]["block_index"],
            "head_hash": ledger[-1]["block_hash"],
            "genesis_hash": ledger[0]["block_hash"],
            "public_key": self.public_key_hex(),
        }
