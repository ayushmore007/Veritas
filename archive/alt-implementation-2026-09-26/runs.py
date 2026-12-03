"""Run manifest: which labels and which PCAP belong to which generation run.

Two jobs, both about not corrupting ground truth at scale.

**Matching stays small.** The Phase 2 label↔flow matcher solves an assignment problem per server
port. With one PCAP for a whole batch, port 4434 holds `c2_beacon` and `scan_probe` for *every*
run, and the assignment becomes both huge and ambiguous. One PCAP per run keeps it at the size it
was designed for — at most two candidates per port — so a mismatch is close to impossible rather
than merely unlikely.

**Runs are the split unit.** Flows from one run share a clock, a parameter draw and a capture. The
train/val/test split groups by `capture_id`, so a run has to be an identifiable, self-contained
unit or the held-out set leaks near-duplicates.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class RunRecord:
    run_index: int
    seed: int
    pcap: str | None
    flow_ids: list[str]
    scenarios: list[str]
    evasion: dict[str, Any] = field(default_factory=dict)
    started_at: str = ""
    ended_at: str = ""
    packets_estimate: int = 0

    def to_json(self) -> str:
        return json.dumps(asdict(self))


class RunManifest:
    """Append-only record of generation runs (`data/raw/labels/runs.jsonl`)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, record: RunRecord) -> RunRecord:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(record.to_json() + "\n")
        return record

    def load_all(self) -> list[RunRecord]:
        if not self.path.is_file():
            return []
        out: list[RunRecord] = []
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(RunRecord(**json.loads(line)))
        return out

    def with_pcaps(self) -> list[RunRecord]:
        return [r for r in self.load_all() if r.pcap and Path(r.pcap).is_file()]

    def summary(self) -> dict[str, Any]:
        records = self.load_all()
        by_variant: dict[str, int] = {}
        for r in records:
            variant = str(r.evasion.get("variant", "none"))
            by_variant[variant] = by_variant.get(variant, 0) + 1
        return {
            "runs": len(records),
            "runs_with_pcap": len(self.with_pcaps()),
            "flows": sum(len(r.flow_ids) for r in records),
            "by_evasion_variant": by_variant,
        }