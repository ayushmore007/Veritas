#!/usr/bin/env python
"""Regenerate every headline result from scratch.

The reproducibility test for this project is whether someone who clones the repo can run one
command and get the numbers in the paper. This is that command.

    python scripts/reproduce.py --quick      # ~10 min, small corpus, pipeline smoke test
    python scripts/reproduce.py              # full corpus, the paper configuration
    python scripts/reproduce.py --provider ollama   # real model (needs `ollama serve`)

Stages, in dependency order:

    1  generate clean traffic            (Phase 1)
    2  generate evaded traffic           (Phase 6 — real reshaped sessions, not edited features)
    3  capture → CICFlowMeter + entropy  (Phase 2 + 8c)
    4  audit labels, screen for leakage  (Phase 1/2 pass criteria)
    5  ingest the twin, fix the split    (Phase 3, Phase 9 discipline)
    6  train + evaluate the ML baseline  (Phase 5)
    7  run the experiment suite          (Phase 9)
    8  render figures                    (Phase 10)

Every stage shells out to the same CLI a human would use, so there is no private code path that
only the reproduce script exercises.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cmd: list[str], *, allow_fail: bool = False) -> int:
    print(f"\n$ {' '.join(cmd)}", flush=True)
    started = time.time()
    proc = subprocess.run(cmd, cwd=ROOT)
    elapsed = time.time() - started
    print(f"[{elapsed:.1f}s] exit={proc.returncode}", flush=True)
    if proc.returncode != 0 and not allow_fail:
        raise SystemExit(f"Stage failed: {' '.join(cmd)}")
    return proc.returncode


def bin_path(name: str) -> str:
    """Prefer the venv console script, fall back to `python -m`."""
    for candidate in (ROOT / ".venv" / "bin" / name, ROOT / ".venv" / "Scripts" / f"{name}.exe"):
        if candidate.exists():
            return str(candidate)
    return name


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproduce all Veritas results")
    parser.add_argument("--quick", action="store_true", help="Small corpus for a smoke test")
    parser.add_argument("--provider", choices=["deterministic", "ollama"], default="deterministic")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument(
        "--skip-generate",
        action="store_true",
        help="Reuse the existing corpus instead of regenerating traffic",
    )
    args = parser.parse_args()

    testbed = bin_path("veritas-testbed")
    capture = bin_path("veritas-capture")
    twin = bin_path("veritas-twin")
    agent = bin_path("veritas-agent")
    baseline = bin_path("veritas-baseline")
    evaluate = bin_path("veritas-eval")

    clean_runs = 8 if args.quick else 60
    evaded_runs = 3 if args.quick else 12
    heldout_runs = 2 if args.quick else 8
    strengths = ("0.5", "1.0") if args.quick else ("0.25", "0.5", "0.75", "1.0")

    if not args.skip_generate:
        for path in (
            ROOT / "data/raw/labels/flows.jsonl",
            ROOT / "data/raw/labels/runs.jsonl",
        ):
            path.unlink(missing_ok=True)

        print("\n### Stage 1 — clean traffic")
        run([testbed, "generate", "--runs", str(clean_runs), "--seed", str(args.seed),
             "--record-pcap", "--tag", "clean"])

        print("\n### Stage 2 — evaded traffic (Phase 6)")
        for i, strength in enumerate(strengths):
            run([testbed, "generate", "--runs", str(evaded_runs),
                 "--seed", str(200 + i), "--record-pcap",
                 "--tag", f"ev{strength.replace('.', '')}",
                 "--evasion-strength", strength,
                 "--evasion-variant", f"baseline_{strength}",
                 "--scenarios", "c2_beacon,scan_probe,data_exfil"])

        held_out = [
            ("timing_only", "timing_jitter", "1.0"),
            ("volume_only", "cover_download", "1.0"),
            ("chunk_only", "chunk_uploads", "1.0"),
            ("cover_only", "cover_requests", "0.85"),
        ]
        for i, (variant, knobs, strength) in enumerate(held_out):
            run([testbed, "generate", "--runs", str(heldout_runs),
                 "--seed", str(500 + i), "--record-pcap",
                 "--tag", variant.replace("_", ""),
                 "--evasion-strength", strength,
                 "--evasion-variant", variant,
                 "--evasion-knobs", knobs,
                 "--scenarios", "c2_beacon,scan_probe,data_exfil"])

    print("\n### Stage 3 — capture and features")
    run([capture, "process", "--manifest", "--entropy"])

    print("\n### Stage 4 — ground-truth checks")
    run([testbed, "audit"], allow_fail=True)
    run([capture, "verify", "--skip-determinism"], allow_fail=True)

    print("\n### Stage 5 — twin and split")
    run([twin, "ingest"])
    run([agent, "split", "--force", "--seed", str(args.seed)])

    print("\n### Stage 6 — ML baseline")
    run([baseline, "train"])
    run([baseline, "evaluate", "--split", "test"])
    run([baseline, "faithfulness", "--split", "test"], allow_fail=True)

    print("\n### Stage 7 — experiment suite")
    run([evaluate, "--provider", args.provider, "run"])

    print("\n### Stage 8 — figures")
    run([evaluate, "figures"], allow_fail=True)

    print("\nAll stages complete.")
    print("Report:  data/processed/eval/phase9_report.json")
    print("Figures: data/processed/eval/figures/")
    if args.provider == "deterministic":
        print(
            "\nNOTE: agent-side numbers came from the offline stand-in. Re-run with "
            "--provider ollama for results that measure a language model."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())