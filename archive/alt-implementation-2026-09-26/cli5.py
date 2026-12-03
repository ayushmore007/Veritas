"""CLI for Phase 9 — run experiments, write the report, draw the figures."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from veritas.agent.config import load_agent_config
from veritas.agent.llm import build_provider
from veritas.eval.experiments import EXPERIMENTS, build_context, run_all, write_report
from veritas.testbed.config import project_root

DEFAULTS = {
    "features": "data/processed/features/flows_features.jsonl",
    "twin": "data/processed/twin/twin.db",
    "split": "data/processed/splits/split.json",
    "model": "data/processed/baselines/baseline.joblib",
    "out": "data/processed/eval",
}


def _context(args: argparse.Namespace):
    root = project_root()
    cfg = load_agent_config()
    if args.provider:
        cfg["llm"]["provider"] = args.provider
    if args.model_name:
        cfg["llm"]["model"] = args.model_name

    provider = build_provider(cfg["llm"])
    return build_context(
        features_path=Path(args.features or root / DEFAULTS["features"]),
        twin_db=Path(args.twin or root / DEFAULTS["twin"]),
        split_path=Path(args.split or root / DEFAULTS["split"]),
        model_path=Path(args.baseline or root / DEFAULTS["model"]),
        provider=provider,
        agent_kwargs={
            "prompt_profile": cfg["prompt"]["profile"],
            "metadata_channel": cfg["prompt"]["metadata_channel"],
            "max_steps": int(cfg["loop"]["max_steps"]),
            "seed_with_flow_stats": bool(cfg["loop"].get("seed_with_flow_stats", True)),
        },
        output_dir=Path(args.out or root / DEFAULTS["out"]),
    )


def _cmd_run(args: argparse.Namespace) -> int:
    ctx = _context(args)
    only = tuple(args.only.split(",")) if args.only else None
    if only:
        unknown = [name for name in only if name not in EXPERIMENTS]
        if unknown:
            print(f"Unknown experiment(s): {unknown}. Available: {sorted(EXPERIMENTS)}")
            return 2

    report = run_all(ctx, only=only)
    out = ctx.output_dir / "phase9_report.json"
    write_report(report, out)

    summary = {k: v for k, v in report.items() if not isinstance(v, dict)}
    print(json.dumps(summary, indent=2))
    for name in (only or tuple(EXPERIMENTS)):
        section = report.get(name, {})
        print(f"\n=== {name} ===")
        print(json.dumps(_condense(section), indent=2)[:2500])
    print(f"\nFull report: {out}")
    return 0


def _condense(section):
    """Trim the long per-attempt arrays so the terminal stays readable."""
    if not isinstance(section, dict):
        return section
    return {
        k: (
            f"<{len(v)} records>"
            if isinstance(v, list) and len(v) > 8
            else _condense(v)
            if isinstance(v, dict)
            else v
        )
        for k, v in section.items()
        if not k.startswith("_")
    }


def _cmd_figures(args: argparse.Namespace) -> int:
    from veritas.eval.figures import render_all

    root = project_root()
    report_path = Path(args.report or root / DEFAULTS["out"] / "phase9_report.json")
    if not report_path.is_file():
        print(f"No report at {report_path}. Run `veritas-eval run` first.")
        return 1
    report = json.loads(report_path.read_text(encoding="utf-8"))
    paths = render_all(report, Path(args.out or root / DEFAULTS["out"] / "figures"))
    print(json.dumps({"figures": [str(p) for p in paths]}, indent=2))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Veritas Phase 9 — evaluation and ablations")
    parser.add_argument("--features")
    parser.add_argument("--twin")
    parser.add_argument("--split")
    parser.add_argument("--baseline", help="Path to the trained ML baseline")
    parser.add_argument("--out")
    parser.add_argument("--provider", choices=["ollama", "deterministic"])
    parser.add_argument("--model-name", help="Override the LLM model id")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Run experiments and write the Phase 9 report")
    run.add_argument("--only", help=f"Comma-separated subset of {sorted(EXPERIMENTS)}")
    run.set_defaults(func=_cmd_run)

    figures = sub.add_parser("figures", help="Render figures from an existing report")
    figures.add_argument("--report")
    figures.set_defaults(func=_cmd_figures)

    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()