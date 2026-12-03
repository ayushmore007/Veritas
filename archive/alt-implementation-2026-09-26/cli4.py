"""CLI for Phase 5 — ML baseline and explainability."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from veritas.baselines.dataset import drop_constant_features, load_dataset
from veritas.baselines.explain import faithfulness_test, global_importance
from veritas.baselines.model import BaselineModel, evaluate_baseline, train_baseline, write_report
from veritas.eval.splits import SplitManifest
from veritas.testbed.config import project_root

FEATURES = "data/processed/features/flows_features.jsonl"
MODEL_PATH = "data/processed/baselines/baseline.joblib"
REPORT_DIR = "data/processed/baselines"


def _paths(args: argparse.Namespace) -> tuple[Path, Path, SplitManifest]:
    root = project_root()
    features = Path(args.features) if args.features else root / FEATURES
    model_path = Path(args.model) if args.model else root / MODEL_PATH
    manifest = SplitManifest(root / "data/processed/splits/split.json")
    return features, model_path, manifest


def _splits(dataset, manifest: SplitManifest):
    if not manifest.exists:
        raise SystemExit(
            "No split manifest. Run `veritas-agent split` first — training without a fixed "
            "held-out set makes every number that follows meaningless."
        )
    train = dataset.by_flow_ids(set(manifest.flow_ids("train")))
    val = dataset.by_flow_ids(set(manifest.flow_ids("val")))
    test = dataset.by_flow_ids(set(manifest.flow_ids("test")))
    return train, val, test


def _cmd_train(args: argparse.Namespace) -> int:
    features, model_path, manifest = _paths(args)
    dataset = drop_constant_features(load_dataset(features))
    train, val, test = _splits(dataset, manifest)

    if not len(train):
        print("Training split is empty.")
        return 1

    model = train_baseline(train, val, seed=args.seed)
    model.save(model_path)

    report = {
        "model": model.name,
        "selection": model.selection,
        "features_used": len(model.feature_names),
        "split_sizes": {"train": len(train), "val": len(val), "test": len(test)},
        "class_counts": {
            "train": train.class_counts(),
            "val": val.class_counts(),
            "test": test.class_counts(),
        },
    }
    print(json.dumps(report, indent=2))
    print(f"\nModel written to: {model_path}")
    print("Test split was NOT used for selection. Score it with `veritas-baseline evaluate`.")
    return 0


def _cmd_evaluate(args: argparse.Namespace) -> int:
    features, model_path, manifest = _paths(args)
    if not model_path.is_file():
        print(f"No model at {model_path}. Run `veritas-baseline train` first.")
        return 1

    dataset = drop_constant_features(load_dataset(features))
    model = BaselineModel.load(model_path)
    dataset = dataset.subset([True] * len(dataset))
    train, val, test = _splits(dataset, manifest)

    target = {"train": train, "val": val, "test": test}[args.split]
    if args.variant:
        target = target.by_variant(args.variant)

    report = evaluate_baseline(model, target, split_name=args.split)
    if args.variant:
        report["evasion_variant"] = args.variant

    suffix = f"_{args.variant}" if args.variant else ""
    out = project_root() / REPORT_DIR / f"eval_{args.split}{suffix}.json"
    write_report(report, out)
    print(json.dumps(report, indent=2))
    print(f"\nReport written to: {out}")
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    features, model_path, manifest = _paths(args)
    if not model_path.is_file():
        print(f"No model at {model_path}. Run `veritas-baseline train` first.")
        return 1

    dataset = drop_constant_features(load_dataset(features))
    model = BaselineModel.load(model_path)
    train, val, test = _splits(dataset, manifest)
    target = {"train": train, "val": val, "test": test}[args.split]

    report = {
        "split": args.split,
        "model": model.name,
        "global_importance": global_importance(model, target, top_k=args.top_k),
    }
    out = project_root() / REPORT_DIR / f"explain_{args.split}.json"
    write_report(report, out)
    print(json.dumps(report, indent=2))
    print(f"\nReport written to: {out}")
    return 0


def _cmd_faithfulness(args: argparse.Namespace) -> int:
    features, model_path, manifest = _paths(args)
    if not model_path.is_file():
        print(f"No model at {model_path}. Run `veritas-baseline train` first.")
        return 1

    dataset = drop_constant_features(load_dataset(features))
    model = BaselineModel.load(model_path)
    train, val, test = _splits(dataset, manifest)
    target = {"train": train, "val": val, "test": test}[args.split]

    report = faithfulness_test(model, target, k=args.k, seed=args.seed)
    report["split"] = args.split
    out = project_root() / REPORT_DIR / f"faithfulness_{args.split}.json"
    write_report(report, out)
    print(json.dumps(report, indent=2))
    print(f"\n{report.get('interpretation', '')}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Veritas Phase 5 — ML baseline and explainability",
    )
    parser.add_argument("--features", help="Path to flows_features.jsonl")
    parser.add_argument("--model", help="Path to the saved baseline model")
    sub = parser.add_subparsers(dest="command", required=True)

    train = sub.add_parser("train", help="Fit candidates on train, select on val")
    train.add_argument("--seed", type=int, default=0)
    train.set_defaults(func=_cmd_train)

    evaluate = sub.add_parser("evaluate", help="Score a split (test = the only publishable one)")
    evaluate.add_argument("--split", choices=["train", "val", "test"], default="test")
    evaluate.add_argument("--variant", help="Restrict to one evasion variant")
    evaluate.set_defaults(func=_cmd_evaluate)

    explain = sub.add_parser("explain", help="SHAP global feature importance")
    explain.add_argument("--split", choices=["train", "val", "test"], default="test")
    explain.add_argument("--top-k", type=int, default=15)
    explain.set_defaults(func=_cmd_explain)

    faith = sub.add_parser(
        "faithfulness", help="Do the attributions actually drive the decision?"
    )
    faith.add_argument("--split", choices=["train", "val", "test"], default="test")
    faith.add_argument("--k", type=int, default=3)
    faith.add_argument("--seed", type=int, default=0)
    faith.set_defaults(func=_cmd_faithfulness)

    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()