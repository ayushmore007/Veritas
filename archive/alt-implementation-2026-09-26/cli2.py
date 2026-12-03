"""CLI for Phase 2 capture and feature extraction."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from veritas.capture.config import resolve_project_path
from veritas.capture.pipeline import CapturePipeline
from veritas.capture.records import EnrichedFlowRegistry


def _cmd_process(args: argparse.Namespace) -> int:
    pipeline = CapturePipeline(Path(args.config) if args.config else None)
    if args.manifest is not None:
        result = pipeline.run_manifest(
            manifest_path=Path(args.manifest) if args.manifest != "auto" else None,
            labels_path=Path(args.labels) if args.labels else None,
            output_path=Path(args.output) if args.output else None,
            with_entropy=args.entropy,
        )
        print(json.dumps({k: v for k, v in result.items() if k != "per_run"}, indent=2))
        low = result["match_quality"]["low_confidence_pairs"]
        if low:
            print(f"\nWarning: {len(low)} low-confidence label/flow pairings across runs.")
        print(f"\nEnriched features written to: {result['features_file']}")
        print(f"Flows: {result['total_flows']} across {result['runs_processed']} runs")
        return 0
    if args.use_tshark_sni:
        pipeline.config["metadata"]["use_tshark_sni"] = True
    result = pipeline.run(
        pcap_path=Path(args.pcap) if args.pcap else None,
        labels_path=Path(args.labels) if args.labels else None,
        output_path=Path(args.output) if args.output else None,
    )
    print(json.dumps(result, indent=2))
    if result["matched_count"] == 0:
        print("\nWarning: no labels matched to flows. Check PCAP ports and label dedupe settings.")
        return 1
    low_conf = result.get("match_quality", {}).get("low_confidence_pairs", [])
    if low_conf:
        print(
            "\nWarning: low-confidence label/flow pairings — ground truth may be wrong for:\n"
            + "\n".join(
                f"  {p['scenario_id']} (port {p['dst_port']}): cost={p['cost']}, "
                f"label {p['label_duration_s']}s vs flow {p['flow_duration_s']}s"
                for p in low_conf
            )
        )
    print(f"\nEnriched features written to: {result['features_file']}")
    print("Next: Phase 3 digital twin ingests flows_features.jsonl (measured fields only).")
    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    path = Path(args.features)
    records = EnrichedFlowRegistry(path).load_all()
    by_class: dict[str, int] = {}
    untrusted_sni = 0
    for r in records:
        cls = r.ground_truth.get("traffic_class", "unknown")
        by_class[cls] = by_class.get(cls, 0) + 1
        if r.field_trust.get("sni") == "untrusted":
            untrusted_sni += 1
    print(
        json.dumps(
            {
                "total": len(records),
                "by_traffic_class": by_class,
                "records_with_untrusted_sni_tag": untrusted_sni,
                "cicflowmeter_keys_per_record": len(records[0].cicflowmeter) if records else 0,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    from veritas.capture.config import load_capture_config
    from veritas.capture.verify import (
        check_determinism,
        check_leakage,
        check_pairwise_scenario_overlap,
    )

    cfg = load_capture_config(Path(args.config) if args.config else None)
    features = Path(args.features) if args.features else resolve_project_path(
        cfg["output"]["features_dir"]
    ) / cfg["output"]["features_file"]

    report: dict = {"features_file": str(features)}

    if not args.skip_determinism:
        pcap = Path(args.pcap) if args.pcap else resolve_project_path(cfg["pcap"]["default_input"])
        ports = [int(p) for p in cfg["pcap"]["filter_ports"]]
        report["determinism"] = check_determinism(pcap, ports)

    report["leakage"] = check_leakage(features)
    report["scenario_separability"] = check_pairwise_scenario_overlap(features)

    print(json.dumps(report, indent=2))

    failed = False
    det = report.get("determinism")
    if det and not det["deterministic"]:
        print("\nFAIL: feature extraction is not reproducible on the same PCAP.")
        failed = True
    hard_leaks = [c for c in report["leakage"]["categorical_leaks"] if c["kind"] != "identity"]
    if hard_leaks:
        print(f"\nFAIL: non-identity perfect predictors: {[c['feature'] for c in hard_leaks]}")
        failed = True
    for note in report["leakage"]["notes"]:
        print(f"\nNOTE: {note}")
    return 1 if failed else 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Veritas Phase 2 — PCAP to CICFlowMeter features + trust tags",
    )
    parser.add_argument(
        "--config",
        default=str(resolve_project_path("config/capture.yaml")),
        help="Path to capture.yaml",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    proc = sub.add_parser("process", help="Extract features and join ground-truth labels")
    proc.add_argument("--pcap", help="Input PCAP/PCAPNG path")
    proc.add_argument(
        "--manifest",
        nargs="?",
        const="auto",
        help="Process every run in the run manifest (default data/raw/labels/runs.jsonl)",
    )
    proc.add_argument(
        "--entropy",
        action="store_true",
        help="Also compute Phase 8c packet-size / IAT entropy features (extra PCAP pass)",
    )
    proc.add_argument("--labels", help="Phase 1 flows.jsonl path")
    proc.add_argument("--output", help="Output flows_features.jsonl path")
    proc.add_argument(
        "--use-tshark-sni",
        action="store_true",
        help="Parse SNI via tshark (slower; default uses lab port map)",
    )
    proc.set_defaults(func=_cmd_process)

    summ = sub.add_parser("summary", help="Summarize enriched feature file")
    summ.add_argument(
        "--features",
        default=str(resolve_project_path("data/processed/features/flows_features.jsonl")),
    )
    summ.set_defaults(func=_cmd_summary)

    verify = sub.add_parser(
        "verify",
        help="Sensor checks: extraction determinism + label-leakage screen",
    )
    verify.add_argument("--pcap", help="PCAP to re-extract for the determinism check")
    verify.add_argument("--features", help="Path to flows_features.jsonl")
    verify.add_argument(
        "--skip-determinism",
        action="store_true",
        help="Skip re-extraction (faster; leakage screen only)",
    )
    verify.set_defaults(func=_cmd_verify)

    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()