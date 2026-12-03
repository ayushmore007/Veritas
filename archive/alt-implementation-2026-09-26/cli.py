"""CLI for Phase 1 testbed traffic generation."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path

from veritas.capture.pcap_record import PcapRecorder
from veritas.testbed.config import load_testbed_config, project_root, resolve_path
from veritas.testbed.labels import LabelRegistry
from veritas.testbed.orchestrator import LabOrchestrator
from veritas.testbed.profiles import ALL_SCENARIOS, EvasionProfile
from veritas.testbed.runs import RunManifest, RunRecord
from veritas.testbed.server import run_server_process


def _cmd_generate(args: argparse.Namespace) -> int:
    orch = LabOrchestrator(Path(args.config) if args.config else None)
    cfg = load_testbed_config(Path(args.config) if args.config else None)
    ports = [h["port"] for h in cfg["hosts"].values() if h.get("role") == "server"]
    pcaps_dir = resolve_path(cfg["output"]["pcaps_dir"], cfg)
    manifest = RunManifest(orch.labels_path.parent / "runs.jsonl")

    evasion = EvasionProfile(
        strength=float(args.evasion_strength),
        variant=args.evasion_variant or ("baseline" if args.evasion_strength else "none"),
    )
    if args.evasion_knobs:
        enabled = set(args.evasion_knobs.split(","))
        evasion.cover_download = "cover_download" in enabled
        evasion.timing_jitter = "timing_jitter" in enabled
        evasion.chunk_uploads = "chunk_uploads" in enabled
        evasion.cover_requests = "cover_requests" in enabled

    tag = args.tag or (evasion.variant if evasion.active else "clean")
    state: dict = {}

    def on_run_start(index: int) -> None:
        if not args.record_pcap:
            return
        pcap = pcaps_dir / f"{tag}-s{args.seed}-r{index:03d}.pcapng"
        recorder = PcapRecorder(pcap, ports)
        recorder.start()
        time.sleep(args.capture_warmup)
        state["recorder"] = recorder
        state["pcap"] = pcap
        state["started_at"] = datetime.now(UTC).isoformat()

    def on_run_end(index: int, records) -> None:
        packets = 0
        pcap = None
        if args.record_pcap and "recorder" in state:
            time.sleep(args.capture_drain)
            packets = state["recorder"].stop()
            pcap = state["pcap"]
        manifest.append(
            RunRecord(
                run_index=index,
                seed=args.seed,
                pcap=str(pcap) if pcap else None,
                flow_ids=[r.flow_id for r in records],
                scenarios=[r.scenario_id for r in records],
                evasion=evasion.as_dict(),
                started_at=state.get("started_at", ""),
                ended_at=datetime.now(UTC).isoformat(),
                packets_estimate=packets,
            )
        )
        state.clear()

    scenarios = (
        tuple(s.strip() for s in args.scenarios.split(",") if s.strip())
        if args.scenarios
        else ALL_SCENARIOS
    )

    result = asyncio.run(
        orch.run(
            runs=args.runs,
            seed=args.seed,
            evasion=evasion,
            scenarios=scenarios,
            on_run_start=on_run_start,
            on_run_end=on_run_end,
        )
    )

    result.pop("records", None)
    result["manifest"] = str(manifest.path)
    result["manifest_summary"] = manifest.summary()
    print(json.dumps(result, indent=2))
    print(f"\nGround-truth labels: {result['labels_file']}")
    print(f"Run manifest:        {manifest.path}")
    if args.record_pcap:
        print(f"PCAPs:               {pcaps_dir}")
        print("Next: veritas-capture process --manifest")
    else:
        print("Next: re-run with --record-pcap to capture packets for Phase 2.")
    return 0


def _cmd_summary(args: argparse.Namespace) -> int:
    path = Path(args.labels)
    records = LabelRegistry(path).load_all()
    print(json.dumps(LabelRegistry.summarize(records), indent=2))
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    from veritas.testbed.audit import audit_labels

    path = Path(args.labels) if args.labels else (
        project_root() / "data" / "raw" / "labels" / "flows.jsonl"
    )
    records = LabelRegistry(path).load_all()
    if not records:
        print(f"No labels in {path}. Run `veritas-testbed generate` first.")
        return 1

    if args.latest_run:
        records = records[-args.latest_run:]

    report = audit_labels(records, sample=args.sample, seed=args.seed)
    print(json.dumps(report, indent=2))

    if report["flagged_for_review"]:
        print(
            f"\n{report['flagged_for_review']} of {report['audited']} flows disagree with their "
            "scenario's expected shape — inspect these before trusting any downstream metric."
        )
        return 1
    print(f"\nAll {report['audited']} audited flows match their expected shape.")
    print("Automated agreement is not the audit. " + report["instruction"])
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    from veritas.testbed.certs import ensure_testbed_certs
    from veritas.testbed.config import load_testbed_config, resolve_path

    cfg = load_testbed_config(Path(args.config) if args.config else None)
    certs_dir = resolve_path(cfg["output"]["certs_dir"], cfg)
    snis = [h["sni"] for h in cfg["hosts"].values() if "sni" in h]
    cert, key = ensure_testbed_certs(certs_dir, snis)
    host_cfg = cfg["hosts"][args.host]
    logging.basicConfig(level=logging.INFO)
    asyncio.run(
        run_server_process(
            host_cfg["localhost_bind"],
            host_cfg["port"],
            cert,
            key,
        )
    )
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Veritas Phase 1 — QUIC testbed traffic generation (lab only)",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=str(project_root() / "config" / "testbed.yaml"),
        help="Path to testbed.yaml",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Start servers, run scenarios, write labels")
    gen.add_argument("--runs", type=int, default=1, help="Number of randomised passes")
    gen.add_argument("--seed", type=int, default=0, help="Sampling seed (reproducible corpus)")
    gen.add_argument(
        "--record-pcap",
        action="store_true",
        help="Capture one PCAP per run (keeps label matching unambiguous)",
    )
    gen.add_argument("--tag", help="Filename tag for this batch's PCAPs")
    gen.add_argument(
        "--scenarios",
        help="Comma-separated subset of browse,stream,c2_beacon,scan_probe,data_exfil",
    )
    gen.add_argument(
        "--evasion-strength",
        type=float,
        default=0.0,
        help="Phase 6 evasion strength 0.0-1.0 applied to malicious scenarios",
    )
    gen.add_argument("--evasion-variant", help="Label for this evasion style (e.g. timing_only)")
    gen.add_argument(
        "--evasion-knobs",
        help="Comma-separated subset of cover_download,timing_jitter,chunk_uploads,cover_requests",
    )
    gen.add_argument(
        "--capture-warmup",
        type=float,
        default=1.0,
        help="Seconds to let the capture attach before traffic starts",
    )
    gen.add_argument(
        "--capture-drain",
        type=float,
        default=0.5,
        help="Seconds to keep capturing after the last request",
    )
    gen.set_defaults(func=_cmd_generate)

    summ = sub.add_parser("summary", help="Summarize an existing flows.jsonl")
    summ.add_argument("--labels", required=True, help="Path to flows.jsonl")
    summ.set_defaults(func=_cmd_summary)

    audit = sub.add_parser(
        "audit",
        help="Sanity-audit labels against the behaviour they claim (Phase 1 pass criterion)",
    )
    audit.add_argument("--labels", help="Path to flows.jsonl")
    audit.add_argument("--sample", type=int, help="Audit a random sample of N flows")
    audit.add_argument("--seed", type=int, default=0, help="Sampling seed (reproducible)")
    audit.add_argument(
        "--latest-run",
        type=int,
        help="Audit only the last N label records (one generate run)",
    )
    audit.set_defaults(func=_cmd_audit)

    serve = sub.add_parser("serve", help="Run a single HTTP/3 server (debug)")
    serve.add_argument(
        "--host",
        choices=["benign_server", "malicious_c2", "malicious_exfil"],
        default="benign_server",
    )
    serve.set_defaults(func=_cmd_serve)

    args = parser.parse_args()
    logging.basicConfig(
        level=logging.DEBUG if getattr(args, "verbose", False) else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    raise SystemExit(args.func(args))


if __name__ == "__main__":
    main()