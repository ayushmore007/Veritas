"""Phase 2 end-to-end capture pipeline."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from veritas.capture.cicflowmeter_extract import extract_flows_from_pcap, filter_testbed_flows
from veritas.capture.config import load_capture_config, resolve_project_path
from veritas.capture.join_labels import (
    dedupe_labels,
    label_to_ground_truth,
    match_labels_to_flows_scored,
    summarize_match_quality,
)
from veritas.capture.metadata import (
    build_port_sni_map,
    extract_sni_via_tshark,
    metadata_for_flow,
    tshark_available,
)
from veritas.capture.records import EnrichedFlowRecord, EnrichedFlowRegistry
from veritas.capture.trust import load_trust_config, tag_field_trust
from veritas.defense.entropy import extract_entropy_features
from veritas.defense.entropy import lookup as entropy_lookup
from veritas.testbed.labels import LabelRegistry


class CapturePipeline:
    def __init__(self, config_path: Path | None = None) -> None:
        self.config = load_capture_config(config_path)
        self.trust_cfg = load_trust_config(
            resolve_project_path(self.config["trust"]["config"])
        )

    def run(
        self,
        *,
        pcap_path: Path | None = None,
        labels_path: Path | None = None,
        output_path: Path | None = None,
    ) -> dict:
        pcap = pcap_path or resolve_project_path(self.config["pcap"]["default_input"])
        labels_file = labels_path or resolve_project_path(self.config["labels"]["default_input"])
        out_file = output_path or resolve_project_path(
            self.config["output"]["features_dir"]
        ) / self.config["output"]["features_file"]

        if not pcap.is_file():
            raise FileNotFoundError(f"PCAP not found: {pcap}. Capture during `veritas-testbed generate` first.")

        capture_id = str(uuid.uuid4())
        ports = [int(p) for p in self.config["pcap"]["filter_ports"]]
        port_sni_map = build_port_sni_map(self.config["port_sni_map"])

        # 1) CICFlowMeter feature extraction
        raw_flows = extract_flows_from_pcap(pcap, testbed_ports=ports)
        flows = filter_testbed_flows(raw_flows, ports)

        # Optional CSV export for inspection / baseline tooling
        csv_dir = resolve_project_path(self.config["output"]["cicflowmeter_csv_dir"])
        csv_dir.mkdir(parents=True, exist_ok=True)
        csv_path = csv_dir / f"{pcap.stem}_cicflowmeter.csv"
        if flows:
            pd.DataFrame(flows).to_csv(csv_path, index=False)

        # 2) Metadata (tshark optional; lab port map is always untrusted fallback)
        tshark_sni: dict[int, str] = {}
        meta_cfg = self.config["metadata"]
        use_tshark = bool(meta_cfg.get("use_tshark_sni", False))
        if use_tshark and tshark_available():
            tshark_sni = extract_sni_via_tshark(
                pcap,
                meta_cfg["tshark_display_filter"],
                timeout_sec=int(meta_cfg.get("tshark_timeout_sec", 20)),
            )

        # 3) Join with Phase 1 ground-truth labels
        all_labels = LabelRegistry(labels_file).load_all()
        label_cfg = self.config["labels"]
        labels = dedupe_labels(
            all_labels,
            label_cfg["dedupe_strategy"],
            use_latest_run=bool(label_cfg.get("use_latest_run", False)),
            latest_run_count=int(label_cfg.get("latest_run_count", 5)),
        )
        scored_pairs = match_labels_to_flows_scored(labels, flows)
        pairs = [(label, row) for label, row, _ in scored_pairs]
        match_quality = summarize_match_quality(scored_pairs)

        # 4) Build enriched records with trust tags
        records: list[EnrichedFlowRecord] = []
        for label, row in pairs:
            sp = int(row["src_port"])
            dp = int(row["dst_port"])
            meta = metadata_for_flow(
                src_port=sp,
                dst_port=dp,
                port_sni_map=port_sni_map,
                tshark_sni_by_port=tshark_sni,
                default_alpn=self.config["metadata"]["default_alpn"],
            )
            metadata = {
                "sni": meta.sni,
                "alpn": meta.alpn,
                "quic_version": meta.quic_version,
                "connection_id": meta.connection_id,
                "metadata_source": meta.source,
            }
            trust = tag_field_trust(row, metadata, self.trust_cfg)
            records.append(
                EnrichedFlowRecord(
                    flow_id=label.flow_id,
                    capture_id=capture_id,
                    pcap_source=str(pcap),
                    cicflowmeter=row,
                    metadata=metadata,
                    field_trust=trust,
                    ground_truth=label_to_ground_truth(label),
                    src_ip=str(row["src_ip"]),
                    dst_ip=str(row["dst_ip"]),
                    src_port=sp,
                    dst_port=dp,
                    protocol=int(row.get("protocol", 17)),
                )
            )

        EnrichedFlowRegistry(out_file).write_all(records)

        unmatched_labels = len(labels) - len(pairs)
        unmatched_flows = len(flows) - len(pairs)

        return {
            "capture_id": capture_id,
            "processed_at": datetime.now(UTC).isoformat(),
            "pcap": str(pcap),
            "labels_file": str(labels_file),
            "features_file": str(out_file),
            "cicflowmeter_csv": str(csv_path) if flows else None,
            "tshark_available": tshark_available(),
            "tshark_sni_ports": list(tshark_sni.keys()),
            "raw_flow_count": len(raw_flows),
            "testbed_flow_count": len(flows),
            "matched_count": len(records),
            "unmatched_labels": unmatched_labels,
            "unmatched_flows": unmatched_flows,
            "match_quality": match_quality,
            "trust_summary": {
                "trusted_fields": sum(
                    1 for r in records for t in r.field_trust.values() if t == "trusted"
                ),
                "untrusted_fields": sum(
                    1 for r in records for t in r.field_trust.values() if t == "untrusted"
                ),
            },
        }

    def run_manifest(
        self,
        *,
        manifest_path: Path | None = None,
        labels_path: Path | None = None,
        output_path: Path | None = None,
        with_entropy: bool = False,
    ) -> dict:
        """
        Process every recorded run in the manifest into one enriched feature file.

        Each run is matched independently against only its own labels. That keeps the assignment
        problem at two-candidates-per-port regardless of how large the corpus grows, which is the
        whole reason runs get their own PCAP.
        """
        from veritas.testbed.runs import RunManifest

        labels_file = labels_path or resolve_project_path(self.config["labels"]["default_input"])
        out_file = output_path or resolve_project_path(
            self.config["output"]["features_dir"]
        ) / self.config["output"]["features_file"]
        manifest_file = manifest_path or labels_file.parent / "runs.jsonl"

        manifest = RunManifest(manifest_file)
        runs = manifest.with_pcaps()
        if not runs:
            raise FileNotFoundError(
                f"No runs with a readable PCAP in {manifest_file}. "
                "Generate with `veritas-testbed generate --runs N --record-pcap` first."
            )

        all_labels = {label.flow_id: label for label in LabelRegistry(labels_file).load_all()}
        ports = [int(p) for p in self.config["pcap"]["filter_ports"]]
        port_sni_map = build_port_sni_map(self.config["port_sni_map"])
        trust_cfg = self.trust_cfg

        records: list[EnrichedFlowRecord] = []
        per_run: list[dict] = []
        quality_costs: list[float] = []
        low_confidence: list[dict] = []

        for run in runs:
            pcap = Path(run.pcap)  # type: ignore[arg-type]
            capture_id = f"run-{run.seed}-{run.run_index:03d}"
            run_labels = [all_labels[fid] for fid in run.flow_ids if fid in all_labels]
            if not run_labels:
                per_run.append({"capture_id": capture_id, "matched": 0, "reason": "no labels"})
                continue

            raw_flows = extract_flows_from_pcap(pcap, testbed_ports=ports)
            flows = filter_testbed_flows(raw_flows, ports)
            entropy_table = (
                extract_entropy_features(pcap, testbed_ports=ports) if with_entropy else {}
            )
            scored = match_labels_to_flows_scored(run_labels, flows)
            quality = summarize_match_quality(scored)
            quality_costs.extend(c for _, _, c in scored)
            for item in quality["low_confidence_pairs"]:
                low_confidence.append({**item, "capture_id": capture_id})

            for label, row, _cost in scored:
                sp, dp = int(row["src_port"]), int(row["dst_port"])
                if with_entropy:
                    # Measured from packets, so trusted and admissible — see defense/entropy.py.
                    row = dict(row)
                    row.update(
                        entropy_lookup(entropy_table, str(row["src_ip"]), str(row["dst_ip"]), sp, dp)
                    )
                meta = metadata_for_flow(
                    src_port=sp,
                    dst_port=dp,
                    port_sni_map=port_sni_map,
                    tshark_sni_by_port={},
                    default_alpn=self.config["metadata"]["default_alpn"],
                )
                metadata = {
                    "sni": meta.sni,
                    "alpn": meta.alpn,
                    "quic_version": meta.quic_version,
                    "connection_id": meta.connection_id,
                    "metadata_source": meta.source,
                }
                ground_truth = label_to_ground_truth(label)
                ground_truth["evasion"] = run.evasion
                ground_truth["run_index"] = run.run_index
                records.append(
                    EnrichedFlowRecord(
                        flow_id=label.flow_id,
                        capture_id=capture_id,
                        pcap_source=str(pcap),
                        cicflowmeter=row,
                        metadata=metadata,
                        field_trust=tag_field_trust(row, metadata, trust_cfg),
                        ground_truth=ground_truth,
                        src_ip=str(row["src_ip"]),
                        dst_ip=str(row["dst_ip"]),
                        src_port=sp,
                        dst_port=dp,
                        protocol=int(row.get("protocol", 17)),
                    )
                )

            per_run.append(
                {
                    "capture_id": capture_id,
                    "pcap": str(pcap),
                    "labels": len(run_labels),
                    "flows": len(flows),
                    "matched": len(scored),
                    "evasion_variant": run.evasion.get("variant"),
                }
            )

        EnrichedFlowRegistry(out_file).write_all(records)

        by_class: dict[str, int] = {}
        by_scenario: dict[str, int] = {}
        by_variant: dict[str, int] = {}
        for rec in records:
            gt = rec.ground_truth
            by_class[gt["traffic_class"]] = by_class.get(gt["traffic_class"], 0) + 1
            by_scenario[gt["scenario_id"]] = by_scenario.get(gt["scenario_id"], 0) + 1
            variant = str((gt.get("evasion") or {}).get("variant", "none"))
            by_variant[variant] = by_variant.get(variant, 0) + 1

        return {
            "processed_at": datetime.now(UTC).isoformat(),
            "manifest": str(manifest_file),
            "runs_processed": len(per_run),
            "entropy_features": with_entropy,
            "features_file": str(out_file),
            "total_flows": len(records),
            "by_traffic_class": by_class,
            "by_scenario": by_scenario,
            "by_evasion_variant": by_variant,
            "match_quality": {
                "mean_cost": round(sum(quality_costs) / len(quality_costs), 4)
                if quality_costs
                else None,
                "max_cost": round(max(quality_costs), 4) if quality_costs else None,
                "low_confidence_pairs": low_confidence,
            },
            "per_run": per_run,
        }