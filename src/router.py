"""Dynamic routing, output writing, and run audit logging for Mini PP42.

Routes validated records according to config.yaml mappings without hardcoded
routing rules. Supports CSV, JSON, and XML (built exclusively via xml.etree).
Enforces CSV formula injection protection, secure file permissions (0o640),
and logs runs to logs/runs.jsonl with SHA-256 integrity verification.
"""

from __future__ import annotations

import csv
import json
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping

import yaml

from src.parser import FileHeader, stream_records
from src.security import (
    get_project_root,
    get_safe_output_dir,
    sanitize_csv_field,
    sanitize_log_value,
    set_secure_file_permissions,
    validate_region_name,
)
from src.validator import (
    DEFAULT_MAX_DURATION_SECONDS,
    RejectedRecord,
    ValidatedRecord,
    validate_record,
)

# Registry of format writer functions: (records, output_path) -> None
WriterFunction = Callable[[List[ValidatedRecord], Path], None]
WRITER_REGISTRY: Dict[str, WriterFunction] = {}


def register_writer(format_name: str) -> Callable[[WriterFunction], WriterFunction]:
    """Decorator to register a custom output format writer."""

    def decorator(func: WriterFunction) -> WriterFunction:
        WRITER_REGISTRY[format_name.lower()] = func
        return func

    return decorator


# ============================================================================
# OUTPUT WRITERS
# ============================================================================


@register_writer("csv")
def write_records_csv(records: List[ValidatedRecord], output_path: Path) -> None:
    """Write validated records to CSV with formula injection defense.

    Args:
        records: List of validated records to export.
        output_path: Target .csv file path.
    """
    fieldnames = [
        "line_number",
        "record_type",
        "record_type_name",
        "region_code",
        "region_name",
        "calling_number",
        "called_number",
        "timestamp",
        "duration_seconds",
        "status",
    ]

    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(fieldnames)
        for rec in records:
            row = [
                rec.line_number,
                rec.record_type,
                sanitize_csv_field(rec.record_type_name),
                rec.region_code,
                sanitize_csv_field(rec.region_name),
                sanitize_csv_field(rec.calling_number),
                sanitize_csv_field(rec.called_number),
                rec.timestamp,
                rec.duration_seconds,
                rec.status,
            ]
            writer.writerow(row)

    set_secure_file_permissions(output_path)


@register_writer("json")
def write_records_json(records: List[ValidatedRecord], output_path: Path) -> None:
    """Write validated records to formatted JSON.

    Args:
        records: List of validated records to export.
        output_path: Target .json file path.
    """
    data = [asdict(rec) for rec in records]
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    set_secure_file_permissions(output_path)


@register_writer("xml")
def write_records_xml(records: List[ValidatedRecord], output_path: Path) -> None:
    """Write validated records to XML using xml.etree (safe against XML injection).

    Never uses raw string concatenation.

    Args:
        records: List of validated records to export.
        output_path: Target .xml file path.
    """
    root = ET.Element("records", attrib={"count": str(len(records))})

    for rec in records:
        rec_el = ET.SubElement(root, "record", attrib={"line": str(rec.line_number)})
        for key, val in asdict(rec).items():
            child = ET.SubElement(rec_el, key)
            child.text = str(val)

    tree = ET.ElementTree(root)
    # Write cleanly with XML declaration and UTF-8 encoding
    ET.indent(tree, space="  ")
    tree.write(output_path, encoding="utf-8", xml_declaration=True)

    set_secure_file_permissions(output_path)


def write_rejects_csv(rejects: List[RejectedRecord], output_path: Path) -> None:
    """Write rejected records to rejects.csv with formula injection protection.

    Columns: line_number, record_type, reason

    Args:
        rejects: List of rejected records.
        output_path: Target .csv file path.
    """
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["line_number", "record_type", "reason"])
        for rej in rejects:
            row = [
                rej.line_number,
                rej.record_type,
                sanitize_csv_field(rej.reason.value),
            ]
            writer.writerow(row)

    set_secure_file_permissions(output_path)


# ============================================================================
# CONFIGURATION LOADER
# ============================================================================


@dataclass(frozen=True)
class PipelineConfig:
    """Strongly typed pipeline configuration loaded from config.yaml."""

    max_file_bytes: int
    max_records: int
    max_duration_seconds: int
    alert_reject_rate: float
    routes: Mapping[str, Mapping[str, Any]]
    rejects_file: str
    regions: Mapping[str, Mapping[str, Any]]

    def get_region_override(self, region_name: str, key: str, default: Any) -> Any:
        """Retrieve an optional per-region override if specified in config."""
        reg_info = self.regions.get(region_name, {})
        return reg_info.get(key, getattr(self, key, default))


def load_config(config_path: Path | str | None = None) -> PipelineConfig:
    """Load configuration strictly using yaml.safe_load.

    Args:
        config_path: Path to config.yaml. Defaults to project root config.yaml.

    Returns:
        PipelineConfig instance.
    """
    if config_path is None:
        cfg_file = get_project_root() / "config.yaml"
    else:
        cfg_file = Path(config_path).resolve()

    if not cfg_file.is_file():
        raise FileNotFoundError(f"Config file not found: {cfg_file}")

    with cfg_file.open("r", encoding="utf-8") as f:
        raw = yaml.safe_load(f)

    if not isinstance(raw, dict):
        raise ValueError("Invalid configuration file: root must be a YAML mapping.")

    routes = raw.get("routes", {})
    rejects_cfg = raw.get("rejects", {})
    rejects_filename = rejects_cfg.get("file", "rejects.csv")

    return PipelineConfig(
        max_file_bytes=int(raw.get("max_file_bytes", 50 * 1024 * 1024)),
        max_records=int(raw.get("max_records", 500000)),
        max_duration_seconds=int(
            raw.get("max_duration_seconds", DEFAULT_MAX_DURATION_SECONDS)
        ),
        alert_reject_rate=float(raw.get("alert_reject_rate", 0.10)),
        routes=routes,
        rejects_file=rejects_filename,
        regions=raw.get("regions", {}),
    )


# ============================================================================
# AUDIT RUN LOGGER
# ============================================================================


@dataclass
class MediationRunSummary:
    """Complete summary of a mediation run for auditing and reporting."""

    timestamp: str
    region: str
    file_name: str
    file_hash: str
    total: int
    accepted: int
    rejected: int
    reject_counts_by_reason: Dict[str, int]
    counts_by_type: Dict[str, int]
    duration: float


def append_run_log(
    summary: MediationRunSummary, log_file_path: Path | str | None = None
) -> Path:
    """Append one sanitized JSON line to logs/runs.jsonl for auditing.

    Args:
        summary: The mediation run metrics summary.
        log_file_path: Optional explicit log path. Defaults to logs/runs.jsonl.

    Returns:
        Path to the appended log file.
    """
    if log_file_path is None:
        logs_dir = (get_project_root() / "logs").resolve()
        logs_dir.mkdir(parents=True, exist_ok=True)
        log_path = logs_dir / "runs.jsonl"
    else:
        log_path = Path(log_file_path).resolve()
        log_path.parent.mkdir(parents=True, exist_ok=True)

    # Sanitize string values against CRLF log injection
    clean_entry = {
        "timestamp": sanitize_log_value(summary.timestamp),
        "region": sanitize_log_value(summary.region),
        "file_name": sanitize_log_value(summary.file_name),
        "file_hash": sanitize_log_value(summary.file_hash),
        "total": summary.total,
        "accepted": summary.accepted,
        "rejected": summary.rejected,
        "reject_counts_by_reason": summary.reject_counts_by_reason,
        "counts_by_type": summary.counts_by_type,
        "duration": round(summary.duration, 4),
    }

    line = json.dumps(clean_entry) + "\n"
    with log_path.open("a", encoding="utf-8") as f:
        f.write(line)

    set_secure_file_permissions(log_path)
    return log_path


# ============================================================================
# PIPELINE ORCHESTRATION & ROUTING
# ============================================================================


def process_ama_file(
    file_path: Path | str,
    region_name: str,
    config: PipelineConfig | None = None,
    log_file_path: Path | str | None = None,
) -> MediationRunSummary:
    """Orchestrate parsing, validating, routing, and logging for an AMA file.

    Args:
        file_path: Path to the .ama binary file.
        region_name: Region to process.
        config: Optional pre-loaded PipelineConfig.
        log_file_path: Optional custom log file path for runs.jsonl.

    Returns:
        MediationRunSummary containing pipeline execution metrics.
    """
    start_time = time.time()
    canonical_region = validate_region_name(region_name)

    if config is None:
        config = load_config()

    # Per-region configuration overrides if present
    max_duration = config.get_region_override(
        canonical_region, "max_duration_seconds", config.max_duration_seconds
    )

    input_path = Path(file_path).resolve()
    from src.parser import read_file_header

    header = read_file_header(
        input_path,
        max_file_bytes=config.max_file_bytes,
    )

    # Buckets for routing
    accepted_by_type: Dict[str, List[ValidatedRecord]] = {
        rtype: [] for rtype in config.routes
    }
    rejects: List[RejectedRecord] = []
    reject_counts_by_reason: Dict[str, int] = {}
    counts_by_type: Dict[str, int] = {rtype: 0 for rtype in config.routes}

    total_records = 0

    # Stream, parse, and validate
    for record in stream_records(
        input_path,
        max_records=config.max_records,
        max_file_bytes=config.max_file_bytes,
    ):
        total_records += 1
        result = validate_record(
            record=record,
            header=header,
            max_duration_seconds=max_duration,
        )

        if result.is_valid and result.record is not None:
            type_name = result.record.record_type_name
            if type_name in accepted_by_type:
                accepted_by_type[type_name].append(result.record)
                counts_by_type[type_name] = counts_by_type.get(type_name, 0) + 1
            else:
                # Type not in routing table: treat as unrouted reject
                from src.validator import RejectReason

                unrouted = RejectedRecord(
                    line_number=result.record.line_number,
                    record_type=result.record.record_type,
                    reason=RejectReason.UNKNOWN_TYPE,
                )
                rejects.append(unrouted)
                reason_str = RejectReason.UNKNOWN_TYPE.value
                reject_counts_by_reason[reason_str] = (
                    reject_counts_by_reason.get(reason_str, 0) + 1
                )
        elif result.reject is not None:
            rejects.append(result.reject)
            reason_str = result.reject.reason.value
            reject_counts_by_reason[reason_str] = (
                reject_counts_by_reason.get(reason_str, 0) + 1
            )

    # Output directory for region
    output_dir = get_safe_output_dir(canonical_region)

    # Dynamic dispatch to writers configured in config.yaml
    for type_name, route_cfg in config.routes.items():
        filename = route_cfg.get("file", f"{type_name}.out")
        fmt = route_cfg.get("format", "csv").lower()
        writer_fn = WRITER_REGISTRY.get(fmt)

        if writer_fn is None:
            raise ValueError(f"No registered writer for format '{fmt}'.")

        out_file = output_dir / filename
        records_to_write = accepted_by_type.get(type_name, [])
        writer_fn(records_to_write, out_file)

    # Write rejects.csv
    rejects_path = output_dir / config.rejects_file
    write_rejects_csv(rejects, rejects_path)

    elapsed_duration = time.time() - start_time
    accepted_count = total_records - len(rejects)

    summary = MediationRunSummary(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        region=canonical_region,
        file_name=input_path.name,
        file_hash=header.file_sha256,
        total=total_records,
        accepted=accepted_count,
        rejected=len(rejects),
        reject_counts_by_reason=reject_counts_by_reason,
        counts_by_type=counts_by_type,
        duration=elapsed_duration,
    )

    # Append run audit log
    append_run_log(summary, log_file_path=log_file_path)

    return summary
