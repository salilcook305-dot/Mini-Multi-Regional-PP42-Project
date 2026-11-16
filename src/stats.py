"""Analytics and metrics aggregation engine for Mini PP42 mediation runs.

Reads runs.jsonl via pandas, calculates aggregate metrics, regional reject rates,
breakdown by record type, top reject reasons, and loads PII-masked regional samples.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd

from src.router import load_config
from src.security import (
    get_project_root,
    get_safe_output_dir,
    mask_phone_number,
    validate_region_name,
)


def get_default_log_file() -> Path:
    """Return default Path to logs/runs.jsonl."""
    return (get_project_root() / "logs" / "runs.jsonl").resolve()


def load_run_logs(log_path: Path | str | None = None) -> pd.DataFrame:
    """Load audit run entries from logs/runs.jsonl into a pandas DataFrame.

    Args:
        log_path: Optional custom path to runs.jsonl.

    Returns:
        pandas DataFrame containing all runs. Returns empty DataFrame with
        expected schema if file does not exist or has no rows.
    """
    path_obj = get_default_log_file() if log_path is None else Path(log_path).resolve()

    columns = [
        "timestamp",
        "region",
        "file_name",
        "file_hash",
        "total",
        "accepted",
        "rejected",
        "reject_counts_by_reason",
        "counts_by_type",
        "duration",
    ]

    if not path_obj.is_file() or path_obj.stat().st_size == 0:
        return pd.DataFrame(columns=columns)

    records: List[Dict[str, Any]] = []
    with path_obj.open("r", encoding="utf-8") as f:
        for line in f:
            line_str = line.strip()
            if not line_str:
                continue
            try:
                entry = json.loads(line_str)
                records.append(entry)
            except json.JSONDecodeError:
                continue

    if not records:
        return pd.DataFrame(columns=columns)

    df = pd.DataFrame(records)
    if "timestamp" in df.columns:
        df["datetime"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def compute_overall_metrics(df: pd.DataFrame) -> Dict[str, Any]:
    """Calculate pipeline-wide totals and overall reject rate.

    Args:
        df: DataFrame of runs.

    Returns:
        Dictionary of aggregate summary metrics.
    """
    if df.empty:
        return {
            "total_processed": 0,
            "total_accepted": 0,
            "total_rejected": 0,
            "overall_reject_rate": 0.0,
            "run_count": 0,
        }

    total_proc = int(df["total"].sum())
    total_acc = int(df["accepted"].sum())
    total_rej = int(df["rejected"].sum())
    reject_rate = (total_rej / total_proc) if total_proc > 0 else 0.0

    return {
        "total_processed": total_proc,
        "total_accepted": total_acc,
        "total_rejected": total_rej,
        "overall_reject_rate": reject_rate,
        "run_count": len(df),
    }


def compute_regional_metrics(
    df: pd.DataFrame, alert_threshold: float = 0.10
) -> pd.DataFrame:
    """Calculate total processed, accepted, rejected, and reject rate by region.

    Flags any region exceeding alert_threshold.

    Args:
        df: DataFrame of runs.
        alert_threshold: Reject rate fraction that triggers an alert (e.g. 0.10).

    Returns:
        DataFrame with columns: region, total, accepted, rejected, reject_rate, alert
    """
    cols = ["region", "total", "accepted", "rejected", "reject_rate", "alert"]
    if df.empty or "region" not in df.columns:
        return pd.DataFrame(columns=cols)

    grouped = (
        df.groupby("region")[["total", "accepted", "rejected"]].sum().reset_index()
    )
    grouped["reject_rate"] = grouped.apply(
        lambda r: (r["rejected"] / r["total"]) if r["total"] > 0 else 0.0, axis=1
    )
    grouped["alert"] = grouped["reject_rate"] > alert_threshold
    grouped = grouped.sort_values(by="reject_rate", ascending=False)
    return grouped


def compute_type_breakdown(df: pd.DataFrame) -> pd.DataFrame:
    """Aggregate accepted record counts grouped by record type (local, toll, special).

    Args:
        df: DataFrame of runs.

    Returns:
        DataFrame with columns: record_type, count
    """
    if df.empty or "counts_by_type" not in df.columns:
        return pd.DataFrame(columns=["record_type", "count"])

    type_totals: Dict[str, int] = {}
    for mapping in df["counts_by_type"].dropna():
        if isinstance(mapping, dict):
            for rtype, cnt in mapping.items():
                type_totals[rtype] = type_totals.get(rtype, 0) + int(cnt)

    if not type_totals:
        return pd.DataFrame(columns=["record_type", "count"])

    result = pd.DataFrame(
        [{"record_type": k, "count": v} for k, v in type_totals.items()]
    )
    return result.sort_values(by="count", ascending=False).reset_index(drop=True)


def compute_top_error_reasons(df: pd.DataFrame, top_n: int = 10) -> pd.DataFrame:
    """Aggregate and rank reject reasons across all runs.

    Args:
        df: DataFrame of runs.
        top_n: Number of top error reasons to return.

    Returns:
        DataFrame with columns: reason, count
    """
    if df.empty or "reject_counts_by_reason" not in df.columns:
        return pd.DataFrame(columns=["reason", "count"])

    reason_totals: Dict[str, int] = {}
    for mapping in df["reject_counts_by_reason"].dropna():
        if isinstance(mapping, dict):
            for reason, cnt in mapping.items():
                reason_totals[reason] = reason_totals.get(reason, 0) + int(cnt)

    if not reason_totals:
        return pd.DataFrame(columns=["reason", "count"])

    result = pd.DataFrame(
        [{"reason": k, "count": v} for k, v in reason_totals.items()]
    )
    result = result.sort_values(by="count", ascending=False).head(top_n)
    return result.reset_index(drop=True)


def load_masked_sample_records(
    region_name: str, record_type: str = "local", limit: int = 20
) -> pd.DataFrame:
    """Load sample output records for a region with phone numbers strictly masked.

    Guarantees that raw calling and called phone numbers are never displayed.

    Args:
        region_name: Valid region name.
        record_type: Output type to inspect ('local', 'toll', or 'rejects').
        limit: Max rows to return.

    Returns:
        DataFrame with masked phone numbers.
    """
    canonical_region = validate_region_name(region_name)
    out_dir = get_safe_output_dir(canonical_region)

    target_file = out_dir / f"{record_type}.csv"
    if not target_file.is_file():
        return pd.DataFrame()

    df = pd.read_csv(target_file, nrows=limit)
    if df.empty:
        return df

    # Mask any phone number columns present
    for col in ("calling_number", "called_number"):
        if col in df.columns:
            df[col] = df[col].astype(str).apply(mask_phone_number)

    return df
