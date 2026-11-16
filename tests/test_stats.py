"""Unit tests for src/stats.py."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
import pandas as pd

from src.generator import generate_ama_file
from src.router import process_ama_file
from src.stats import (
    compute_overall_metrics,
    compute_regional_metrics,
    compute_top_error_reasons,
    compute_type_breakdown,
    load_masked_sample_records,
    load_run_logs,
)


def test_load_run_logs_empty() -> None:
    """Verify loading logs from non-existent or empty file returns empty DataFrame."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        non_existent = Path(tmp_dir) / "empty.jsonl"
        df = load_run_logs(non_existent)
        assert isinstance(df, pd.DataFrame)
        assert df.empty
        assert "total" in df.columns


def test_compute_metrics_from_sample_runs() -> None:
    """Verify aggregation logic for overall, regional, type, and error reason metrics."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        log_file = Path(tmp_dir) / "runs.jsonl"

        # Write two sample run entries
        entry1 = {
            "timestamp": "2026-11-14T10:00:00Z",
            "region": "oregon",
            "file_name": "or.ama",
            "file_hash": "hash1",
            "total": 100,
            "accepted": 95,
            "rejected": 5,
            "reject_counts_by_reason": {"BAD_TIMESTAMP": 3, "INVALID_STATUS": 2},
            "counts_by_type": {"local": 60, "toll": 25, "special": 10},
            "duration": 0.05,
        }
        entry2 = {
            "timestamp": "2026-11-14T11:00:00Z",
            "region": "washington",
            "file_name": "wa.ama",
            "file_hash": "hash2",
            "total": 200,
            "accepted": 160,
            "rejected": 40,  # 20% reject rate -> exceeds default 10%
            "reject_counts_by_reason": {"UNKNOWN_TYPE": 30, "BAD_TIMESTAMP": 10},
            "counts_by_type": {"local": 100, "toll": 40, "special": 20},
            "duration": 0.09,
        }

        with log_file.open("w", encoding="utf-8") as f:
            f.write(json.dumps(entry1) + "\n")
            f.write(json.dumps(entry2) + "\n")

        df = load_run_logs(log_file)
        assert len(df) == 2

        # 1. Overall metrics
        overall = compute_overall_metrics(df)
        assert overall["total_processed"] == 300
        assert overall["total_accepted"] == 255
        assert overall["total_rejected"] == 45
        assert overall["overall_reject_rate"] == 45 / 300

        # 2. Regional metrics and alert flag
        regional = compute_regional_metrics(df, alert_threshold=0.10)
        assert len(regional) == 2

        wa_row = regional[regional["region"] == "washington"].iloc[0]
        assert wa_row["reject_rate"] == 40 / 200  # 0.20
        assert bool(wa_row["alert"]) is True  # Exceeds 0.10

        or_row = regional[regional["region"] == "oregon"].iloc[0]
        assert or_row["reject_rate"] == 5 / 100  # 0.05
        assert bool(or_row["alert"]) is False

        # 3. Type breakdown
        types_df = compute_type_breakdown(df)
        type_dict = dict(zip(types_df["record_type"], types_df["count"]))
        assert type_dict["local"] == 160
        assert type_dict["toll"] == 65
        assert type_dict["special"] == 30

        # 4. Top error reasons
        reasons_df = compute_top_error_reasons(df)
        reason_dict = dict(zip(reasons_df["reason"], reasons_df["count"]))
        assert reason_dict["UNKNOWN_TYPE"] == 30
        assert reason_dict["BAD_TIMESTAMP"] == 13
        assert reason_dict["INVALID_STATUS"] == 2


def test_load_masked_sample_records() -> None:
    """Verify that sample record reader masks phone numbers to 206*****42."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_ama = Path(tmp_dir) / "sample_masked.ama"
        generate_ama_file(
            region_name="washington",
            count=10,
            error_rate=0.0,
            output_path=test_ama,
            seed=42,
        )
        process_ama_file(
            file_path=test_ama,
            region_name="washington",
        )

        samples = load_masked_sample_records("washington", record_type="local", limit=10)
        assert not samples.empty
        assert "calling_number" in samples.columns

        for _, row in samples.iterrows():
            calling = str(row["calling_number"])
            called = str(row["called_number"])
            assert "*****" in calling
            assert "*****" in called
            assert len(calling) == 10
            assert len(called) == 10
