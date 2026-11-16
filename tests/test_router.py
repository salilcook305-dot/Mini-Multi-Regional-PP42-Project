"""Unit tests for src/router.py."""

from __future__ import annotations

import csv
import json
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from src.generator import generate_ama_file
from src.router import (
    PipelineConfig,
    load_config,
    process_ama_file,
    register_writer,
)


def test_load_config() -> None:
    """Verify that config.yaml loads properly with yaml.safe_load and has all keys."""
    config = load_config()
    assert isinstance(config, PipelineConfig)
    assert config.max_file_bytes > 0
    assert config.max_records > 0
    assert config.max_duration_seconds == 86400
    assert config.alert_reject_rate == 0.10
    assert "local" in config.routes
    assert "toll" in config.routes
    assert "special" in config.routes
    assert config.rejects_file == "rejects.csv"
    assert len(config.regions) == 7


def test_process_file_and_verify_outputs() -> None:
    """Verify end-to-end processing of an AMA file producing all 4 outputs."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        test_ama = tmp_path / "or_sample.ama"
        log_jsonl = tmp_path / "test_runs.jsonl"

        # Generate sample file with 50 records and 10% errors
        generate_ama_file(
            region_name="oregon",
            count=50,
            error_rate=0.10,
            output_path=test_ama,
            seed=123,
        )

        summary = process_ama_file(
            file_path=test_ama,
            region_name="oregon",
            log_file_path=log_jsonl,
        )

        assert summary.total == 50
        assert summary.accepted + summary.rejected == 50
        assert summary.rejected > 0
        assert summary.region == "oregon"
        assert summary.file_name == "or_sample.ama"
        assert len(summary.file_hash) == 64

        # Output directory is output/oregon/
        from src.security import get_safe_output_dir

        out_dir = get_safe_output_dir("oregon")

        # 1. Verify local.csv
        local_csv = out_dir / "local.csv"
        assert local_csv.exists()
        with local_csv.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == summary.counts_by_type.get("local", 0)
            if rows:
                assert "calling_number" in rows[0]
                assert "duration_seconds" in rows[0]

        # 2. Verify toll.json
        toll_json = out_dir / "toll.json"
        assert toll_json.exists()
        with toll_json.open("r", encoding="utf-8") as f:
            toll_data = json.load(f)
            assert isinstance(toll_data, list)
            assert len(toll_data) == summary.counts_by_type.get("toll", 0)

        # 3. Verify special.xml
        special_xml = out_dir / "special.xml"
        assert special_xml.exists()
        tree = ET.parse(special_xml)
        root = tree.getroot()
        assert root.tag == "records"
        assert int(root.attrib["count"]) == summary.counts_by_type.get("special", 0)
        assert len(root.findall("record")) == summary.counts_by_type.get("special", 0)

        # 4. Verify rejects.csv
        rejects_csv = out_dir / "rejects.csv"
        assert rejects_csv.exists()
        with rejects_csv.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            assert reader.fieldnames == ["line_number", "record_type", "reason"]
            reject_rows = list(reader)
            assert len(reject_rows) == summary.rejected

        # 5. Verify audit log entry in test_runs.jsonl
        assert log_jsonl.exists()
        with log_jsonl.open("r", encoding="utf-8") as f:
            lines = [json.loads(line) for line in f]
            assert len(lines) == 1
            entry = lines[0]
            assert entry["region"] == "oregon"
            assert entry["total"] == 50
            assert entry["file_hash"] == summary.file_hash
            assert "duration" in entry
            assert "reject_counts_by_reason" in entry


def test_pluggable_writer_extensibility() -> None:
    """Verify that adding a new format writer does not require modifying core pipeline code."""

    @register_writer("mock_format")
    def mock_writer(records: list, output_path: Path) -> None:
        output_path.write_text(f"Mock wrote {len(records)} records", encoding="utf-8")

    from src.router import WRITER_REGISTRY

    assert "mock_format" in WRITER_REGISTRY
