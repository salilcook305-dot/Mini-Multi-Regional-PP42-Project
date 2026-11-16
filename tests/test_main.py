"""Unit tests for main.py CLI commands."""

from __future__ import annotations

import tempfile
from pathlib import Path

from main import build_parser, handle_generate, handle_run, handle_run_all
from src.generator import generate_ama_file


def test_main_cli_generate_and_run() -> None:
    """Verify that CLI generate and run handlers complete successfully."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        test_file = tmp_path / "cli_test.ama"

        parser = build_parser()

        # 1. Test generate
        gen_args = parser.parse_args(
            [
                "generate",
                "--region",
                "oregon",
                "--count",
                "20",
                "--error-rate",
                "0.1",
                "--output",
                str(test_file),
            ]
        )
        assert handle_generate(gen_args) == 0
        assert test_file.exists()

        # 2. Test run
        run_args = parser.parse_args(
            [
                "run",
                "--region",
                "oregon",
                "--file",
                str(test_file),
            ]
        )
        assert handle_run(run_args) == 0


def test_main_cli_invalid_arguments() -> None:
    """Verify CLI error handling on invalid region or missing files."""
    parser = build_parser()

    # Invalid region
    bad_gen = parser.parse_args(
        ["generate", "--region", "invalid_region", "--count", "10"]
    )
    assert handle_generate(bad_gen) == 1

    # Missing file
    bad_run = parser.parse_args(
        ["run", "--region", "oregon", "--file", "nonexistent_file.ama"]
    )
    assert handle_run(bad_run) == 1
