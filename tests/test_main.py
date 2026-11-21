"""Unit tests for main.py CLI commands."""

from __future__ import annotations

import tempfile
from pathlib import Path

from main import (
    build_parser,
    handle_clean_data,
    handle_clean_output,
    handle_generate,
    handle_run,
    handle_run_all,
)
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


def test_clean_output_removes_only_selected_region_files(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Clean regional outputs without touching inputs, logs, or nested files."""
    import main

    monkeypatch.setattr(main, "get_project_root", lambda: tmp_path)
    oregon_dir = tmp_path / "output" / "oregon"
    washington_dir = tmp_path / "output" / "washington"
    nested_dir = oregon_dir / "archive"
    for directory in (nested_dir, washington_dir, tmp_path / "data", tmp_path / "logs"):
        directory.mkdir(parents=True)

    (oregon_dir / "rejects.csv").write_text("old output", encoding="utf-8")
    (nested_dir / "saved.csv").write_text("keep", encoding="utf-8")
    (washington_dir / "local.csv").write_text("keep", encoding="utf-8")
    (tmp_path / "data" / "input.ama").write_bytes(b"input")
    (tmp_path / "logs" / "runs.jsonl").write_text("audit", encoding="utf-8")

    args = build_parser().parse_args(["clean-output", "--region", "oregon"])
    assert handle_clean_output(args) == 0
    assert "Cleaned 1 output file(s) for oregon." in capsys.readouterr().out

    assert not (oregon_dir / "rejects.csv").exists()
    assert (nested_dir / "saved.csv").exists()
    assert (washington_dir / "local.csv").exists()
    assert (tmp_path / "data" / "input.ama").exists()
    assert (tmp_path / "logs" / "runs.jsonl").exists()


def test_clean_data_removes_only_selected_region_ama_files(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Clean regional AMA inputs without touching outputs or nested files."""
    import main

    monkeypatch.setattr(main, "get_project_root", lambda: tmp_path)
    data_dir = tmp_path / "data"
    nested_dir = data_dir / "archive"
    nested_dir.mkdir(parents=True)

    oregon_file = data_dir / "oregon_batch.ama"
    oregon_timestamped = data_dir / "oregon_1234567890.ama"
    washington_file = data_dir / "washington_batch.ama"
    unrelated_file = data_dir / "other.txt"
    for file_path in (oregon_file, oregon_timestamped, washington_file):
        file_path.write_bytes(b"ama")
    unrelated_file.write_text("keep", encoding="utf-8")
    (nested_dir / "saved.ama").write_bytes(b"keep")

    args = build_parser().parse_args(["clean-data", "--region", "oregon"])
    assert handle_clean_data(args) == 0
    assert "Cleaned 2 AMA file(s) for oregon." in capsys.readouterr().out

    assert not oregon_file.exists()
    assert not oregon_timestamped.exists()
    assert washington_file.exists()
    assert unrelated_file.exists()
    assert (nested_dir / "saved.ama").exists()
