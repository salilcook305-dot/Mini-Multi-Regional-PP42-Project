"""Main CLI entrypoint for Mini PP42 telecom call record mediation pipeline.

Supported Commands:
  generate: Synthesize binary AMA call records with fictional numbers and injected errors.
  run:      Process, validate, route, and audit a single regional AMA file.
  run-all:  Process test files across all 7 allowed regional switches.
  clean-output: Remove generated regional output files.
  clean-data:   Remove AMA input files.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.generator import generate_ama_file
from src.router import load_config, process_ama_file
from src.security import (
    ALLOWED_REGIONS,
    SecurityError,
    get_project_root,
    get_safe_data_file,
    sanitize_log_value,
    validate_region_name,
)


def handle_generate(args: argparse.Namespace) -> int:
    """Generate synthetic AMA binary file with fictional numbers and error injection."""
    try:
        region = validate_region_name(args.region)
        count = int(args.count)
        error_rate = float(args.error_rate)

        if count <= 0:
            print("Error: --count must be a positive integer.", file=sys.stderr)
            return 1

        if not (0.0 <= error_rate <= 1.0):
            print("Error: --error-rate must be between 0.0 and 1.0.", file=sys.stderr)
            return 1

        output_path = (
            Path(args.output).resolve()
            if args.output
            else None
        )

        created_path = generate_ama_file(
            region_name=region,
            count=count,
            error_rate=error_rate,
            output_path=output_path,
        )

        from src.security import calculate_sha256

        file_hash = calculate_sha256(created_path)
        print(f"Successfully generated AMA file: {created_path.name}")
        print(f"  Region:     {region.title()}")
        print(f"  Records:    {count}")
        print(f"  Error Rate: {error_rate * 100:.1f}%")
        print(f"  SHA-256:    {file_hash}")
        return 0

    except (SecurityError, ValueError) as exc:
        print(f"Generation failed: {sanitize_log_value(exc)}", file=sys.stderr)
        return 1


def handle_run(args: argparse.Namespace) -> int:
    """Process a single regional AMA file through the mediation pipeline."""
    try:
        region = validate_region_name(args.region)
        file_path = Path(args.file).resolve()

        if not file_path.is_file():
            print(f"Error: Specified file not found: {file_path}", file=sys.stderr)
            return 1

        config = load_config()
        summary = process_ama_file(
            file_path=file_path,
            region_name=region,
            config=config,
        )

        reject_rate = (
            (summary.rejected / summary.total) if summary.total > 0 else 0.0
        )
        print(f"Mediation Complete: {summary.file_name}")
        print(f"  Region:       {summary.region.title()}")
        print(f"  Total:        {summary.total:,}")
        print(f"  Accepted:     {summary.accepted:,}")
        print(f"  Rejected:     {summary.rejected:,} ({reject_rate * 100:.2f}%)")
        print(f"  CountsByType: {summary.counts_by_type}")
        print(f"  Duration:     {summary.duration:.4f}s")
        print(f"  SHA-256:      {summary.file_hash}")

        if reject_rate > config.alert_reject_rate:
            print(
                f"\n[ALERT] Rejection rate ({reject_rate * 100:.2f}%) exceeded "
                f"threshold ({config.alert_reject_rate * 100:.1f}%)!"
            )

        return 0

    except (SecurityError, ValueError) as exc:
        print(f"Execution failed: {sanitize_log_value(exc)}", file=sys.stderr)
        return 1


def handle_run_all(args: argparse.Namespace) -> int:
    """Run mediation across all 7 regional switches."""
    try:
        config = load_config()
        data_dir = get_project_root() / "data"
        data_dir.mkdir(parents=True, exist_ok=True)

        print("=" * 68)
        print("Mini PP42 Multi-Regional Batch Execution (All 7 Regions)")
        print("=" * 68)

        all_summaries = []

        for region in sorted(ALLOWED_REGIONS.keys()):
            # Use fixed naming convention: data/<region>_batch.ama
            target_ama = data_dir / f"{region}_batch.ama"
            # Always ensure test data exists for this run
            generate_ama_file(
                region_name=region,
                count=1000,
                error_rate=0.05,
                output_path=target_ama,
            )

            summary = process_ama_file(
                file_path=target_ama,
                region_name=region,
                config=config,
            )
            all_summaries.append(summary)

        # Print consolidated summary table
        print(
            f"{'Region':<16} | {'Total':<7} | {'Accepted':<8} | {'Rejected':<8} | {'Reject %':<8} | {'Status'}"
        )
        print("-" * 68)
        for s in all_summaries:
            rej_pct = (s.rejected / s.total * 100) if s.total > 0 else 0.0
            status = (
                "ALERT" if rej_pct > (config.alert_reject_rate * 100) else "OK"
            )
            print(
                f"{s.region:<16} | {s.total:<7} | {s.accepted:<8} | {s.rejected:<8} | {rej_pct:>7.2f}% | {status}"
            )
        print("-" * 68)
        print("All 7 regions processed successfully. Logs updated in logs/runs.jsonl")
        return 0

    except Exception as exc:
        print(f"Batch execution failed: {sanitize_log_value(exc)}", file=sys.stderr)
        return 1


def handle_clean_output(args: argparse.Namespace) -> int:
    """Remove generated files from one or all regional output directories."""
    try:
        project_root = get_project_root().resolve()
        output_root = project_root / "output"
        regions = (
            [validate_region_name(args.region)]
            if args.region
            else sorted(ALLOWED_REGIONS)
        )

        if not output_root.exists():
            print("Output is already clean (no output directory found).")
            return 0
        if output_root.is_symlink() or not output_root.is_dir():
            raise SecurityError("Output path must be a regular project directory.")

        removed_count = 0
        for region in regions:
            region_dir = output_root / region
            if not region_dir.exists():
                continue
            if region_dir.is_symlink() or not region_dir.is_dir():
                raise SecurityError(
                    f"Output path for region '{region}' must be a regular directory."
                )

            for entry in region_dir.iterdir():
                if entry.is_file() and not entry.is_symlink():
                    entry.unlink()
                    removed_count += 1

        scope = regions[0] if args.region else "all regions"
        print(f"Cleaned {removed_count} output file(s) for {scope}.")
        return 0

    except (OSError, SecurityError, ValueError) as exc:
        print(f"Output cleanup failed: {sanitize_log_value(exc)}", file=sys.stderr)
        return 1


def handle_clean_data(args: argparse.Namespace) -> int:
    """Remove binary AMA input files from the project data directory."""
    try:
        project_root = get_project_root().resolve()
        data_root = project_root / "data"

        if not data_root.exists():
            print("Data is already clean (no data directory found).")
            return 0
        if data_root.is_symlink() or not data_root.is_dir():
            raise SecurityError("Data path must be a regular project directory.")

        if args.file:
            file_path = get_safe_data_file(args.file)
            if file_path.suffix.lower() != ".ama":
                raise SecurityError("Only .ama files can be cleaned.")
            if not file_path.exists():
                print(f"AMA file is already clean (not found): {file_path.name}")
                return 0
            if file_path.is_symlink() or not file_path.is_file():
                raise SecurityError("AMA input path must be a regular file.")

            file_path.unlink()
            print(f"Cleaned 1 AMA file: {file_path.name}")
            return 0

        region = validate_region_name(args.region) if args.region else None
        removed_count = 0
        for entry in data_root.iterdir():
            if entry.suffix.lower() != ".ama" or not entry.is_file():
                continue
            if entry.is_symlink():
                raise SecurityError(f"Refusing to remove symlinked AMA file: {entry.name}")
            if region and not entry.name.lower().startswith(f"{region}_"):
                continue

            entry.unlink()
            removed_count += 1

        scope = region if region else "all regions"
        print(f"Cleaned {removed_count} AMA file(s) for {scope}.")
        return 0

    except (OSError, SecurityError, ValueError) as exc:
        print(f"Data cleanup failed: {sanitize_log_value(exc)}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser."""
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description="Mini PP42 - Telecom Call-Record Mediation Pipeline",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. generate
    gen_p = subparsers.add_parser(
        "generate", help="Synthesize binary AMA test data"
    )
    gen_p.add_argument(
        "--region",
        required=True,
        help="Target region (e.g. oregon, washington, utah)",
    )
    gen_p.add_argument(
        "--count",
        type=int,
        default=1000,
        help="Number of records to generate (default: 1000)",
    )
    gen_p.add_argument(
        "--error-rate",
        type=float,
        default=0.05,
        help="Fraction of flawed records to inject (default: 0.05)",
    )
    gen_p.add_argument(
        "--output",
        type=str,
        default=None,
        help="Optional explicit output file path",
    )
    gen_p.set_defaults(handler=handle_generate)

    # 2. run
    run_p = subparsers.add_parser("run", help="Process a single AMA file")
    run_p.add_argument(
        "--region",
        required=True,
        help="Region switch name (e.g. oregon)",
    )
    run_p.add_argument(
        "--file",
        required=True,
        help="Path to the binary .ama input file",
    )
    run_p.set_defaults(handler=handle_run)

    # 3. run-all
    run_all_p = subparsers.add_parser(
        "run-all", help="Execute mediation across all 7 regional switches"
    )
    run_all_p.set_defaults(handler=handle_run_all)

    # 4. clean-output
    clean_p = subparsers.add_parser(
        "clean-output", help="Remove generated files from regional output folders"
    )
    clean_p.add_argument(
        "--region",
        help="Clean only this region (omit to clean all regions)",
    )
    clean_p.set_defaults(handler=handle_clean_output)

    # 5. clean-data
    clean_data_p = subparsers.add_parser(
        "clean-data", aliases=["clear-ama"], help="Remove generated AMA input files"
    )
    clean_data_scope = clean_data_p.add_mutually_exclusive_group()
    clean_data_scope.add_argument(
        "--region",
        help="Clean only this region (omit to clean all regions)",
    )
    clean_data_scope.add_argument(
        "--file",
        help="Clean one exact .ama file inside the data folder",
    )
    clean_data_p.set_defaults(handler=handle_clean_data)

    return parser


def main() -> None:
    """Entry point."""
    parser = build_parser()
    args = parser.parse_args()
    exit_code = args.handler(args)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
