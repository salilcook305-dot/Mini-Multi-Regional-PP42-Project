"""Unit tests for src/parser.py and src/generator.py."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
import pytest

from src.generator import (
    HEADER_FORMAT,
    MAGIC_BYTES,
    RECORD_SIZE,
    generate_ama_file,
    generate_fictional_number,
    pack_header,
    pack_record,
)
from src.parser import (
    ParsedRecord,
    read_file_header,
    stream_records,
)
from src.security import SecurityError


def test_fictional_numbers_strict_format() -> None:
    """Verify that all generated phone numbers use exchange 555 and lines 0100-0199."""
    for _ in range(50):
        number = generate_fictional_number("washington")
        assert len(number) == 10
        assert number.isdigit()
        # Area code is 3 digits
        assert number[3:6] == "555"
        # Line number is 0100..0199
        line_num = int(number[6:])
        assert 100 <= line_num <= 199


def test_generate_and_parse_clean_file() -> None:
    """Verify end-to-end generation and parsing of clean .ama files."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_file = Path(tmp_dir) / "test_clean.ama"
        count = 10
        generate_ama_file(
            region_name="oregon",
            count=count,
            error_rate=0.0,
            output_path=test_file,
            seed=42,
        )

        # 1. Test header
        header = read_file_header(test_file)
        assert header.magic == MAGIC_BYTES
        assert header.version == 1
        assert header.region_code == 2
        assert header.region_name == "oregon"
        assert header.file_size == 8 + (count * RECORD_SIZE)
        assert len(header.file_sha256) == 64

        # 2. Test record streaming
        records = list(stream_records(test_file))
        assert len(records) == count

        for idx, rec in enumerate(records, start=1):
            assert isinstance(rec, ParsedRecord)
            assert rec.line_number == idx
            assert rec.region_code == 2
            assert rec.record_type in (1, 2, 3)
            assert len(rec.calling_number) == 10
            assert len(rec.called_number) == 10
            assert rec.duration_seconds > 0
            assert rec.status in (0, 1)
            assert not rec.is_truncated
            assert rec.parse_error is None


def test_parser_truncated_record() -> None:
    """Verify parser catches truncated records (< 32 bytes) without crashing."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_file = Path(tmp_dir) / "test_truncated.ama"
        with test_file.open("wb") as f:
            # 8-byte header (region 3 = colorado)
            f.write(pack_header(3))
            # 1 complete 32-byte record
            f.write(
                pack_record(
                    record_type=1,
                    region_code=3,
                    calling_number="3035550110",
                    called_number="3035550120",
                    timestamp=1700000000,
                    duration_seconds=120,
                    status=0,
                )
            )
            # 12 truncated bytes (fewer than 32 bytes)
            f.write(b"SHORT_BYTES!")

        records = list(stream_records(test_file))
        assert len(records) == 2

        # First record is complete
        assert not records[0].is_truncated
        assert records[0].calling_number == "3035550110"

        # Second record is detected as truncated
        assert records[1].is_truncated
        assert records[1].raw_bytes == b"SHORT_BYTES!"


def test_parser_truncated_header() -> None:
    """Verify parser rejects a file smaller than 8 bytes."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_file = Path(tmp_dir) / "tiny.ama"
        test_file.write_bytes(b"1234")  # Only 4 bytes

        with pytest.raises(ValueError, match="smaller than 8-byte header"):
            read_file_header(test_file)


def test_parser_invalid_magic_and_version() -> None:
    """Verify parser enforces magic b'MP42' and version 1."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        bad_magic_file = Path(tmp_dir) / "bad_magic.ama"
        bad_magic_file.write_bytes(struct.pack(HEADER_FORMAT, b"BAD!", 1, 1))

        with pytest.raises(ValueError, match="Invalid magic bytes"):
            read_file_header(bad_magic_file)

        bad_version_file = Path(tmp_dir) / "bad_version.ama"
        bad_version_file.write_bytes(struct.pack(HEADER_FORMAT, MAGIC_BYTES, 2, 1))

        with pytest.raises(ValueError, match="Unsupported AMA format version"):
            read_file_header(bad_version_file)


def test_parser_dos_size_limit() -> None:
    """Verify DoS limit on maximum file size."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_file = Path(tmp_dir) / "size_test.ama"
        generate_ama_file(
            region_name="utah",
            count=5,
            error_rate=0.0,
            output_path=test_file,
        )

        # File size is 8 + 5*32 = 168 bytes. Set max_file_bytes = 100.
        with pytest.raises(SecurityError, match="exceeds maximum allowed limit"):
            read_file_header(test_file, max_file_bytes=100)


def test_parser_dos_record_count_limit() -> None:
    """Verify DoS limit on maximum record count."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_file = Path(tmp_dir) / "count_test.ama"
        generate_ama_file(
            region_name="new_mexico",
            count=10,
            error_rate=0.0,
            output_path=test_file,
        )

        # Enforce max_records = 3
        with pytest.raises(SecurityError, match="Record count exceeded maximum limit"):
            list(stream_records(test_file, max_records=3))
