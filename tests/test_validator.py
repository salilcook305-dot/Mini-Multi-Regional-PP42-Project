"""Unit tests for src/validator.py."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from src.generator import (
    ERROR_TYPES,
    generate_ama_file,
    generate_corrupt_record_bytes,
    pack_header,
)
from src.parser import FileHeader, ParsedRecord, stream_records
from src.validator import (
    RejectReason,
    validate_record,
)


def _make_dummy_header(region_code: int = 2, region_name: str = "oregon") -> FileHeader:
    """Helper to create a dummy FileHeader for unit tests."""
    return FileHeader(
        magic=b"MP42",
        version=1,
        region_code=region_code,
        region_name=region_name,
        file_path=Path("/dummy/test.ama"),
        file_size=328,
        file_sha256="0" * 64,
    )


def test_validate_clean_record() -> None:
    """Verify that a compliant record validates successfully."""
    header = _make_dummy_header(region_code=2, region_name="oregon")
    now_ts = int(time.time()) - 300

    rec = ParsedRecord(
        line_number=1,
        record_type=1,
        region_code=2,
        calling_number="5035550110",
        called_number="5035550120",
        timestamp=now_ts,
        duration_seconds=180,
        status=0,
        raw_bytes=b"x" * 32,
    )

    result = validate_record(rec, header)
    assert result.is_valid is True
    assert result.reject is None
    assert result.record is not None
    assert result.record.line_number == 1
    assert result.record.record_type_name == "local"
    assert result.record.calling_number == "5035550110"
    assert result.record.called_number == "5035550120"


def test_reject_truncated_record() -> None:
    """Verify TRUNCATED_RECORD rejection."""
    header = _make_dummy_header()
    rec = ParsedRecord(
        line_number=5,
        record_type=0,
        region_code=0,
        calling_number="",
        called_number="",
        timestamp=0,
        duration_seconds=0,
        status=0,
        raw_bytes=b"truncated",
        is_truncated=True,
    )

    result = validate_record(rec, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.TRUNCATED_RECORD
    assert result.reject.line_number == 5


def test_reject_region_mismatch() -> None:
    """Verify REGION_MISMATCH rejection when record region differs from file header."""
    header = _make_dummy_header(region_code=2, region_name="oregon")
    rec = ParsedRecord(
        line_number=2,
        record_type=1,
        region_code=1,  # Washington instead of Oregon
        calling_number="2065550110",
        called_number="2065550120",
        timestamp=int(time.time()) - 100,
        duration_seconds=60,
        status=0,
        raw_bytes=b"x" * 32,
    )

    result = validate_record(rec, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.REGION_MISMATCH


def test_reject_unknown_type() -> None:
    """Verify UNKNOWN_TYPE rejection when record_type is not 1, 2, or 3."""
    header = _make_dummy_header(region_code=2)
    rec = ParsedRecord(
        line_number=3,
        record_type=99,
        region_code=2,
        calling_number="5035550110",
        called_number="5035550120",
        timestamp=int(time.time()) - 100,
        duration_seconds=60,
        status=0,
        raw_bytes=b"x" * 32,
    )

    result = validate_record(rec, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.UNKNOWN_TYPE


def test_reject_missing_field() -> None:
    """Verify MISSING_FIELD rejection when phone numbers are empty or whitespace."""
    header = _make_dummy_header(region_code=2)
    rec = ParsedRecord(
        line_number=4,
        record_type=1,
        region_code=2,
        calling_number="          ",
        called_number="5035550120",
        timestamp=int(time.time()) - 100,
        duration_seconds=60,
        status=0,
        raw_bytes=b"x" * 32,
    )

    result = validate_record(rec, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.MISSING_FIELD


def test_reject_bad_calling_and_called_numbers() -> None:
    """Verify BAD_CALLING_NUMBER and BAD_CALLED_NUMBER rejections."""
    header = _make_dummy_header(region_code=2)
    now_ts = int(time.time()) - 100

    # Bad calling number (non-digits)
    rec_bad_calling = ParsedRecord(
        line_number=5,
        record_type=1,
        region_code=2,
        calling_number="503555ABCD",
        called_number="5035550120",
        timestamp=now_ts,
        duration_seconds=60,
        status=0,
        raw_bytes=b"x" * 32,
    )
    result = validate_record(rec_bad_calling, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.BAD_CALLING_NUMBER

    # Bad called number (wrong length)
    rec_bad_called = ParsedRecord(
        line_number=6,
        record_type=1,
        region_code=2,
        calling_number="5035550110",
        called_number="503",
        timestamp=now_ts,
        duration_seconds=60,
        status=0,
        raw_bytes=b"x" * 32,
    )
    result = validate_record(rec_bad_called, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.BAD_CALLED_NUMBER


def test_reject_bad_timestamp() -> None:
    """Verify BAD_TIMESTAMP rejection (before 2000-01-01 or future)."""
    header = _make_dummy_header(region_code=2)

    # Ancient timestamp: 1995-01-01
    rec_past = ParsedRecord(
        line_number=7,
        record_type=1,
        region_code=2,
        calling_number="5035550110",
        called_number="5035550120",
        timestamp=788918400,
        duration_seconds=60,
        status=0,
        raw_bytes=b"x" * 32,
    )
    result = validate_record(rec_past, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.BAD_TIMESTAMP

    # Far future timestamp: 2038
    rec_future = ParsedRecord(
        line_number=8,
        record_type=1,
        region_code=2,
        calling_number="5035550110",
        called_number="5035550120",
        timestamp=2147483600,
        duration_seconds=60,
        status=0,
        raw_bytes=b"x" * 32,
    )
    result = validate_record(rec_future, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.BAD_TIMESTAMP


def test_reject_duration_too_long() -> None:
    """Verify DURATION_TOO_LONG rejection when call exceeds max seconds."""
    header = _make_dummy_header(region_code=2)
    rec = ParsedRecord(
        line_number=9,
        record_type=1,
        region_code=2,
        calling_number="5035550110",
        called_number="5035550120",
        timestamp=int(time.time()) - 200,
        duration_seconds=100000,  # Exceeds default 86400
        status=0,
        raw_bytes=b"x" * 32,
    )

    result = validate_record(rec, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.DURATION_TOO_LONG


def test_reject_invalid_status() -> None:
    """Verify INVALID_STATUS rejection when status is not 0 or 1."""
    header = _make_dummy_header(region_code=2)
    rec = ParsedRecord(
        line_number=10,
        record_type=1,
        region_code=2,
        calling_number="5035550110",
        called_number="5035550120",
        timestamp=int(time.time()) - 100,
        duration_seconds=60,
        status=5,  # Only 0 or 1 allowed
        raw_bytes=b"x" * 32,
    )

    result = validate_record(rec, header)
    assert result.is_valid is False
    assert result.reject is not None
    assert result.reject.reason == RejectReason.INVALID_STATUS


def test_all_injected_error_types_are_caught() -> None:
    """Verify that every single error type produced by generator is accurately caught by validator."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_file = Path(tmp_dir) / "all_errors.ama"

        # Generate a file containing each corrupt record type sequentially
        with test_file.open("wb") as f:
            f.write(pack_header(2))  # Oregon
            for err in ERROR_TYPES:
                f.write(generate_corrupt_record_bytes(err, "oregon", 2))

        header = _make_dummy_header(region_code=2, region_name="oregon")
        caught_reasons: list[str] = []

        for rec in stream_records(test_file):
            res = validate_record(rec, header)
            assert res.is_valid is False
            assert res.reject is not None
            caught_reasons.append(res.reject.reason.value)

        # Every error type must be detected
        for err in ERROR_TYPES:
            assert err in caught_reasons
