"""Comprehensive security test suite for Mini PP42 pipeline.

Verifies hardening against:
1. Path traversal attacks
2. Denial of service (oversized files, unbounded record streaming)
3. CSV formula injection attacks
4. XML entity and tag injection attacks
5. Log CRLF injection attacks
6. PII telephone number leakage
7. Restrictive file permissions
"""

from __future__ import annotations

import csv
import struct
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from src.generator import (
    HEADER_FORMAT,
    MAGIC_BYTES,
    pack_header,
    pack_record,
)
from src.parser import read_file_header, stream_records
from src.router import (
    write_records_csv,
    write_records_xml,
    write_rejects_csv,
)
from src.security import (
    ALLOWED_REGIONS,
    RESTRICTED_FILE_MODE,
    InvalidRegionError,
    PathTraversalError,
    SecurityError,
    calculate_sha256,
    get_safe_data_file,
    get_safe_output_dir,
    mask_phone_number,
    resolve_safe_path,
    sanitize_csv_field,
    sanitize_log_value,
    set_secure_file_permissions,
    validate_region_name,
)
from src.validator import RejectedRecord, RejectReason, ValidatedRecord


# ============================================================================
# 1. PATH TRAVERSAL ATTACK TESTS
# ============================================================================


def test_path_traversal_various_vectors() -> None:
    """Verify resistance to various path traversal attack strings."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        base = Path(tmp_dir) / "safe_box"
        base.mkdir()

        attack_vectors = [
            "../secret.txt",
            "../../etc/passwd",
            "subdir/../../escape.txt",
            "./../root.txt",
            "/absolute/forbidden/file",
        ]

        for vec in attack_vectors:
            with pytest.raises(PathTraversalError):
                resolve_safe_path(vec, base)


def test_region_allow_list_blocks_directory_escape() -> None:
    """Verify that region input cannot be used to craft path traversal payloads."""
    traversal_regions = [
        "../oregon",
        "oregon/../../",
        "../../etc/shadow",
        "oregon/subpath",
        "unknown_switch",
    ]
    for bad_reg in traversal_regions:
        with pytest.raises(InvalidRegionError):
            validate_region_name(bad_reg)

        with pytest.raises(InvalidRegionError):
            get_safe_output_dir(bad_reg)


# ============================================================================
# 2. DENIAL OF SERVICE (DoS) TESTS
# ============================================================================


def test_dos_file_size_exceeded() -> None:
    """Verify that files exceeding max_file_bytes are rejected immediately before reading."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        oversized = Path(tmp_dir) / "oversized.ama"
        # Write 200 bytes
        oversized.write_bytes(b"A" * 200)

        # Enforce max 100 bytes
        with pytest.raises(SecurityError, match="exceeds maximum allowed limit"):
            read_file_header(oversized, max_file_bytes=100)


def test_dos_record_count_exceeded() -> None:
    """Verify that stream terminates with SecurityError if record count exceeds max_records."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        ama = Path(tmp_dir) / "many_records.ama"
        with ama.open("wb") as f:
            f.write(pack_header(1))  # Washington
            for i in range(10):
                f.write(
                    pack_record(
                        record_type=1,
                        region_code=1,
                        calling_number="2065550111",
                        called_number="2065550122",
                        timestamp=1700000000,
                        duration_seconds=30,
                        status=0,
                    )
                )

        # Allow max 3 records
        with pytest.raises(SecurityError, match="Record count exceeded maximum limit"):
            list(stream_records(ama, max_records=3))


def test_truncated_header_does_not_crash() -> None:
    """Verify that truncated header (< 8 bytes) safely raises ValueError."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        tiny = Path(tmp_dir) / "tiny.ama"
        tiny.write_bytes(b"MP42")  # Only 4 bytes

        with pytest.raises(ValueError, match="smaller than 8-byte header"):
            read_file_header(tiny)


# ============================================================================
# 3. CSV FORMULA INJECTION TESTS
# ============================================================================


def test_csv_formula_injection_escaping() -> None:
    """Verify spreadsheet command injection payloads are escaped with single quote."""
    dangerous_payloads = [
        "=cmd|'/C calc'!A0",
        "+1234567890",
        "-2+3*cmd",
        "@SUM(A1:B10)",
        "\t=2+5",
        "\r=1+1",
    ]

    for payload in dangerous_payloads:
        escaped = sanitize_csv_field(payload)
        assert escaped.startswith("'")

    # Safe data is untouched
    assert sanitize_csv_field("2065550142") == "2065550142"
    assert sanitize_csv_field("local") == "local"


def test_csv_writers_apply_formula_escaping() -> None:
    """Verify that output CSV files contain properly escaped cells."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        out_csv = Path(tmp_dir) / "test.csv"

        # Record with formula injection payload in calling number
        rec = ValidatedRecord(
            line_number=1,
            record_type=1,
            record_type_name="local",
            region_code=1,
            region_name="washington",
            calling_number="=SUM(A1:A5)",
            called_number="2065550199",
            timestamp=1700000000,
            duration_seconds=60,
            status=0,
        )

        write_records_csv([rec], out_csv)

        with out_csv.open("r", encoding="utf-8") as f:
            content = f.read()
            assert "'=SUM(A1:A5)" in content

        # Also test rejects.csv
        rejects_csv = Path(tmp_dir) / "rejects.csv"
        rej = RejectedRecord(
            line_number=2,
            record_type=1,
            reason=RejectReason.BAD_CALLING_NUMBER,
        )
        write_rejects_csv([rej], rejects_csv)
        with rejects_csv.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            assert len(rows) == 1
            assert rows[0]["reason"] == "BAD_CALLING_NUMBER"


# ============================================================================
# 4. XML INJECTION TESTS
# ============================================================================


def test_xml_injection_escaped_by_etree() -> None:
    """Verify that malicious XML entity / tag injection payloads are neutralized."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        out_xml = Path(tmp_dir) / "test_inject.xml"

        malicious_string = "<injected><tag>test</tag>&evil;</injected>"

        rec = ValidatedRecord(
            line_number=1,
            record_type=3,
            record_type_name=malicious_string,
            region_code=1,
            region_name="washington",
            calling_number="2065550100",
            called_number="2065550199",
            timestamp=1700000000,
            duration_seconds=60,
            status=0,
        )

        write_records_xml([rec], out_xml)

        # Parse back with ElementTree: tags should NOT be parsed as child elements
        tree = ET.parse(out_xml)
        root = tree.getroot()
        rec_el = root.find("record")
        assert rec_el is not None

        # The injected tag must NOT exist as an XML node
        assert rec_el.find("injected") is None
        # Instead, it must be literal text content in record_type_name
        name_el = rec_el.find("record_type_name")
        assert name_el is not None
        assert name_el.text == malicious_string


# ============================================================================
# 5. LOG INJECTION (CRLF) TESTS
# ============================================================================


def test_log_crlf_injection_neutralized() -> None:
    """Verify carriage returns, line feeds, and ASCII control characters are stripped."""
    injection_payload = (
        "admin\r\n2026-11-14 [CRITICAL] Fake forged audit log entry\n"
    )
    cleaned = sanitize_log_value(injection_payload)

    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert "admin 2026-11-14 [CRITICAL] Fake forged audit log entry" == cleaned


# ============================================================================
# 6. PII MASKING TESTS
# ============================================================================


def test_pii_masking_comprehensive() -> None:
    """Verify PII phone number masking for various inputs."""
    # Standard 10-digit fictional numbers: keep first 3 and last 2
    assert mask_phone_number("2065550142") == "206*****42"
    assert mask_phone_number("5035550188") == "503*****88"
    assert mask_phone_number("4045550111") == "404*****11"

    # Edge cases
    assert mask_phone_number("1234567") == "123**67"
    assert mask_phone_number("1234") == "****"
    assert mask_phone_number("") == ""


# ============================================================================
# 7. PERMISSIONS & INTEGRITY TESTS
# ============================================================================


def test_restricted_file_mode_constant() -> None:
    """Verify RESTRICTED_FILE_MODE is octal 0o640 (rw-r-----)."""
    assert RESTRICTED_FILE_MODE == 0o640


def test_sha256_hash_verification() -> None:
    """Verify SHA-256 calculation matches hashlib on known payload."""
    import hashlib

    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(b"Mini PP42 Security Module Test")
        tmp_name = Path(f.name)

    try:
        expected = hashlib.sha256(b"Mini PP42 Security Module Test").hexdigest()
        assert calculate_sha256(tmp_name) == expected
    finally:
        tmp_name.unlink()
