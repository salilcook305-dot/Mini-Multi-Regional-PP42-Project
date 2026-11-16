"""Synthetic AMA binary call record generator for Mini PP42.

Generates big-endian binary AMA (.ama) files compliant with switch specifications:
- 8-byte file header: struct '>4sHH' (magic b'MP42', version 1, region_code 1-7)
- 32-byte records: struct '>HB10s10sIIB'
  (type, region, calling_number, called_number, timestamp, duration, status)

All generated phone numbers strictly follow fictional exchange 555 and lines 0100-0199.
Supports systematic injection of every error type recognized by the validator.
"""

from __future__ import annotations

import random
import struct
import time
from pathlib import Path
from typing import Sequence

from src.security import (
    ALLOWED_REGIONS,
    get_safe_data_file,
    set_secure_file_permissions,
    validate_region_name,
)

# Binary format strings (Big-Endian)
HEADER_FORMAT = ">4sHH"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 8 bytes
MAGIC_BYTES = b"MP42"
FORMAT_VERSION = 1

RECORD_FORMAT = ">HB10s10sIIB"
RECORD_SIZE = struct.calcsize(RECORD_FORMAT)  # 32 bytes

# Record types: 1=local, 2=toll, 3=special
RECORD_TYPE_LOCAL = 1
RECORD_TYPE_TOLL = 2
RECORD_TYPE_SPECIAL = 3
VALID_RECORD_TYPES = (RECORD_TYPE_LOCAL, RECORD_TYPE_TOLL, RECORD_TYPE_SPECIAL)

# Status codes: 0=complete, 1=incomplete
STATUS_COMPLETE = 0
STATUS_INCOMPLETE = 1
VALID_STATUSES = (STATUS_COMPLETE, STATUS_INCOMPLETE)

# Representative North American Area Codes by region (fictional number prefix)
REGION_AREA_CODES: dict[str, list[int]] = {
    "washington": [206, 509, 360, 425],
    "oregon": [503, 541, 971],
    "colorado": [303, 719, 970],
    "utah": [801, 435, 385],
    "new_mexico": [505, 575],
    "eastern_north": [212, 617, 215, 202],
    "eastern_south": [404, 305, 704, 615],
}

# The 9 validation error categories that can be injected for testing
ERROR_TYPES = [
    "UNKNOWN_TYPE",
    "BAD_CALLING_NUMBER",
    "BAD_CALLED_NUMBER",
    "MISSING_FIELD",
    "BAD_TIMESTAMP",
    "DURATION_TOO_LONG",
    "INVALID_STATUS",
    "REGION_MISMATCH",
    "TRUNCATED_RECORD",
]


def generate_fictional_number(region_name: str | None = None) -> str:
    """Generate a strictly fictional 10-digit phone number.

    Format: [3-digit area code] + 555 + [0100-0199 line number]
    Example: '2065550142'

    Args:
        region_name: Optional region name to select an area code from.

    Returns:
        A 10-character ASCII digit string.
    """
    if region_name and region_name in REGION_AREA_CODES:
        area_code = random.choice(REGION_AREA_CODES[region_name])
    else:
        # Default fallback to Seattle/Pacific NW area code
        area_code = 206

    # Line number strictly in 0100..0199
    line_number = random.randint(100, 199)
    return f"{area_code:03d}5550{line_number:03d}"[-10:]


def pack_header(region_code: int) -> bytes:
    """Pack the 8-byte file header.

    Format: '>4sHH' (magic 'MP42', version 1, region_code).

    Args:
        region_code: Integer region code (1-7).

    Returns:
        8 packed bytes.
    """
    return struct.pack(HEADER_FORMAT, MAGIC_BYTES, FORMAT_VERSION, region_code)


def pack_record(
    record_type: int,
    region_code: int,
    calling_number: str | bytes,
    called_number: str | bytes,
    timestamp: int,
    duration_seconds: int,
    status: int,
) -> bytes:
    """Pack a single 32-byte call record.

    Format: '>HB10s10sIIB'

    Args:
        record_type: 1=local, 2=toll, 3=special.
        region_code: 1-7.
        calling_number: 10-character string or 10-byte ASCII sequence.
        called_number: 10-character string or 10-byte ASCII sequence.
        timestamp: Unix timestamp in seconds (UTC).
        duration_seconds: Call duration in seconds.
        status: 0=complete, 1=incomplete.

    Returns:
        32 packed bytes.
    """
    calling_bytes = (
        calling_number.encode("ascii", errors="replace")
        if isinstance(calling_number, str)
        else calling_number
    )
    called_bytes = (
        called_number.encode("ascii", errors="replace")
        if isinstance(called_number, str)
        else called_number
    )

    # Pad or slice to exactly 10 bytes
    calling_bytes = calling_bytes[:10].ljust(10, b" ")
    called_bytes = called_bytes[:10].ljust(10, b" ")

    return struct.pack(
        RECORD_FORMAT,
        record_type,
        region_code,
        calling_bytes,
        called_bytes,
        timestamp,
        duration_seconds,
        status,
    )


def generate_clean_record_bytes(region_name: str, region_code: int) -> bytes:
    """Create a fully valid 32-byte call record.

    Args:
        region_name: Canonical region name.
        region_code: Numeric region code (1-7).

    Returns:
        32 packed bytes representing a clean call record.
    """
    record_type = random.choice(VALID_RECORD_TYPES)
    calling_num = generate_fictional_number(region_name)
    called_num = generate_fictional_number(region_name)

    # Generate a realistic recent UTC timestamp (within past 30 days)
    now_ts = int(time.time())
    timestamp = now_ts - random.randint(60, 30 * 86400)

    # Duration between 1 and 3600 seconds
    duration_seconds = random.randint(1, 3600)
    status = random.choice(VALID_STATUSES)

    return pack_record(
        record_type=record_type,
        region_code=region_code,
        calling_number=calling_num,
        called_number=called_num,
        timestamp=timestamp,
        duration_seconds=duration_seconds,
        status=status,
    )


def generate_corrupt_record_bytes(
    error_type: str, region_name: str, region_code: int
) -> bytes:
    """Inject a specific deliberate error into a record for testing.

    Args:
        error_type: One of the 9 error categories.
        region_name: Canonical region name.
        region_code: Numeric region code (1-7).

    Returns:
        Bytes representing the flawed record (typically 32 bytes, or fewer for truncation).
    """
    # Start with valid baseline values
    rec_type = random.choice(VALID_RECORD_TYPES)
    rec_region = region_code
    calling_num = generate_fictional_number(region_name)
    called_num = generate_fictional_number(region_name)
    now_ts = int(time.time())
    timestamp = now_ts - random.randint(60, 86400)
    duration = random.randint(5, 600)
    status = STATUS_COMPLETE

    if error_type == "UNKNOWN_TYPE":
        rec_type = 99  # Invalid record type (allowed: 1, 2, 3)

    elif error_type == "BAD_CALLING_NUMBER":
        calling_num = "206555ABCD"  # Non-digit characters

    elif error_type == "BAD_CALLED_NUMBER":
        called_num = "503555999Z"  # Non-digit character

    elif error_type == "MISSING_FIELD":
        calling_num = "          "  # All spaces / missing field

    elif error_type == "BAD_TIMESTAMP":
        # Alternates between ancient date (1990) or future date (2035)
        if random.random() < 0.5:
            timestamp = 631152000  # 1990-01-01 (before 2000-01-01)
        else:
            timestamp = 2051222400  # 2035-01-01 (future timestamp)

    elif error_type == "DURATION_TOO_LONG":
        duration = 100000  # Exceeds max allowed duration (86400s)

    elif error_type == "INVALID_STATUS":
        status = 9  # Invalid status (allowed: 0, 1)

    elif error_type == "REGION_MISMATCH":
        # Choose a region code different from the header region
        rec_region = 1 if region_code != 1 else 2

    elif error_type == "TRUNCATED_RECORD":
        # Return fewer than 32 bytes (e.g. 15 bytes) to simulate unexpected EOF
        packed = pack_record(
            rec_type, rec_region, calling_num, called_num, timestamp, duration, status
        )
        return packed[:15]

    return pack_record(
        rec_type, rec_region, calling_num, called_num, timestamp, duration, status
    )


def generate_ama_file(
    region_name: str,
    count: int = 1000,
    error_rate: float = 0.05,
    output_path: Path | str | None = None,
    seed: int | None = None,
) -> Path:
    """Generate a synthetic .ama binary call record file.

    Args:
        region_name: Target region name from the allow-list.
        count: Total number of records to generate.
        error_rate: Fraction of records to inject errors into (0.0 to 1.0).
        output_path: Optional explicit output path; defaults to data/<region>_<timestamp>.ama.
        seed: Optional random seed for reproducible test generation.

    Returns:
        Path to the generated .ama file.
    """
    if seed is not None:
        random.seed(seed)

    canonical_region = validate_region_name(region_name)
    region_code = ALLOWED_REGIONS[canonical_region]

    if output_path is None:
        filename = f"{canonical_region}_{int(time.time())}.ama"
        target_file = get_safe_data_file(filename)
    else:
        target_file = Path(output_path).resolve()

    target_file.parent.mkdir(parents=True, exist_ok=True)

    # Determine how many errors to inject
    error_count = int(round(count * max(0.0, min(1.0, error_rate))))
    error_indices = set(random.sample(range(count), error_count)) if error_count > 0 else set()

    # Distribute error types evenly across the injected error indices
    error_cycler: list[str] = []
    while len(error_cycler) < error_count:
        error_cycler.extend(ERROR_TYPES)
    error_cycler = error_cycler[:error_count]

    # In a binary stream without record delimiters, a truncated record (<32 bytes)
    # simulates unexpected EOF and must be the final record in the file so preceding
    # records maintain proper 32-byte struct alignment.
    if "TRUNCATED_RECORD" in error_cycler and count > 0:
        # Keep only one TRUNCATED_RECORD at the end; replace any earlier ones with UNKNOWN_TYPE
        error_cycler = [
            err if err != "TRUNCATED_RECORD" else "UNKNOWN_TYPE"
            for err in error_cycler
        ]
        error_cycler[-1] = "TRUNCATED_RECORD"

        # Ensure the final record (count - 1) is an error index
        if (count - 1) not in error_indices and error_indices:
            first_idx = min(error_indices)
            error_indices.remove(first_idx)
            error_indices.add(count - 1)

    # Sort error indices so the last error index corresponds to the last record
    sorted_error_indices = sorted(error_indices)
    index_to_error = dict(zip(sorted_error_indices, error_cycler))

    with target_file.open("wb") as f:
        # 1. Write the 8-byte file header
        f.write(pack_header(region_code))

        # 2. Write the records
        for i in range(count):
            if i in index_to_error:
                err = index_to_error[i]
                record_bytes = generate_corrupt_record_bytes(
                    err, canonical_region, region_code
                )
            else:
                record_bytes = generate_clean_record_bytes(
                    canonical_region, region_code
                )
            f.write(record_bytes)

    # Enforce secure file permissions (0o640)
    set_secure_file_permissions(target_file)
    return target_file
