"""Stream parser for binary AMA (.ama) telecom call record files.

Enforces Denial of Service protections (max file size, max records, chunked I/O)
and malformed binary safety (length verification, struct.error handling, no crashes).
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from src.generator import (
    HEADER_FORMAT,
    HEADER_SIZE,
    MAGIC_BYTES,
    RECORD_FORMAT,
    RECORD_SIZE,
)
from src.security import (
    REGION_CODE_TO_NAME,
    SecurityError,
    calculate_sha256,
)

# Standard safety limits to prevent Denial of Service (DoS) memory exhaustion
DEFAULT_MAX_FILE_BYTES: int = 50 * 1024 * 1024  # 50 MB limit
DEFAULT_MAX_RECORDS: int = 500_000  # Max records per file
READ_CHUNK_RECORDS: int = 2048  # Read buffer: 2048 * 32 bytes = 64 KB


@dataclass(frozen=True)
class FileHeader:
    """Parsed metadata from the 8-byte AMA file header."""

    magic: bytes
    version: int
    region_code: int
    region_name: str
    file_path: Path
    file_size: int
    file_sha256: str


@dataclass
class ParsedRecord:
    """An individual call record parsed from the binary stream."""

    line_number: int
    record_type: int
    region_code: int
    calling_number: str
    called_number: str
    timestamp: int
    duration_seconds: int
    status: int
    raw_bytes: bytes
    is_truncated: bool = False
    parse_error: str | None = None


def read_file_header(
    file_path: str | Path,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> FileHeader:
    """Read, inspect, and validate the 8-byte header of an AMA file.

    Guards against oversized files (DoS) and truncated or invalid headers.

    Args:
        file_path: Path to the .ama file.
        max_file_bytes: Maximum allowed file size in bytes.

    Returns:
        FileHeader containing validated header attributes.

    Raises:
        SecurityError: If file size exceeds max_file_bytes.
        ValueError: If file is smaller than 8 bytes or header contents are invalid.
    """
    path_obj = Path(file_path).resolve()
    if not path_obj.is_file():
        raise FileNotFoundError(f"File not found: {path_obj}")

    file_size = os.path.getsize(path_obj)
    if file_size > max_file_bytes:
        raise SecurityError(
            f"File size {file_size} bytes exceeds maximum allowed limit {max_file_bytes} bytes (DoS guard)."
        )

    if file_size < HEADER_SIZE:
        raise ValueError(
            f"File is truncated: {file_size} bytes is smaller than 8-byte header."
        )

    file_sha256 = calculate_sha256(path_obj)

    with path_obj.open("rb") as f:
        header_bytes = f.read(HEADER_SIZE)

    if len(header_bytes) < HEADER_SIZE:
        raise ValueError("Failed to read complete 8-byte header.")

    try:
        magic, version, region_code = struct.unpack(HEADER_FORMAT, header_bytes)
    except struct.error as exc:
        raise ValueError(f"Malformed binary header: {exc}") from exc

    if magic != MAGIC_BYTES:
        raise ValueError(f"Invalid magic bytes {magic!r}: expected {MAGIC_BYTES!r}.")

    if version != 1:
        raise ValueError(f"Unsupported AMA format version {version}: expected 1.")

    if region_code not in REGION_CODE_TO_NAME:
        raise ValueError(f"Invalid region code {region_code} in file header.")

    region_name = REGION_CODE_TO_NAME[region_code]

    return FileHeader(
        magic=magic,
        version=version,
        region_code=region_code,
        region_name=region_name,
        file_path=path_obj,
        file_size=file_size,
        file_sha256=file_sha256,
    )


def stream_records(
    file_path: str | Path,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> Iterator[ParsedRecord]:
    """Stream parsed records chunk-by-chunk from an AMA file.

    Safely unpacks each 32-byte record. Catches struct errors and handles
    truncated trailing records without crashing.

    Args:
        file_path: Path to the .ama file.
        max_records: Maximum records permitted (DoS defense).
        max_file_bytes: Maximum file size allowed in bytes.

    Yields:
        ParsedRecord instances for every record found in the file.

    Raises:
        SecurityError: If record count exceeds max_records.
    """
    # Validate header and get verified file path
    header = read_file_header(file_path, max_file_bytes=max_file_bytes)
    path_obj = header.file_path

    line_number = 0
    buffer_bytes = READ_CHUNK_RECORDS * RECORD_SIZE

    with path_obj.open("rb") as f:
        # Seek past the 8-byte header
        f.seek(HEADER_SIZE)

        carryover = b""

        while True:
            chunk = f.read(buffer_bytes)
            if not chunk and not carryover:
                break

            data = carryover + chunk
            carryover = b""
            offset = 0
            total_len = len(data)

            while offset + RECORD_SIZE <= total_len:
                line_number += 1
                if line_number > max_records:
                    raise SecurityError(
                        f"Record count exceeded maximum limit of {max_records} (DoS guard)."
                    )

                record_raw = data[offset : offset + RECORD_SIZE]
                offset += RECORD_SIZE

                try:
                    (
                        rec_type,
                        reg_code,
                        calling_b,
                        called_b,
                        ts,
                        duration,
                        status,
                    ) = struct.unpack(RECORD_FORMAT, record_raw)

                    calling_str = calling_b.decode("ascii", errors="replace")
                    called_str = called_b.decode("ascii", errors="replace")

                    yield ParsedRecord(
                        line_number=line_number,
                        record_type=rec_type,
                        region_code=reg_code,
                        calling_number=calling_str,
                        called_number=called_str,
                        timestamp=ts,
                        duration_seconds=duration,
                        status=status,
                        raw_bytes=record_raw,
                        is_truncated=False,
                    )

                except struct.error as exc:
                    # Never crash on malformed binary: yield record with parse error
                    yield ParsedRecord(
                        line_number=line_number,
                        record_type=0,
                        region_code=0,
                        calling_number="",
                        called_number="",
                        timestamp=0,
                        duration_seconds=0,
                        status=0,
                        raw_bytes=record_raw,
                        parse_error=f"Struct unpack error: {exc}",
                    )

            # Any trailing bytes fewer than 32 bytes
            remainder = data[offset:]
            if chunk:
                # More data may arrive on the next read chunk
                carryover = remainder
            else:
                # End of file reached with remaining leftover bytes -> Truncated record
                if remainder:
                    line_number += 1
                    yield ParsedRecord(
                        line_number=line_number,
                        record_type=0,
                        region_code=0,
                        calling_number="",
                        called_number="",
                        timestamp=0,
                        duration_seconds=0,
                        status=0,
                        raw_bytes=remainder,
                        is_truncated=True,
                    )
                break
