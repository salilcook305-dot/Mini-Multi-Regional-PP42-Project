"""Validation engine for Mini PP42 telecom call records.

Evaluates untrusted parsed records against switch specifications and regional
header metadata, returning exactly one reject reason from a fixed enum for any bad record.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum
from typing import Mapping

from src.parser import FileHeader, ParsedRecord
from src.security import REGION_CODE_TO_NAME

# Epoch timestamp for 2000-01-01 00:00:00 UTC
MIN_VALID_TIMESTAMP = 946684800

# Default maximum call duration (24 hours = 86,400 seconds)
DEFAULT_MAX_DURATION_SECONDS = 86400

# Mapping of record types to human-readable names
RECORD_TYPE_NAMES: Mapping[int, str] = {
    1: "local",
    2: "toll",
    3: "special",
}


class RejectReason(str, Enum):
    """Fixed enumeration of allowed rejection reasons."""

    UNKNOWN_TYPE = "UNKNOWN_TYPE"
    BAD_CALLING_NUMBER = "BAD_CALLING_NUMBER"
    BAD_CALLED_NUMBER = "BAD_CALLED_NUMBER"
    MISSING_FIELD = "MISSING_FIELD"
    BAD_TIMESTAMP = "BAD_TIMESTAMP"
    DURATION_TOO_LONG = "DURATION_TOO_LONG"
    INVALID_STATUS = "INVALID_STATUS"
    REGION_MISMATCH = "REGION_MISMATCH"
    TRUNCATED_RECORD = "TRUNCATED_RECORD"


@dataclass(frozen=True)
class ValidatedRecord:
    """A verified, trusted call record ready for routing."""

    line_number: int
    record_type: int
    record_type_name: str
    region_code: int
    region_name: str
    calling_number: str
    called_number: str
    timestamp: int
    duration_seconds: int
    status: int


@dataclass(frozen=True)
class RejectedRecord:
    """A rejected call record with its failure reason for rejects.csv."""

    line_number: int
    record_type: int
    reason: RejectReason


@dataclass(frozen=True)
class ValidationResult:
    """Outcome of validating a single call record."""

    is_valid: bool
    record: ValidatedRecord | None = None
    reject: RejectedRecord | None = None


def validate_record(
    record: ParsedRecord,
    header: FileHeader,
    max_duration_seconds: int = DEFAULT_MAX_DURATION_SECONDS,
    reference_time: int | None = None,
) -> ValidationResult:
    """Validate an untrusted parsed record against specification rules.

    Evaluates rules in deterministic sequence and returns exactly one reject reason
    on the first failure encountered.

    Args:
        record: The raw parsed record to evaluate.
        header: The verified file header containing the expected region.
        max_duration_seconds: Maximum allowed call length (default 86400).
        reference_time: Current UTC timestamp for future-date checking (defaults to time.time()).

    Returns:
        ValidationResult with either a ValidatedRecord or a RejectedRecord.
    """
    line_number = record.line_number
    rec_type = record.record_type

    # 1. TRUNCATED_RECORD: Corrupted bytes, struct error, or fewer than 32 bytes read
    if record.is_truncated or record.parse_error is not None:
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.TRUNCATED_RECORD,
            ),
        )

    # 2. REGION_MISMATCH: Record region does not match file header region
    if record.region_code != header.region_code or record.region_code not in REGION_CODE_TO_NAME:
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.REGION_MISMATCH,
            ),
        )

    # 3. UNKNOWN_TYPE: Record type must be 1 (local), 2 (toll), or 3 (special)
    if record.record_type not in RECORD_TYPE_NAMES:
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.UNKNOWN_TYPE,
            ),
        )

    calling = record.calling_number.strip()
    called = record.called_number.strip()

    # 4. MISSING_FIELD: Calling or called number is empty or whitespace-only
    if not calling or not called:
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.MISSING_FIELD,
            ),
        )

    # 5. BAD_CALLING_NUMBER: Must be exactly 10 ASCII decimal digits
    if len(calling) != 10 or not calling.isdigit():
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.BAD_CALLING_NUMBER,
            ),
        )

    # 6. BAD_CALLED_NUMBER: Must be exactly 10 ASCII decimal digits
    if len(called) != 10 or not called.isdigit():
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.BAD_CALLED_NUMBER,
            ),
        )

    # 7. BAD_TIMESTAMP: Before 2000-01-01 UTC or in the future
    current_ts = int(time.time()) if reference_time is None else reference_time
    # Allow 60 seconds tolerance for minor clock skew
    if record.timestamp < MIN_VALID_TIMESTAMP or record.timestamp > (current_ts + 60):
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.BAD_TIMESTAMP,
            ),
        )

    # 8. DURATION_TOO_LONG: Exceeds configured maximum duration
    if record.duration_seconds > max_duration_seconds:
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.DURATION_TOO_LONG,
            ),
        )

    # 9. INVALID_STATUS: Status must be 0 (complete) or 1 (incomplete)
    if record.status not in (0, 1):
        return ValidationResult(
            is_valid=False,
            reject=RejectedRecord(
                line_number=line_number,
                record_type=rec_type,
                reason=RejectReason.INVALID_STATUS,
            ),
        )

    # All validation checks passed: produce trusted ValidatedRecord
    validated = ValidatedRecord(
        line_number=line_number,
        record_type=rec_type,
        record_type_name=RECORD_TYPE_NAMES[rec_type],
        region_code=record.region_code,
        region_name=header.region_name,
        calling_number=calling,
        called_number=called,
        timestamp=record.timestamp,
        duration_seconds=record.duration_seconds,
        status=record.status,
    )

    return ValidationResult(is_valid=True, record=validated)
