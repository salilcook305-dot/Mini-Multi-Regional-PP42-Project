"""Security module for Mini PP42 telecom mediation pipeline.

Implements centralized security controls including path traversal prevention,
PII phone number masking, log injection defense, CSV formula injection defense,
file hashing, and safe file permission handling.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Mapping


# ============================================================================
# 1. FIXED REGION ALLOW-LIST
# ============================================================================

# Immutable mapping of allowed regional switches and their numeric codes (1-7).
ALLOWED_REGIONS: Mapping[str, int] = {
    "washington": 1,
    "oregon": 2,
    "colorado": 3,
    "utah": 4,
    "new_mexico": 5,
    "eastern_north": 6,
    "eastern_south": 7,
}

# Reverse mapping for numeric code to region name lookup.
REGION_CODE_TO_NAME: Mapping[int, str] = {
    code: name for name, code in ALLOWED_REGIONS.items()
}

# Restrictive file mode: Owner Read/Write (6), Group Read (4), Others None (0) -> 0o640
RESTRICTED_FILE_MODE = 0o640

# Characters that trigger spreadsheet formula execution when opened in Excel/Sheets.
DANGEROUS_CSV_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


# ============================================================================
# CUSTOM SECURITY EXCEPTIONS
# ============================================================================


class SecurityError(Exception):
    """Base exception for all security violations."""
    pass


class PathTraversalError(SecurityError):
    """Raised when an unauthorized file path escape attempt is detected."""
    pass


class InvalidRegionError(SecurityError):
    """Raised when an unapproved region name or code is supplied."""
    pass


# ============================================================================
# REGION VALIDATION
# ============================================================================


def validate_region_name(region_name: str) -> str:
    """Validate that a region name belongs to the fixed allow-list.

    Args:
        region_name: The region name string to check.

    Returns:
        The normalized (lowercased, stripped) region name.

    Raises:
        InvalidRegionError: If the region is not in the allow-list.
    """
    if not isinstance(region_name, str):
        raise InvalidRegionError("Region name must be a string.")

    cleaned_name = region_name.strip().lower()
    if cleaned_name not in ALLOWED_REGIONS:
        allowed = ", ".join(sorted(ALLOWED_REGIONS.keys()))
        raise InvalidRegionError(
            f"Region '{region_name}' is not allowed. Must be one of: {allowed}"
        )
    return cleaned_name


def validate_region_code(code: int) -> int:
    """Validate that a numeric region code is valid (1-7).

    Args:
        code: Numeric region code to check.

    Returns:
        The validated integer code.

    Raises:
        InvalidRegionError: If code is not an integer in 1..7.
    """
    if not isinstance(code, int) or code not in REGION_CODE_TO_NAME:
        raise InvalidRegionError(f"Region code {code} is invalid. Allowed: 1-7.")
    return code


# ============================================================================
# PATH TRAVERSAL DEFENSE
# ============================================================================


def resolve_safe_path(target_path: str | Path, base_dir: str | Path) -> Path:
    """Resolve a path and ensure it strictly stays inside an approved base directory.

    Guards against directory traversal attacks like '../' or absolute path escaping.

    Args:
        target_path: The file or directory path requested.
        base_dir: The directory that must contain the resolved target path.

    Returns:
        A resolved, canonical Path guaranteed to be inside base_dir.

    Raises:
        PathTraversalError: If the resolved path escapes base_dir.
    """
    base_resolved = Path(base_dir).resolve()
    target_resolved = Path(base_resolved / target_path).resolve() if not Path(target_path).is_absolute() else Path(target_path).resolve()

    try:
        # relative_to will raise ValueError if target_resolved is not inside base_resolved
        target_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise PathTraversalError(
            f"Access denied: path '{target_path}' escapes approved directory '{base_dir}'."
        ) from exc

    return target_resolved


def get_project_root() -> Path:
    """Return the absolute Path of the project root directory."""
    # This file is in src/security.py, so parent of src/ is the project root.
    return Path(__file__).resolve().parent.parent


def get_safe_data_file(filename: str | Path) -> Path:
    """Safely resolve an input file inside the project's data/ directory.

    Args:
        filename: Relative file path or filename within data/.

    Returns:
        Canonical Path guaranteed to reside inside data/.
    """
    project_root = get_project_root()
    data_dir = (project_root / "data").resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    return resolve_safe_path(filename, data_dir)


def get_safe_output_dir(region_name: str) -> Path:
    """Safely obtain and create the output directory for an approved region.

    Args:
        region_name: Valid region name from the allow-list.

    Returns:
        Canonical Path to output/<region>/.
    """
    validated_region = validate_region_name(region_name)
    project_root = get_project_root()
    output_base = (project_root / "output").resolve()
    output_base.mkdir(parents=True, exist_ok=True)

    region_output = (output_base / validated_region).resolve()
    region_output.mkdir(parents=True, exist_ok=True)
    return region_output


# ============================================================================
# PII MASKING
# ============================================================================


def mask_phone_number(phone_number: str) -> str:
    """Mask a 10-digit phone number for logs and dashboards.

    Keeps the first 3 digits and the last 2 digits, masking the middle 5:
    e.g. '2065550142' becomes '206*****42'.

    Args:
        phone_number: The raw phone number string.

    Returns:
        The masked string. If the input is not at least 5 characters, masks all.
    """
    if not isinstance(phone_number, str):
        phone_number = str(phone_number)

    cleaned = phone_number.strip()
    if len(cleaned) == 10:
        return f"{cleaned[:3]}*****{cleaned[-2:]}"
    elif len(cleaned) >= 5:
        # Best-effort mask for non-standard lengths: keep first 3 and last 2
        middle_count = len(cleaned) - 5
        return f"{cleaned[:3]}{'*' * middle_count}{cleaned[-2:]}"
    else:
        # Too short to safely show partial digits
        return "*" * len(cleaned)


# ============================================================================
# LOG INJECTION DEFENSE
# ============================================================================


def sanitize_log_value(value: object) -> str:
    """Sanitize a value before logging to prevent CRLF log injection.

    Strips carriage returns, newlines, and non-printable control characters.

    Args:
        value: Any object or string to be logged.

    Returns:
        A clean single-line string with control characters removed.
    """
    text = str(value)
    # Remove ASCII control characters (0-31 and 127) except regular space
    cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", text)
    # Collapse multiple spaces into one and strip edges
    return " ".join(cleaned.split())


# ============================================================================
# CSV FORMULA INJECTION DEFENSE
# ============================================================================


def sanitize_csv_field(value: object) -> str:
    """Sanitize a field before writing to CSV to prevent formula injection.

    If a text field begins with '=', '+', '-', '@', prefix it with a single quote.

    Args:
        value: The cell value to sanitize.

    Returns:
        Sanitized string safe for CSV export.
    """
    if value is None:
        return ""

    text = str(value)
    # If the text starts with any dangerous spreadsheet formula character, prefix with single quote
    if text.startswith(DANGEROUS_CSV_PREFIXES):
        return f"'{text}"
    return text


# ============================================================================
# FILE INTEGRITY (SHA-256)
# ============================================================================


def calculate_sha256(file_path: str | Path, chunk_size: int = 65536) -> str:
    """Calculate the SHA-256 hash of a file safely using chunked streaming.

    Prevents memory exhaustion by not loading entire files into memory.

    Args:
        file_path: Path to the target file.
        chunk_size: Size of read buffer in bytes (default 64 KB).

    Returns:
        Hexadecimal SHA-256 digest string.
    """
    hasher = hashlib.sha256()
    path_obj = Path(file_path)

    with path_obj.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)

    return hasher.hexdigest()


# ============================================================================
# RESTRICTIVE FILE PERMISSIONS
# ============================================================================


def set_secure_file_permissions(file_path: str | Path) -> None:
    """Apply restrictive permissions (0o640: rw-r-----) to a file.

    On POSIX systems, this limits access to owner read/write and group read.
    On Windows, this is applied safely without raising errors.

    Args:
        file_path: Path to the file to secure.
    """
    path_obj = Path(file_path)
    if path_obj.exists():
        try:
            os.chmod(path_obj, RESTRICTED_FILE_MODE)
        except OSError:
            # On some Windows filesystems or virtual environments, chmod has limited effect
            pass
