# Mini PP42 - Telecom Call-Record Mediation Pipeline

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Security: Bandit](https://img.shields.io/badge/security-bandit-green.svg)](https://github.com/PyCQA/bandit)
[![Dependencies: Pip-Audit](https://img.shields.io/badge/security-pip--audit-green.svg)](https://github.com/pypa/pip-audit)
[![Tests: Pytest](https://img.shields.io/badge/tests-pytest-brightgreen.svg)](https://pytest.org)

## Overview

**Mini PP42** is a secure, lightweight telecommunications billing mediation pipeline inspired by real-world Automatic Message Accounting (AMA) telecom switches. In production telecommunications environments, raw binary call records must be reliably ingested from switch hardware, validated against regional business rules, and dispatched to disparate downstream billing platforms.

Mini PP42 provides a robust, defense-in-depth mediation engine that:
1. **Synthesizes & Streams Binary AMA Records** using big-endian packed structs with strictly fictional North American numbering plan records (`NPA-555-01XX`).
2. **Validates All Input Untrusted-by-Default** against a deterministic 9-point rejection enum.
3. **Dynamically Routes Records** to format-specific destinations (`local.csv`, `toll.json`, `special.xml`, `rejects.csv`) with zero hardcoded routing logic in Python.
4. **Maintains Audit Integrity** by recording chunked SHA-256 digests and run telemetry into sanitized JSON lines (`logs/runs.jsonl`).
5. **Surfaces Metrics via a Local Streamlit Dashboard** featuring real-time regional reject-rate alerts, type breakdowns, and masked PII data inspection.

---

## Architecture Diagram

```mermaid
flowchart TD
    subgraph Ingestion ["1. Binary Switch Ingestion"]
        GEN["Generator (src/generator.py)"] -->|".ama Binary Stream"| RAW[".ama File (data/)"]
        RAW --> SEC_GUARD{"Security & DoS Guard"}
        SEC_GUARD -->|"File Size & Path OK"| PARSER["Parser (src/parser.py)"]
    end

    subgraph Validation ["2. Validation Engine"]
        PARSER -->|"Raw Unpacked Records"| VAL["Validator (src/validator.py)"]
        VAL -->|"Fails Specification"| REJ_RECORD["Rejection Categorizer"]
        VAL -->|"Passes Checks"| VAL_RECORD["Validated Record"]
    end

    subgraph Routing ["3. Dynamic Routing & Output"]
        CONFIG["config.yaml (yaml.safe_load)"] -.-> ROUTER["Router (src/router.py)"]
        VAL_RECORD --> ROUTER
        REJ_RECORD -->|"line, type, reason"| REJ_CSV["output/<region>/rejects.csv"]
        
        ROUTER -->|"local (CSV)"| OUT_CSV["output/<region>/local.csv"]
        ROUTER -->|"toll (JSON)"| OUT_JSON["output/<region>/toll.json"]
        ROUTER -->|"special (XML)"| OUT_XML["output/<region>/special.xml"]
    end

    subgraph AuditTelemetry ["4. Audit & Analytics"]
        ROUTER -->|"SHA-256, Duration, Counts"| AUDIT_LOG["logs/runs.jsonl"]
        AUDIT_LOG --> STATS["Stats Engine (src/stats.py)"]
        STATS --> DASHBOARD["Streamlit Dashboard (dashboard.py)"]
    end
```

---

## Binary Format Specification

Files are encoded in **big-endian** binary format:

### 1. File Header (8 Bytes)
Format string: `>4sHH`

| Field | Type | Size | Description |
| :--- | :--- | :--- | :--- |
| `magic` | `char[4]` | 4 bytes | Constant ASCII magic signature `b"MP42"` |
| `version` | `uint16` | 2 bytes | File specification format version (always `1`) |
| `region_code` | `uint16` | 2 bytes | Regional switch identifier (`1` to `7`) |

### 2. Call Record (32 Bytes per Record)
Format string: `>HB10s10sIIB`

| Field | Type | Size | Description |
| :--- | :--- | :--- | :--- |
| `record_type` | `uint16` | 2 bytes | `1` = Local, `2` = Toll, `3` = Special |
| `region_code` | `uint8` | 1 byte | Regional code matching header (`1` to `7`) |
| `calling_number` | `char[10]` | 10 bytes | 10 ASCII digits (`NPA-555-01XX`) |
| `called_number` | `char[10]` | 10 bytes | 10 ASCII digits (`NPA-555-01XX`) |
| `timestamp` | `uint32` | 4 bytes | Unix epoch timestamp (UTC seconds) |
| `duration_seconds` | `uint32` | 4 bytes | Call duration in seconds (max `86,400`) |
| `status` | `uint8` | 1 byte | `0` = Complete, `1` = Incomplete |

---

## Allowed Regional Switches

Mini PP42 enforces an immutable regional allow-list:

| Region Name | Code | Representative Area Codes |
| :--- | :--- | :--- |
| `washington` | `1` | 206, 509, 360, 425 |
| `oregon` | `2` | 503, 541, 971 |
| `colorado` | `3` | 303, 719, 970 |
| `utah` | `4` | 801, 435, 385 |
| `new_mexico` | `5` | 505, 575 |
| `eastern_north` | `6` | 212, 617, 215, 202 |
| `eastern_south` | `7` | 404, 305, 704, 615 |

---

## Setup and Quickstart

### Prerequisites
- Python 3.11 or higher
- Standard virtual environment recommended

### Installation
```bash
# Clone the repository
git clone https://github.com/username/mini-pp42.git
cd mini-pp42

# Install pinned dependencies
pip install -r requirements.txt
```

### Execution Commands

#### 1. Generate Synthetic Binary Test Data
```bash
# Generate 1,000 records for Oregon with 5% injected errors
python main.py generate --region oregon --count 1000 --error-rate 0.05
```

#### 2. Process a Single Regional File
```bash
# Ingest, validate, route, and audit a single file
python main.py run --region oregon --file data/oregon_batch.ama
```

#### 3. Run Multi-Regional Batch (All 7 Regions)
```bash
# Processes records across all 7 allowed regional switches
python main.py run-all
```

#### 4. Launch Analytics Dashboard
```bash
# Launches Streamlit bound strictly to 127.0.0.1
streamlit run dashboard.py
```

#### 5. Clean Generated Output
```bash
# Clear generated files from all regional output folders
python main.py clean-output

# Clear only one region's output
python main.py clean-output --region oregon
```

This removes files directly inside the selected `output/<region>/` folders.
It does not delete input files in `data/`, audit logs in `logs/`, or nested folders.

#### 6. Clean AMA Input Files
```bash
# Remove all .ama files from data/
python main.py clean-data

# Remove only one region's .ama files
python main.py clean-data --region oregon

# Remove one exact AMA file
python main.py clean-data --file oregon_batch.ama

# Alias for the data cleanup command
python main.py clear-ama --region oregon
```

This deletes matching regular `.ama` files directly inside `data/`.
It does not remove nested files, output files, or audit logs.

#### 7. Run Security Audits & Test Suite
```bash
# Run complete test suite (37+ tests)
pytest -v

# Run SAST security scanner for medium & high findings
bandit -ll -r src/ main.py dashboard.py

# Audit installed dependency vulnerabilities
pip-audit -r requirements.txt
```

---

## Dashboard Interface

The Streamlit dashboard binds to `127.0.0.1` and displays real-time telemetry from `logs/runs.jsonl`:

```
+-----------------------------------------------------------------------------------+
| 📞 Mini PP42 Telecom Mediation Dashboard                                          |
|                                                                                   |
|  CRITICAL REGIONAL ALERT: Oregon exceeds the allowed reject threshold of 10.0%  |
|                                                                                   |
| [ Total Processed: 7,000 ] [ Accepted: 6,650 ] [ Rejected: 350 ] [ Rate: 5.00% ]  |
|                                                                                   |
| +------------------------------------+  +---------------------------------------+ |
| |   Records by Type                 |  |   Top Error Reasons                  | |
| | Local   ██████████████ 2,210       |  | BAD_TIMESTAMP    ████████ 85          | |
| | Toll    █████████████  2,190       |  | BAD_CALLING_NUM  ███████  74          | |
| | Special ██████████████ 2,250       |  | REGION_MISMATCH  ██████   68          | |
| +------------------------------------+  +---------------------------------------+ |
|                                                                                   |
|   PII-Masked Sample Inspector (Output: Washington)                               |
| Line 1 | local | 206*****42 | 206*****88 | 1700000000 | 180s | Complete           |
+-----------------------------------------------------------------------------------+
```

*(Placeholder for dashboard screenshot: `docs/dashboard_screenshot.png`)*

---

## Security Considerations & Threat Modeling

Mini PP42 adheres to strict defensive programming principles implemented centrally in `src/security.py`:

| # | Threat / Attack Vector | Risk | Mitigation in Mini PP42 |
| :- | :--- | :--- | :--- |
| **1** | **Path Traversal** (`../`, escapes) | Unauthorized disk read/write outside target boundaries | `resolve_safe_path()` checks `.resolve().relative_to()`. Strict allow-list validates region folder names. |
| **2** | **Malformed Binary** | Process crash, segmentation fault, memory corruption | Exact length verified before unpacking. Catches `struct.error` and records `TRUNCATED_RECORD` instead of crashing. |
| **3** | **Denial of Service (DoS)** | Memory exhaustion via massive files or loops | Enforces `max_file_bytes` (50MB) and `max_records` (500,000) limits; streams records in chunked buffers (64KB). |
| **4** | **CSV Formula Injection** | Arbitrary command execution when CSVs open in Excel | `sanitize_csv_field()` prefixes dangerous formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`) with a single quote (`'`). |
| **5** | **XML Entity / Tag Injection** | Malicious XML parsing attacks or tag breakout | Built strictly using `xml.etree.ElementTree` serialization. Never uses raw string concatenation. |
| **6** | **PII & Data Leakage** | Telephone privacy violation in logs or dashboards | Numbers masked to `206*****42` via `mask_phone_number()`. Generator uses strictly fictional `555-01XX` numbers. |
| **7** | **Log Injection (CRLF)** | Forging audit logs or corrupting log viewers | `sanitize_log_value()` strips `\r`, `\n`, and non-printable ASCII control characters from all logged fields. |
| **8** | **Exposed Network Services** | Remote dashboard access by unauthorized hosts | Hard-bound to `127.0.0.1` in `.streamlit/config.toml` (`address = "127.0.0.1"`). |
| **9** | **Information Leakage in UI** | Server paths, tracebacks shown to dashboard users | UI code is enclosed in defensive error boundaries; traces route to secure `logs/dashboard.log` only. |
| **10**| **Tampering / Repudiation** | Modification of input batch files undetected | Computes chunked SHA-256 digest on ingestion and records the hash in `logs/runs.jsonl`. |
| **11**| **Insecure Permissions** | Read/write access by other system users | Output and log files created with restrictive POSIX `0o640` (`rw-r-----`) permissions. |
| **12**| **Sensitive File Exposure** | Accidentally committing data or environment secrets | Strict `.gitignore` excludes `data/`, `output/`, `logs/`, `.env`, and `__pycache__/`. |

---

## Validation Rejection Enum Reference

When a record violates switch specifications, it is written to `output/<region>/rejects.csv` with exactly one reason:

1. `UNKNOWN_TYPE`: Record type not recognized (valid: `1`=local, `2`=toll, `3`=special).
2. `BAD_CALLING_NUMBER`: Calling party number is not exactly 10 ASCII decimal digits.
3. `BAD_CALLED_NUMBER`: Called party number is not exactly 10 ASCII decimal digits.
4. `MISSING_FIELD`: Calling or called number is empty or whitespace-only.
5. `BAD_TIMESTAMP`: Timestamp is prior to 2000-01-01 UTC or in the future.
6. `DURATION_TOO_LONG`: Call duration exceeds maximum configured threshold (default `86,400s`).
7. `INVALID_STATUS`: Call status byte is neither `0` (complete) nor `1` (incomplete).
8. `REGION_MISMATCH`: Record region code differs from the 8-byte file header region code.
9. `TRUNCATED_RECORD`: Binary record buffer ended prematurely (< 32 bytes) or encountered struct decoding error.
