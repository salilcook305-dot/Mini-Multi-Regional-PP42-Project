"""Pytest configuration ensuring project root is in sys.path."""

import sys
from pathlib import Path

# Add project root directory to sys.path so 'src' is importable in all tests
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
