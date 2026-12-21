"""hollowtype - invisible-character auditor for AI-agent instruction files.

Public API:

    from hollowtype import scan_text, scan_bytes, scan_file, scan_paths, clean_text

Everything runs offline, stdlib only, and never raises on attacker-controlled
input - problems become structured findings or skipped entries.
"""

from .detectors import FileReport, Finding, scan_bytes, scan_text
from .clean import CleanResult, clean_text
from .scanner import (DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES,
                     DEFAULT_MAX_TOTAL_BYTES, ScanResult, SkippedEntry,
                     scan_file, scan_paths)

__version__ = "1.0.0"
__all__ = [
    "scan_text", "scan_bytes", "scan_file", "scan_paths",
    "clean_text", "FileReport", "Finding", "CleanResult",
    "ScanResult", "SkippedEntry",
    "DEFAULT_MAX_FILE_BYTES", "DEFAULT_MAX_FILES", "DEFAULT_MAX_TOTAL_BYTES",
    "__version__",
]
