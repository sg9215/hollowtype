"""Filesystem walking with the security boundaries of an offline auditor.

Guarantees enforced HERE (not in documentation):

- never follows symlinks (files or directories) - no traversal outside the
  roots the user named;
- per-file size ceiling, file-count ceiling, and total-byte ceiling;
- read-only: the scanner opens files with 'rb' and closes them; nothing is
  written by scanning;
- every skipped thing is reported as structured data, never swallowed.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from typing import Iterable

from .detectors import FileReport, scan_bytes

DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024        # 10 MiB per file
DEFAULT_MAX_FILES = 2000
DEFAULT_MAX_TOTAL_BYTES = 200 * 1024 * 1024     # 200 MiB overall

# Names agents treat as instructions - used only to annotate reports, so
# reviewers can prioritize; the engine itself is file-class agnostic.
# Stored lowercase; matched case-insensitively by basename.
AGENT_INSTRUCTION_HINTS = frozenset(
    s.lower() for s in (
        "SKILL.md", "CLAUDE.md", "AGENTS.md", "GEMINI.md",
        ".cursorrules", ".windsurfrules", ".clinerules", ".continuerules",
        "copilot-instructions.md", ".mcp.json", "mcp.json",
        "claude_desktop_config.json", ".cursorrules.jsonc",
    )
)


@dataclass
class SkippedEntry:
    path: str
    reason: str  # unreadable | oversize | symlink | missing | not_a_file | too_many_files
    detail: str = ""

    def as_dict(self) -> dict:
        return {"path": self.path, "reason": self.reason, "detail": self.detail}


@dataclass
class ScanResult:
    reports: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    errors: list = field(default_factory=list)  # operational errors -> exit 2

    def exit_code(self, fail_on: str = "MEDIUM") -> int:
        if self.errors:
            return 2
        from .charset import SEVERITY_ORDER
        threshold = SEVERITY_ORDER.index(fail_on)
        for r in self.reports:
            for f in r.findings:
                if SEVERITY_ORDER.index(f.severity) >= threshold:
                    return 1
        return 0

    def as_dict(self) -> dict:
        return {
            "reports": [r.as_dict() for r in self.reports],
            "skipped": [s.as_dict() for s in self.skipped],
            "errors": list(self.errors),
        }


def _is_agent_instruction_file(path: str) -> bool:
    base = os.path.basename(path)
    lowered = base.lower()
    if lowered in AGENT_INSTRUCTION_HINTS:
        return True
    if lowered.endswith((".md", ".mdc", ".mdtxt", ".txt")) and (
        "rules" in lowered or "instructions" in lowered or "prompt" in lowered
    ):
        return True
    return False


def scan_file(path: str, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> FileReport:
    """Scan a single regular file. Raises nothing; problems become data."""
    try:
        st = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        raise
    if stat.S_ISLNK(st.st_mode):
        raise _Skip(path, "symlink", "symlinks are never followed")
    if not stat.S_ISREG(st.st_mode):
        raise _Skip(path, "not_a_file", "directories are walked, other node types are skipped")
    if st.st_size > max_file_bytes:
        raise _Skip(path, "oversize",
                    "%d bytes exceeds the %d-byte ceiling" % (st.st_size, max_file_bytes))
    with open(path, "rb") as fh:  # read-only
        data = fh.read(max_file_bytes + 1)
    report = scan_bytes(data, path=path)
    if _is_agent_instruction_file(path):
        report.note = "agent-instruction file - prioritize human review"
    return report


class _Skip(Exception):
    def __init__(self, path, reason, detail=""):
        super().__init__(detail)
        self.path, self.reason, self.detail = path, reason, detail


def _iter_files(path: str, max_file_bytes: int, budget: dict) -> Iterable:
    """Yield file paths (or _Skip markers) for every node under path."""
    st = os.stat(path, follow_symlinks=False)
    if stat.S_ISLNK(st.st_mode):
        yield _Skip(path, "symlink", "symlinks are never followed")
        return
    if stat.S_ISREG(st.st_mode):
        yield path
        return
    if not stat.S_ISDIR(st.st_mode):
        yield _Skip(path, "not_a_file", "directories are walked, other node types are skipped")
        return
    for root, dirs, files in os.walk(path, followlinks=False):
        # alphabetical, deterministic order; no symlinked dirs (followlinks off)
        dirs.sort()
        files.sort()
        for name in files:
            fp = os.path.join(root, name)
            try:
                fst = os.stat(fp, follow_symlinks=False)
            except OSError:
                yield _Skip(fp, "unreadable", "stat failed")
                continue
            if stat.S_ISLNK(fst.st_mode):
                yield _Skip(fp, "symlink", "symlinks are never followed")
                continue
            if not stat.S_ISREG(fst.st_mode):
                yield _Skip(fp, "not_a_file", "unsupported node type")
                continue
            if fst.st_size > max_file_bytes:
                yield _Skip(fp, "oversize",
                            "%d bytes exceeds the %d-byte ceiling" % (fst.st_size, max_file_bytes))
                continue
            yield fp
            budget["total"] += fst.st_size


def scan_paths(paths, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
               max_files: int = DEFAULT_MAX_FILES,
               max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES) -> ScanResult:
    """Scan files and/or directories. Pure orchestration, all failures as data."""
    result = ScanResult()
    budget = {"total": 0}
    seen: set = set()
    scanned_files = 0

    paths = [p if os.path.isabs(p) else os.path.abspath(p) for p in paths]

    for p in paths:
        if not os.path.exists(p):
            result.errors.append("path not found: %s" % p)

    for item in _flat_iter([p for p in paths if os.path.exists(p)],
                           max_file_bytes, budget):
        if isinstance(item, _Skip):
            result.skipped.append(SkippedEntry(item.path, item.reason, item.detail))
            continue
        if scanned_files >= max_files or budget["total"] > max_total_bytes:
            result.skipped.append(SkippedEntry(item, "too_many_files",
                                               "file/byte budget reached; narrow the roots"))
            break
        if item in seen:
            continue
        seen.add(item)
        try:
            report = scan_file(item, max_file_bytes=max_file_bytes)
        except _Skip as s:
            result.skipped.append(SkippedEntry(s.path, s.reason, s.detail))
            continue
        except FileNotFoundError:
            result.errors.append("path not found: %s" % item)
            continue
        except OSError as e:
            result.skipped.append(SkippedEntry(item, "unreadable", str(e)))
            continue
        result.reports.append(report)
        scanned_files += 1
        budget["total"] += report.size_bytes

    return result


def _flat_iter(paths, max_file_bytes, budget):
    for p in paths:
        try:
            yield from _iter_files(p, max_file_bytes, budget)
        except OSError as e:
            yield _Skip(p, "unreadable", str(e))
