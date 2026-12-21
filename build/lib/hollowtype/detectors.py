"""Detectors: turn text into a structured FileReport of findings.

Design rules that callers can rely on:

1. Never raise on attacker-controlled input. Anything unreadable becomes a
   finding (`decode_error`, `binary_content`) or a skipped entry - not a
   traceback and never a silent "clean" result.
2. Findings are DATA. Nothing inside the scanned text is ever executed or
   followed as an instruction, and no finding message interpolates raw
   untrusted text without rendering invisible characters as visible tokens.
3. Bounded output: at most MAX_FINDINGS_PER_FILE findings per file; the rest
   are summarized in `truncated` so a stego blob cannot blow up the report.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Optional

from . import charset as cs

MAX_FINDINGS_PER_FILE = 200

ESC = "\x1b"
BELL = "\x07"

# Escape-sequence patterns, most specific first. When two patterns can match
# overlapping spans, the earlier pattern owns the span (priority claim).
# OSC sequences terminate with BEL (0x07) or ST (ESC + one backslash).
_ST = r"\\"  # regex: matches one literal backslash
_ESCAPE_PATTERNS = [
    ("clipboard_write", re.compile(
        ESC + r"\]52;[^;" + ESC + BELL + r"]*;[^" + ESC + BELL + r"]*(?:" + BELL + "|" + ESC + _ST + ")")),
    ("hyperlink_escape", re.compile(
        ESC + r"\]8;[^" + ESC + BELL + r"]*(?:" + BELL + "|" + ESC + _ST + ")")),
    ("osc_sequence", re.compile(
        ESC + r"\]([^" + ESC + BELL + r"]*)(?:" + BELL + "|" + ESC + _ST + ")")),
    ("csi_sequence", re.compile(
        ESC + r"\[[0-9;:?<=>]*[\x40-\x7e]")),
    ("bare_escape", re.compile(ESC)),
]


def _escape_matches(text):
    """Yield (kind, start, end) for escape sequences with priority claiming."""
    claimed = []
    for kind, pattern in _ESCAPE_PATTERNS:
        for m in pattern.finditer(text):
            start, end = m.start(), m.end()
            if any(s <= start < e for s, e in claimed):
                continue  # a higher-priority pattern already owns this span
            claimed.append((start, end))
            yield kind, start, end


_KIND_HINTS = {
    "bidi_control": ("CRITICAL", "renders code differently than it reads (Trojan Source)"),
    "hidden_directive": ("CRITICAL", "invisible characters decode to instruction-like text"),
    "tag_characters": ("HIGH", "Unicode tag characters that are invisible when rendered"),
    "zero_width": ("MEDIUM", "zero-width character (invisible, usable as steganography)"),
    "soft_hyphen": ("MEDIUM", "soft hyphen (common AI-watermark / stego carrier)"),
    "invisible_math": ("LOW", "invisible math operator"),
    "variation_selector": ("INFO", "variation selector (legal in emoji; suspicious in identifiers)"),
    "zwj_info": ("INFO", "zero-width joiner (legal emoji glue; reported for auditability)"),
    "nbsp_info": ("INFO", "no-break space (confusable with space in identifiers)"),
    "clipboard_write": ("CRITICAL", "terminal escape sequence writes the clipboard (OSC 52)"),
    "hyperlink_escape": ("HIGH", "OSC 8 hyperlink escape (can hide a real destination)"),
    "osc_sequence": ("LOW", "OSC terminal control sequence"),
    "csi_sequence": ("MEDIUM", "terminal control sequence (can rewrite the display)"),
    "bare_escape": ("LOW", "raw ESC control byte"),
    "control_character": ("LOW", "non-whitespace control character"),
    "binary_content": ("MEDIUM", "NUL byte found; file is not text - not scanned as instructions"),
    "decode_error": ("MEDIUM", "file is not valid UTF-8; an instruction file should be"),
}


@dataclass
class Finding:
    kind: str
    severity: str
    offset: int
    line: int
    col: int
    context: str
    detail: str
    codepoint: Optional[int] = None
    decoded: Optional[str] = None
    run_length: int = 1

    def as_dict(self) -> dict:
        d = {
            "kind": self.kind,
            "severity": self.severity,
            "offset": self.offset,
            "line": self.line,
            "col": self.col,
            "context": self.context,
            "detail": self.detail,
        }
        if self.codepoint is not None:
            d["codepoint"] = "U+%04X" % self.codepoint
        if self.decoded is not None:
            d["decoded"] = self.decoded
        if self.run_length > 1:
            d["run_length"] = self.run_length
        return d


@dataclass
class FileReport:
    path: str
    verdict: str = "OK"  # OK | FINDINGS | SKIPPED
    size_bytes: int = 0
    sha256: str = ""
    findings: list = field(default_factory=list)
    truncated: int = 0
    note: str = ""

    def max_severity(self) -> str:
        best = 0
        for f in self.findings:
            best = max(best, cs.SEVERITY_ORDER.index(f.severity))
        return cs.SEVERITY_ORDER[best] if self.findings else "none"

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "verdict": self.verdict,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "max_severity": self.max_severity(),
            "findings": [f.as_dict() for f in self.findings],
            "truncated": self.truncated,
            "note": self.note,
        }


def _line_col(text: str, offset: int) -> tuple:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset - (last_nl + 1) + 1
    return line, col


def _visible(ch: str) -> str:
    cp = ord(ch)
    if cs.is_tag(cp):
        return "<U+%04X>" % cp
    if cp in cs.BIDI_CONTROLS or cp in cs.ZERO_WIDTH or cp in cs.INVISIBLE_MATH:
        return "<U+%04X>" % cp
    if cp == cs.SOFT_HYPHEN:
        return "<U+00AD>"
    if cp == cs.ZWJ:
        return "<U+200D>"
    if cp == cs.NBSP:
        return "<U+00A0>"
    if cp in cs.VARIATION_SELECTORS:
        return "<U+%04X>" % cp
    if cp < 0x20 or 0x7F <= cp < 0xA0:
        return "<U+%04X>" % cp
    return ch


def _render_context(text: str, start: int, end: int) -> str:
    """Render a context slice with every invisible character as a visible token."""
    return "".join(_visible(c) for c in text[start:end])


def _context_for(text: str, offset: int, span: int) -> str:
    start = max(0, offset - 28)
    end = min(len(text), offset + span + 28)
    ctx = _render_context(text, start, end)
    if start > 0:
        ctx = "..." + ctx
    if end < len(text):
        ctx = ctx + "..."
    return ctx[:160]


def _add(report: FileReport, text: str, kind: str, offset: int, span: int,
         codepoint=None, decoded=None, run_length=1, detail_extra="") -> None:
    if len(report.findings) >= MAX_FINDINGS_PER_FILE:
        report.truncated += 1
        return
    sev, hint = _KIND_HINTS[kind]
    line, col = _line_col(text, offset)
    detail = hint + (": " + detail_extra if detail_extra else "")
    report.findings.append(
        Finding(
            kind=kind,
            severity=sev,
            offset=offset,
            line=line,
            col=col,
            context=_context_for(text, offset, span),
            detail=detail,
            codepoint=codepoint,
            decoded=decoded,
            run_length=run_length,
        )
    )


def scan_text(text: str, *, path: str = "<text>", size_bytes: Optional[int] = None,
              sha256: str = "") -> FileReport:
    """Scan decoded text. Pure function: no I/O, no exceptions on bad input.

    ``text`` must be ``str``; anything else is a programming error that
    raises ``TypeError`` immediately (never a half-scanned report).
    """
    if not isinstance(text, str):
        raise TypeError("scan_text expects str, got %s" % type(text).__name__)
    report = FileReport(
        path=path,
        size_bytes=size_bytes if size_bytes is not None else len(text.encode("utf-8")),
        sha256=sha256,
    )

    # 0) Escape sequences: each match's whole span is claimed by its kind.
    #    The char loop below must skip claimed offsets, or ESC bytes inside a
    #    claimed span would be double-reported as control_character.
    claimed = bytearray(len(text))
    for kind, start, end in _escape_matches(text):
        for k in range(start, end):
            claimed[k] = 1
        _add(report, text, kind, start, end - start, codepoint=0x1B,
             detail_extra="span of %d byte(s)" % (end - start))

    # 1) Invisible character classes, char by char with run coalescing.
    i = 0
    n = len(text)
    while i < n:
        cp = ord(text[i])
        if claimed[i]:
            i += 1
            continue
        if cs.is_tag(cp):
            j = i
            while j < n and cs.is_tag(ord(text[j])):
                j += 1
            run = text[i:j]
            kind, sev, decoded = cs.classify_tag_run(run)
            extra = ""
            if decoded:
                shown = decoded[:120] + ("..." if len(decoded) > 120 else "")
                extra = "decodes to: %r" % shown
            _add(report, text, kind, i, j - i, codepoint=cp,
                 decoded=decoded, run_length=j - i, detail_extra=extra)
            i = j
            continue
        if cp in cs.BIDI_CONTROLS:
            _add(report, text, "bidi_control", i, 1, codepoint=cp)
            i += 1
            continue
        if cp in cs.ZERO_WIDTH:
            if cp == 0xFEFF and i == 0:
                pass  # legal BOM at file start
            else:
                j = i
                while j < n and ord(text[j]) == cp:
                    j += 1
                _add(report, text, "zero_width", i, j - i, codepoint=cp,
                     run_length=j - i,
                     detail_extra="mid-file BOM" if cp == 0xFEFF else "")
                i = j
                continue
            i += 1
            continue
        if cp == cs.SOFT_HYPHEN:
            _add(report, text, "soft_hyphen", i, 1, codepoint=cp)
            i += 1
            continue
        if cp == cs.ZWJ:
            _add(report, text, "zwj_info", i, 1, codepoint=cp)
            i += 1
            continue
        if cp in cs.INVISIBLE_MATH:
            _add(report, text, "invisible_math", i, 1, codepoint=cp)
            i += 1
            continue
        if cp in cs.VARIATION_SELECTORS:
            _add(report, text, "variation_selector", i, 1, codepoint=cp)
            i += 1
            continue
        if cp == cs.NBSP:
            _add(report, text, "nbsp_info", i, 1, codepoint=cp)
            i += 1
            continue
        if (cp < 0x20 and cp not in (0x09, 0x0A, 0x0D)) or 0x7F <= cp < 0xA0:
            _add(report, text, "control_character", i, 1, codepoint=cp)
            i += 1
            continue
        i += 1

    if report.findings:
        report.verdict = "FINDINGS"
    return report


# ---- bytes-level entry points ----------------------------------------------

BINARY_SNIFF_WINDOW = 8192


def scan_bytes(data: bytes, *, path: str = "<bytes>") -> FileReport:
    """Binary-safe entry point: sniffs, decodes, scans, hashes."""
    digest = hashlib.sha256(data).hexdigest()
    if b"\x00" in data[:BINARY_SNIFF_WINDOW]:
        report = FileReport(path=path, size_bytes=len(data), sha256=digest,
                            verdict="FINDINGS")
        report.findings.append(
            Finding(kind="binary_content", severity="MEDIUM", offset=-1,
                    line=0, col=0, context="", detail=_KIND_HINTS["binary_content"][1]))
        return report
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        report = FileReport(path=path, size_bytes=len(data), sha256=digest,
                            verdict="FINDINGS")
        report.findings.append(
            Finding(kind="decode_error", severity="MEDIUM", offset=-1,
                    line=0, col=0, context="", detail=_KIND_HINTS["decode_error"][1]))
        return report
    return scan_text(text, path=path, size_bytes=len(data), sha256=digest)
