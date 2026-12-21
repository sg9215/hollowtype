"""clean mode: remove invisible carriers, keep legitimate content, prove it.

Policy (documented in SKILL.md and the threat model):

REMOVED  - bidi controls, Unicode tag characters (the whole block),
           ZWSP / ZWNJ / word joiner / mid-file BOM / Mongolian vowel
           separator, soft hyphens, invisible math operators, raw escape
           sequences (OSC 52, OSC 8, generic OSC, CSI, bare ESC), and
           non-whitespace control characters.
KEPT     - BOM at file offset 0, zero-width joiner (0x200D) and variation
           selectors (legal, load-bearing parts of emoji), no-break space,
           and everything visible. A file of family emoji survives cleaning
           byte-identical.

In-place cleaning is opt-in (`--in-place`) and always creates a backup first.
The receipt records per-class removal counts and before/after SHA-256 so the
operation is provable and repeatable.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from . import charset as cs
from .detectors import _escape_matches

# Codepoints deleted outright (see module docstring; ZWJ and VS are kept).
_REMOVE_CLASSES = {
    "bidi_control": cs.BIDI_CONTROLS,
    "zero_width": cs.ZERO_WIDTH,
    "soft_hyphen": frozenset({cs.SOFT_HYPHEN}),
    "invisible_math": cs.INVISIBLE_MATH,
}

_WHITESPACE_CPS = {0x09, 0x0A, 0x0D}


def clean_text(text: str) -> "CleanResult":
    """Return CleanResult with the cleaned text and a per-class receipt."""
    removed = {name: 0 for name in _REMOVE_CLASSES}
    removed["tag_characters"] = 0
    removed["escape_sequence"] = 0
    removed["control_character"] = 0

    # 1) Escape sequences: remove each priority-claimed span whole. The spans
    #    are non-overlapping by construction (see detectors._escape_matches),
    #    so remove them from the end backwards to keep offsets valid.
    spans = [(start, end) for _kind, start, end in _escape_matches(text)]
    for start, end in sorted(spans, reverse=True):
        text = text[:start] + text[end:]
    removed["escape_sequence"] = len(spans)

    # 2) Per-character classes on the escape-stripped text.
    out = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        cp = ord(ch)
        if cp == 0xFEFF and i == 0:
            out.append(ch)  # legal BOM at start is preserved
            i += 1
            continue
        if cs.is_tag(cp):
            j = i
            while j < n and cs.is_tag(ord(text[j])):
                j += 1
            removed["tag_characters"] += j - i
            i = j
            continue
        if cp in _REMOVE_CPS:
            for cls_name, cset in _REMOVE_CLASSES.items():
                if cp in cset:
                    removed[cls_name] += 1
                    break
            i += 1
            continue
        if (cp < 0x20 and cp not in _WHITESPACE_CPS) or 0x7F <= cp < 0xA0:
            removed["control_character"] += 1
            i += 1
            continue
        out.append(ch)
        i += 1

    return CleanResult(_original=text, text_out="".join(out), removed=removed)


# Union lookup built once (defined after use-site above is fine at runtime).
_REMOVE_CPS = frozenset().union(*_REMOVE_CLASSES.values())


@dataclass
class CleanResult:
    _original: str
    text_out: str
    removed: dict = field(default_factory=dict)

    @property
    def text_in(self) -> str:
        return self._original

    @property
    def total_removed(self) -> int:
        return sum(self.removed.values())

    def as_dict(self, *, path_in: str = "", path_out: str = "") -> dict:
        b_in = self._original.encode("utf-8")
        b_out = self.text_out.encode("utf-8")
        return {
            "path_in": path_in,
            "path_out": path_out,
            "bytes_in": len(b_in),
            "bytes_out": len(b_out),
            "sha256_in": hashlib.sha256(b_in).hexdigest(),
            "sha256_out": hashlib.sha256(b_out).hexdigest(),
            "removed": {k: v for k, v in self.removed.items() if v},
            "total_removed": self.total_removed,
        }
