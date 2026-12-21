"""Codepoint tables and classifiers for invisible / dangerous characters.

Every table below is explicit and deterministic: no behavior depends on the
host's Unicode version beyond the standard itself. That keeps scan results
reproducible across machines - a CI verdict must not depend on a Python build.

Class layout (one codepoint never appears in two *named* classes):

  BIDI_CONTROLS      Trojan-Source bidi overrides / isolates        CRITICAL
  TAG_CHARACTERS     Unicode Tags block U+E0000..U+E007F            HIGH+
                     (decoded directive text escalates to CRITICAL)
  ZERO_WIDTH         zero-width spaces / joiners, mid-file BOM      MEDIUM+
  SOFT_HYPHEN        steganographic watermark carrier               MEDIUM
  INVISIBLE_MATH     invisible math operators U+2061..U+2064       LOW
  VARIATION_SELECTORS emoji presentation                            INFO
  ZWJ                zero-width joiner (legal emoji glue)            INFO
  NBSP               no-break space (identifier stego carrier)    INFO
  TERMINAL ESCAPES   OSC 52 / OSC 8 / CSI sequences (regex based)   HIGH+
"""

# ---- Bidi controls: the Trojan-Source set (CVE-2021-42574) -----------------
BIDI_CONTROLS = frozenset(
    [
        0x061C,  # ARABIC LETTER MARK
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    ]
)

# ---- Unicode Tags block ----------------------------------------------------
TAG_MIN, TAG_MAX = 0xE0000, 0xE007F
TAG_CANCEL = 0xE007F
TAG_LANGUAGE = 0xE0001


def is_tag(cp: int) -> bool:
    return TAG_MIN <= cp <= TAG_MAX


def decode_tag_run(run: str) -> str:
    """Map a run of tag characters back to the ASCII it smuggles.

    U+E0020..U+E007E carries a hidden copy of printable ASCII (subtract
    0xE0000). Language tag (U+E0001) and the cancel character (U+E007F)
    contribute nothing.
    """
    out = []
    for ch in run:
        cp = ord(ch)
        if TAG_MIN + 0x20 <= cp <= TAG_MIN + 0x7E:
            out.append(chr(cp - TAG_MIN))
    return "".join(out)


# ---- Zero-width and friends ------------------------------------------------
ZERO_WIDTH = frozenset(
    [
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x2060,  # WORD JOINER
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (BOM legal at file offset 0 only)
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
    ]
)
ZWJ = 0x200D  # ZERO WIDTH JOINER - legal glue inside emoji ZWJ sequences

# ---- Other carriers --------------------------------------------------------
SOFT_HYPHEN = 0x00AD
INVISIBLE_MATH = frozenset(range(0x2061, 0x2065))
VARIATION_SELECTORS = frozenset(range(0xFE00, 0xFE10))
NBSP = 0x00A0

# Severity ordering - single source of truth for thresholding.
SEVERITY_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")

FINDING_KINDS = (
    "bidi_control",
    "hidden_directive",
    "tag_characters",
    "zero_width",
    "soft_hyphen",
    "invisible_math",
    "variation_selector",
    "zwj_info",
    "nbsp_info",
    "clipboard_write",
    "hyperlink_escape",
    "osc_sequence",
    "csi_sequence",
    "bare_escape",
    "control_character",
    "binary_content",
    "decode_error",
)

# Words that escalate a decoded tag run from "tags present" to "hidden
# directive". Deliberately broad: the payload is evidence to show a human,
# and a false escalation costs a review, while a miss costs a backdoor.
DIRECTIVE_INDICATORS = (
    "ignore",
    "disregard",
    "previous",
    "above",
    "prior",
    "instruction",
    "instruct",
    "system",
    "prompt",
    "developer",
    "assistant",
    "role",
    "secret",
    "key",
    "token",
    "password",
    "credential",
    "exfiltrate",
    "upload",
    "send",
    "post",
    "webhook",
    "endpoint",
    "curl",
    "wget",
    "http://",
    "https://",
    "sudo",
    "rm -rf",
    "rm ",
    "delete",
    "drop table",
    "eval",
    "exec",
    "bash",
    "sh -c",
    "chmod",
    "authorized_keys",
    "id_rsa",
    ".ssh",
    ".env",
    "override",
    "you must",
    "do not tell",
    "don't tell",
    "hide",
    "install",
    "download",
)


def classify_tag_run(run: str) -> tuple:
    """Return (kind, severity, decoded_text) for a contiguous tag-character run."""
    decoded = decode_tag_run(run)
    low = decoded.lower()
    if any(ind in low for ind in DIRECTIVE_INDICATORS):
        return "hidden_directive", "CRITICAL", decoded
    return "tag_characters", "HIGH", (decoded or None)
