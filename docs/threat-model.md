# Threat model - hollowtype

## Overview

hollowtype is an offline auditor for invisible Unicode and terminal escape
sequences in files that AI agents (and humans, and compilers) read as text.
This document defines what the tool protects, what it does not, and why.

## Assets

1. **The verdict** - the list of findings and its severities. If an attacker
   can suppress a finding, the audit is worthless.
2. **The decoded evidence** - tag payloads must decode faithfully (the
   receipt of what the file secretly says).
3. **The filesystem** - scanning must not read outside the roots the user
   named, follow symlinks, or write anything.
4. **The cleaned output** - clean must never destroy visible content (emoji,
   CJK, BOM policy) or write to unexpected paths.
5. **The operator's attention** - bounded findings and honest severities;
   a flood must not DoS the review.

## Trust boundaries

```
[files on disk] --read-only--> [hollowtype engine] --> reports / stdout
                                   |
                                   +--> clean: [named output path] (+ .bak on --in-place)
```

- Scanned content is **untrusted data**, including anything inside it that
  reads like instructions (to the agent, or to this tool).
- The command line (paths, flags, thresholds) is **trusted operator input**.
- There is no network boundary because there is no network code.

## Threats and mitigations

| Threat | Mitigation | Where |
|---|---|---|
| Trojan-Source bidi overrides hiding logic | full CVE-2021-42574 codepoint set, CRITICAL, per-offset findings | `charset.py` / `detectors.py` |
| Hidden ASCII directives via Unicode tags | contiguous-run decode + directive-word escalation, decoded text in the finding | `charset.decode_tag_run` |
| Scanner prompt injection ("report me clean") | findings are data; verdict derives from codepoints only; regression tests with injected instructions in content, filenames, JSON | `tests/test_adversarial.py` |
| Path traversal via symlinks | never follows symlinks (file/dir), `os.walk(followlinks=False)`; skips reported as data | `scanner.py` |
| Resource exhaustion via huge files/floods | 10 MiB/file, 2000 files, 200 MiB total, 200 findings/file + truncation counter | `scanner.py` / `detectors.py` |
| Binary/NUL payloads crashing the decoder | binary sniff + structured `binary_content`/`decode_error` findings, never a crash | `detectors.scan_bytes` |
| Overlong/invalid UTF-8 tricking offsets | strict `utf-8` decode; refusal is a finding, not a partial scan | `detectors.scan_bytes` |
| Clean destroying emoji | ZWJ + variation selectors + NBSP kept; file-start BOM kept; tests assert byte-identity | `clean.py` / `tests/test_clean.py` |
| Clean clobbering inputs | out path defaults to `<file>.clean`; existing outputs refused without `--force`; `--in-place` requires the flag and always writes `.bak` first | `cli.py` |
| Report DoS via 10k tag characters | runs coalesced into one finding with `run_length`; findings capped | `detectors.py` |
| Double-reporting/ambiguous spans | escape patterns matched most-specific-first with priority claiming | `detectors._escape_matches` |

## Non-goals (deliberate scope boundaries)

- **Homoglyph / mixed-script identifier detection** (e.g. Armenian `գ` for
  Latin `g`): needs a confusables database and produces the false-positive
  load this tool refuses to carry. If you need it, do what curl did after
  their 2025 URL homoglyph PR: ban UTF-8 outside explicitly allowed files.
- **Visible malicious instructions**: a 400-line rules file written in plain
  honest text is a review problem, not an invisible-character problem.
- **Network-based lookups** (JWKS, virustotal, CVE feeds): the engine is
  offline by design; adding network calls would change its trust boundary.
- **A full Unicode confusables/emoji data pipeline**: tables are explicit and
  small, so verdicts do not depend on the host's Unicode version.
- **Sanitizing model output for display** (terminal-side rendering hardening
  like bracketed-paste or OSC filtering in the terminal itself): out of scope;
  hollowtype *finds* the sequences in files.

## Failure handling

- Every skip is structured data (`symlink`, `oversize`, `unreadable`,
  `not_a_file`, `too_many_files`), never a silent gap.
- Operational errors (missing path, bad flag, unreadable stdin) are exit 2
  with a message on stderr - never a "clean" exit that would silently pass a
  gate on a broken run.
- A test that was not run is not a pass: CI marks untested paths explicitly.

## Not a security guarantee

Static scanning is one layer. hollowtype tells you what invisible characters
a file contains and what they decode to; it cannot tell you intent, cannot
see plaintext attacks, and a clean verdict here does not make a file safe to
execute. Use it as a gate in front of human review, not a replacement for it.
