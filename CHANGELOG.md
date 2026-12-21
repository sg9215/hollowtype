# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[SemVer](https://semver.org/).

## [1.0.0] - 2026-12-21

### Added

- Detectors: Trojan-Source bidi controls (CVE-2021-42574 codepoint set),
  Unicode tag characters with directive-word escalation and decoded payload
  evidence, zero-width carriers (ZWSP/ZWNJ/word joiner/mid-file
  BOM/Mongolian vowel separator), soft hyphen, invisible math operators,
  variation selectors, ZWJ, NBSP, terminal escape sequences (OSC 52
  clipboard write, OSC 8 hyperlink, generic OSC, CSI, bare ESC).
- Structured verdicts: severity, kind, offset, line/column, rendered context
  (`<U+XXXX>` tokens), decoded text, run coalescing, 200-findings-per-file
  budget with truncation counter.
- `scan` CLI: files/directories/stdin, `--json`, `--fail-on`, size/count
  ceilings, exit codes 0/1/2.
- `clean` CLI: carrier stripping with emoji-integrity policy, SHA-256
  receipts, in-place mode with mandatory `.bak` backup, `--force` gate.
- `selfcheck`: 23 offline invariants (table disjointness, tag codec round
  trip, canary detections and severities, clean idempotence, BOM policy,
  escape-regex precision).
- Filesystem safety: symlink refusal, budgets, deterministic order,
  structured skips; agent-instruction filename annotation.
- 140 tests: detectors, clean, scanner, CLI, adversarial (prompt injection
  in content and filenames, binary/broken-UTF-8/oversized/flooded inputs,
  all-256-byte and Unicode-plane fuzz, symlink escape, duplicate execution,
  regressions).
- Demo pipeline (`demo/run_demo.py`) writing a markdown audit report.
- Threat model, security policy, MIT license, CI workflow.

### Fixed

- CI: removed `tests/__init__.py` - with it present, pytest resolves test
  modules as a package and `from conftest import ...` fails on a clean
  checkout (ModuleNotFoundError); removal restores the plain-directory
  import mode the suite was developed and verified under.
