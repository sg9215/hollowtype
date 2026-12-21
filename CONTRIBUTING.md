# Contributing to hollowtype

Thanks for helping harden the layer between what humans review and what
models read.

## Ground rules

1. **Offline forever.** No network calls, no subprocesses, no `eval`/`exec`,
   no new runtime dependencies. Stdlib only.
2. **Scanned content is untrusted data.** If your change makes the engine
   *follow* anything that reads like instructions inside a scanned file, it
   is wrong and will be closed.
3. **Boundaries are not optional.** Symlink refusal, size/file/byte budgets,
   finding caps, and the clean-mode write policy (no silent overwrite,
   `.bak` before `--in-place`) must survive every refactor.
4. **Emoji must survive cleaning byte-identical.** Run the tests; if your
   change breaks `tests/test_clean.py`, the change is wrong, not the test.

## Workflow

1. Fork / branch from `main`.
2. `pip install -r requirements-dev.txt` (pytest is the only dev dependency).
3. Make your change; add tests for it (adversarial cases especially welcome
   - see `tests/test_adversarial.py` for the level expected).
4. Run everything:
   ```
   python -m pytest tests/ -q
   python -m hollowtype selfcheck
   python demo/run_demo.py
   ```
5. Open a pull request describing the change and the tests that pin it.

## Bug reports

The best report contains a **minimal reproducible byte sequence** - the
exact codepoints (or the file), what you expected, what you got. Hex dumps
of a 3-line file beat a paragraph of prose.

## Adding detectors

New invisible-character classes should come with: an explicit codepoint
table in `charset.py`, a severity + `detail` in `detectors.py`, canaries in
`selfcheck.py`, tests in `tests/test_detectors.py`, and a threat-model row.
Classes with high false-positive rates on benign text (see: homoglyphs) will
not be accepted - see non-goals in `docs/threat-model.md`.
