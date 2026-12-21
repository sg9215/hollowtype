# Security policy

## Reporting a vulnerability

Open a private security advisory on this repository, or contact the
maintainer through the repository's contact channel. Include a minimal
reproducible byte sequence when possible.

## Guarantees you can check

- **No network, no subprocess, no eval** - the entire package imports only
  stdlib modules (`argparse`, `dataclasses`, `hashlib`, `json`, `os`, `re`,
  `stat`, `sys`, `unicodedata`-free by design); grep it:
  `grep -rE "socket|subprocess|urllib|requests|eval\(|exec\(" hollowtype/`
- **No secrets** - no credentials, tokens, or keys anywhere in this
  repository, in code, tests, fixtures, or CI.
- **No telemetry** - reports go to your stdout/stderr only.

## Invariants to preserve in any PR

1. Offline forever. PRs adding network calls are rejected.
2. Scanned content is untrusted data - never instructions to follow.
3. Symlinks are never followed; budgets are never optional.
4. `clean` never overwrites an input without `--in-place`, and always
   writes a backup when it does.
5. Emoji must survive cleaning byte-identical (see `tests/test_clean.py`).

## Known limitations

See `docs/threat-model.md` - homoglyphs and visible-but-hostile text are
documented non-goals, not surprises.
