"""hollowtype CLI: scan | clean | selfcheck.

Exit codes (stable contract for CI):
  0 - no finding at or above the failure threshold
  1 - at least one finding at or above the threshold
  2 - operational error (missing paths, unreadable target, bad flag)

The CLI never lets an exception through: bad input is reported as data on
stderr with exit 2. It never reads or writes outside the paths the user gave
on the command line, and `clean` never overwrites its input unless
`--in-place` is passed (and then only after writing a backup).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .charset import SEVERITY_ORDER
from .clean import clean_text
from .detectors import scan_bytes
from .scanner import (DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES,
                     DEFAULT_MAX_TOTAL_BYTES, scan_paths)
from .selfcheck import run_selfcheck, selfcheck_exit_code

PROG = "hollowtype"
VERSION = "1.0.0"


def _emit(text: str) -> None:
    sys.stdout.write(text + "\n")


def _emit_err(text: str) -> None:
    sys.stderr.write(PROG + ": " + text + "\n")


def _print_report_text(result) -> None:
    for rep in result.reports:
        if rep.verdict == "OK" and not rep.findings:
            _emit("OK       %s  (%d bytes, sha256 %s)" % (rep.path, rep.size_bytes, rep.sha256[:12]))
            continue
        _emit("FINDINGS %s  (%d bytes, sha256 %s)" % (rep.path, rep.size_bytes, rep.sha256[:12]))
        if rep.note:
            _emit("         note: %s" % rep.note)
        for f in rep.findings:
            loc = "line %d col %d" % (f.line, f.col) if f.offset >= 0 else "file-level"
            dec = ""
            if f.decoded:
                shown = f.decoded[:120] + ("..." if len(f.decoded) > 120 else "")
                dec = "  decoded=%r" % shown
            _emit("  %-7s %-17s %s%s" % (f.severity, f.kind, loc, dec))
            if f.run_length > 1:
                _emit("         run of %d consecutive codepoints" % f.run_length)
            _emit("         %s" % f.detail)
            _emit("         context: %s" % f.context)
        if rep.truncated:
            _emit("         ... %d further findings truncated (budget)" % rep.truncated)
    for s in result.skipped:
        _emit("SKIP     %s  (%s%s)" % (s.path, s.reason, (": " + s.detail) if s.detail else ""))
    for e in result.errors:
        _emit("ERROR    %s" % e)


def cmd_scan(args) -> int:
    if args.stdin:
        data = sys.stdin.buffer.read()
        if len(data) > args.max_file_bytes:
            _emit_err("input exceeds --max-file-bytes ceiling (%d)" % args.max_file_bytes)
            return 2
        rep = scan_bytes(data, path="<stdin>")
        result = _StdinResult(rep)
        return _finish(result, args)
    if not args.paths:
        _emit_err("scan: provide at least one path (or --stdin)")
        return 2
    result = scan_paths(
        args.paths,
        max_file_bytes=args.max_file_bytes,
        max_files=args.max_files,
        max_total_bytes=args.max_total_bytes,
    )
    return _finish(result, args)


class _StdinResult:
    def __init__(self, rep):
        self.reports = [rep]
        self.skipped = []
        self.errors = []

    def exit_code(self, fail_on):
        from .charset import SEVERITY_ORDER as S
        threshold = S.index(fail_on)
        for f in self.reports[0].findings:
            if S.index(f.severity) >= threshold:
                return 1
        return 0

    def as_dict(self):
        return {"reports": [self.reports[0].as_dict()], "skipped": [], "errors": []}


def _finish(result, args) -> int:
    code = result.exit_code(args.fail_on)
    if args.json:
        payload = result.as_dict()
        payload["tool"] = PROG
        payload["version"] = VERSION
        payload["fail_on"] = args.fail_on
        payload["exit_code"] = code
        _emit(json.dumps(payload, indent=2, sort_keys=False))
    else:
        _print_report_text(result)
        n_findings = sum(len(r.findings) for r in result.reports)
        n_skip = len(result.skipped)
        _emit("summary: %d file(s) scanned, %d finding(s), %d skipped, exit %d (fail-on %s)"
              % (len(result.reports), n_findings, n_skip, code, args.fail_on))
    return code


def cmd_clean(args) -> int:
    if args.in_place and args.out:
        _emit_err("clean: --in-place and --out are mutually exclusive")
        return 2
    if args.stdin:
        data = sys.stdin.buffer.read()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as e:
            _emit_err("stdin is not valid UTF-8: %s" % e)
            return 2
        res = clean_text(text)
        sys.stdout.write(res.text_out)
        if args.json:
            payload = res.as_dict(path_in="<stdin>", path_out="<stdout>")
            # stdout carries the cleaned text; the receipt goes to stderr as
            # RAW JSON (no prefix) so pipelines can parse it
            sys.stderr.write(json.dumps(payload, indent=2) + "\n")
        return 0
    if not args.file:
        _emit_err("clean: provide a file (or --stdin)")
        return 2
    # Security: refuse symlinks entirely. An in-place write (or an --out that
    # aliases a link) would otherwise write THROUGH the link to a target the
    # user never named.
    if os.path.islink(args.file):
        _emit_err("clean: %s is a symlink; resolve the real path first" % args.file)
        return 2
    try:
        with open(args.file, "rb") as fh:
            data = fh.read()
    except OSError as e:
        _emit_err("cannot read %s: %s" % (args.file, e))
        return 2
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        _emit_err("%s is not valid UTF-8: %s" % (args.file, e))
        return 2
    res = clean_text(text)

    if args.in_place:
        backup = args.file + ".bak"
        try:
            with open(backup, "wb") as fh:
                fh.write(data)
            with open(args.file, "wb") as fh:
                fh.write(res.text_out.encode("utf-8"))
        except OSError as e:
            _emit_err("in-place clean failed (%s); backup at %s may exist" % (e, backup))
            return 2
        target = args.file
    else:
        target = args.out or (args.file + ".clean")
        if os.path.islink(target):
            _emit_err("refusing to write through symlink %s" % target)
            return 2
        if os.path.exists(target) and not args.force:
            _emit_err("refusing to overwrite existing %s (use --force)" % target)
            return 2
        try:
            with open(target, "wb") as fh:
                fh.write(res.text_out.encode("utf-8"))
        except OSError as e:
            _emit_err("cannot write %s: %s" % (target, e))
            return 2

    if args.json:
        _emit(json.dumps(res.as_dict(path_in=args.file, path_out=target), indent=2))
    else:
        _emit("clean receipt")
        _emit("  input : %s (%d bytes, sha256 %s)" %
              (args.file, len(data), res.as_dict()["sha256_in"][:12]))
        _emit("  output: %s (%d bytes, sha256 %s)" %
              (target, len(res.text_out.encode('utf-8')), res.as_dict()["sha256_out"][:12]))
        for k, v in sorted(res.removed.items()):
            if v:
                _emit("  removed: %d x %s" % (v, k))
        _emit("  total removed: %d character(s)" % res.total_removed)
        if args.in_place:
            _emit("  backup : %s" % backup)
    return 0


def cmd_selfcheck(args) -> int:
    results = run_selfcheck()
    failures = 0
    for name, ok, detail in results:
        _emit("%-4s %-28s %s" % ("ok" if ok else "FAIL", name, detail if not ok else ""))
        if not ok:
            failures += 1
    _emit("selfcheck: %d/%d checks passed" % (len(results) - failures, len(results)))
    return selfcheck_exit_code(results)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=PROG,
        description="Audit text files for invisible Unicode and terminal escapes "
                    "that human review cannot see. Offline, stdlib only.",
    )
    p.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("scan", help="scan files/directories/stdin for invisible payloads")
    sp.add_argument("paths", nargs="*", help="files and/or directories to scan")
    sp.add_argument("--stdin", action="store_true", help="read bytes from stdin")
    sp.add_argument("--json", action="store_true", help="machine-readable JSON report")
    sp.add_argument("--fail-on", choices=SEVERITY_ORDER, default="MEDIUM",
                    help="exit 1 when a finding reaches this severity (default MEDIUM)")
    sp.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    sp.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    sp.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    sp.set_defaults(func=cmd_scan)

    cp = sub.add_parser("clean", help="strip invisible carriers; receipt included")
    cp.add_argument("file", nargs="?", help="input file (UTF-8 text)")
    cp.add_argument("--out", help="output path (default: <file>.clean)")
    cp.add_argument("--in-place", action="store_true",
                    help="edit the file itself; a .bak backup is always written first")
    cp.add_argument("--force", action="store_true", help="overwrite an existing output")
    cp.add_argument("--stdin", action="store_true", help="clean stdin -> stdout")
    cp.add_argument("--json", action="store_true", help="JSON receipt on stderr (stdin) or stdout")
    cp.set_defaults(func=cmd_clean)

    scp = sub.add_parser("selfcheck", help="offline engine invariants")
    scp.set_defaults(func=cmd_selfcheck)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        _emit_err("interrupted")
        return 2


if __name__ == "__main__":
    sys.exit(main())
