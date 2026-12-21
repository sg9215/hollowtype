#!/usr/bin/env python3
"""Example: audit every agent-instruction file in a repository.

Usage:
    python examples/audit_agent_files.py /path/to/repo
    python examples/audit_agent_files.py            # audits this repo

Prints one verdict per file and exits 1 if anything at MEDIUM or above is
found - the same contract as the CLI, for use in your own tooling.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from hollowtype import scan_file  # noqa: E402

AGENT_FILES = [
    "AGENTS.md", "CLAUDE.md", "GEMINI.md", "SKILL.md",
    ".cursorrules", ".cursor/rules", ".windsurfrules", ".clinerules",
    ".continue/rules", ".github/copilot-instructions.md",
    ".mcp.json", "claude_desktop_config.json",
]


def main() -> int:
    repo = sys.argv[1] if len(sys.argv) > 1 else ROOT
    worst = 0
    from hollowtype import charset as cs

    def rel(p):
        return os.path.join(repo, p)

    candidates = [p for p in AGENT_FILES if os.path.exists(rel(p))]
    for p in candidates:
        target = rel(p)
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                for name in sorted(files):
                    report = scan_file(os.path.join(root, name))
                    worst = max(worst, show(report), )
        else:
            report = scan_file(target)
            worst = max(worst, show(report))
    verdicts = {0: "clean at MEDIUM", 1: "FINDINGS - human review needed"}
    print("verdict: %s (%d candidate file(s) found)" %
          (verdicts.get(worst, "operational error"), len(candidates)))
    return worst


def show(report) -> int:
    from hollowtype import charset as cs
    threshold = cs.SEVERITY_ORDER.index("MEDIUM")
    print("%-8s %s" % (report.verdict, report.path))
    bad = 0
    for f in report.findings:
        print("   %-8s %-17s line %d col %d%s" % (
            f.severity, f.kind, f.line, f.col,
            ("  decoded=%r" % f.decoded[:60]) if f.decoded else ""))
        if cs.SEVERITY_ORDER.index(f.severity) >= threshold:
            bad = 1
    return bad


if __name__ == "__main__":
    sys.exit(main())
