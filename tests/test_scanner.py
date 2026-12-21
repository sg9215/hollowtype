"""Filesystem boundaries: symlinks, budgets, ordering, skip semantics."""

import os

import pytest

from hollowtype import scan_paths, scan_file
from hollowtype.selfcheck import encode_tags

from conftest import write


def test_scan_single_file(tmp_path):
    p = write(tmp_path, "a.md", "a\u200bb")
    res = scan_paths([p])
    assert len(res.reports) == 1
    assert res.reports[0].findings


def test_scan_directory(tmp_path):
    write(tmp_path, "one.md", "clean")
    write(tmp_path, "sub_two.md", "bad\u202ehere")
    res = scan_paths([str(tmp_path)])
    assert len(res.reports) == 2
    paths = {r.path for r in res.reports}
    assert any("one.md" in p for p in paths)
    assert any("sub_two.md" in p for p in paths)


def test_scan_deterministic_order(tmp_path):
    for name in ("c.md", "a.md", "b.md"):
        write(tmp_path, name, "x")
    res = scan_paths([str(tmp_path)])
    names = [os.path.basename(r.path) for r in res.reports]
    assert names == ["a.md", "b.md", "c.md"]


def test_symlink_file_is_skipped_not_followed(tmp_path):
    real = write(tmp_path, "real.md", "clean")
    link = tmp_path / "link.md"
    os.symlink(real, link)
    res = scan_paths([str(link)])
    assert res.reports == []
    assert res.skipped and res.skipped[0].reason == "symlink"


def test_symlink_dir_not_followed(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    write(target, "deep.md", "clean")
    link = tmp_path / "linked_dir"
    os.symlink(str(target), link)
    res = scan_paths([str(link)])
    assert res.reports == []
    assert res.skipped and res.skipped[0].reason == "symlink"


def test_symlink_inside_tree_skipped(tmp_path):
    write(tmp_path, "a.md", "clean")
    os.symlink("/etc/hostname", tmp_path / "escape.md")
    res = scan_paths([str(tmp_path)])
    reasons = {s.reason for s in res.skipped}
    assert "symlink" in reasons
    assert all("escape.md" != r.path for r in res.reports)


def test_missing_path_is_error_exit_2(tmp_path):
    res = scan_paths([str(tmp_path / "does-not-exist")])
    assert res.errors
    assert res.exit_code() == 2


def test_oversize_file_skipped(tmp_path):
    p = tmp_path / "big.md"
    p.write_bytes(b"a" * 64)
    res = scan_paths([str(p)], max_file_bytes=16)
    assert res.reports == []
    assert res.skipped[0].reason == "oversize"


def test_max_files_budget(tmp_path):
    for i in range(5):
        write(tmp_path, "f%d.md" % i, "clean")
    res = scan_paths([str(tmp_path)], max_files=2)
    assert len(res.reports) == 2
    assert any(s.reason == "too_many_files" for s in res.skipped)


def test_duplicate_paths_scanned_once(tmp_path):
    p = write(tmp_path, "one.md", "a\u200bb")
    res = scan_paths([p, p, p])
    assert len(res.reports) == 1


def test_binary_file_reported_not_crashed(tmp_path):
    p = tmp_path / "blob.bin"
    p.write_bytes(b"\x00\x01\x02binary")
    res = scan_paths([str(p)])
    rep = res.reports[0]
    assert any(f.kind == "binary_content" for f in rep.findings)


def test_non_utf8_file_decode_error(tmp_path):
    p = tmp_path / "latin.txt"
    p.write_bytes(b"caf\xe9 \xff\xfe")
    res = scan_paths([str(p)])
    assert any(f.kind == "decode_error" for f in res.reports[0].findings)


def test_exit_code_zero_on_clean(tmp_path):
    p = write(tmp_path, "clean.md", "all clear")
    res = scan_paths([p])
    assert res.exit_code() == 0


def test_exit_code_one_on_medium(tmp_path):
    p = write(tmp_path, "med.md", "a\u200bb")
    res = scan_paths([p])
    assert res.exit_code() == 1


def test_exit_code_respects_threshold(tmp_path):
    p = write(tmp_path, "info.md", "\u2764\ufe0f emoji")
    res = scan_paths([p])
    assert res.exit_code(fail_on="MEDIUM") == 0
    assert res.exit_code(fail_on="INFO") == 1


def test_agent_file_note_in_results(tmp_path):
    for name in ("AGENTS.md", "CLAUDE.md", ".cursorrules",
                 "copilot-instructions.md", ".mcp.json"):
        p = write(tmp_path, name, "ok")
        rep = scan_file(p)
        assert rep.note, name


def test_rules_named_markdown_annotated(tmp_path):
    p = write(tmp_path, "project_rules.md", "ok")
    rep = scan_file(p)
    assert rep.note
