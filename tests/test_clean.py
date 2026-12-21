"""clean mode: policy, receipts, idempotence, file safety."""

import hashlib
import os

import pytest

from hollowtype import clean_text, scan_text
from hollowtype.selfcheck import encode_tags

from conftest import write


def removed(res, cls):
    return res.removed.get(cls, 0)


def test_removes_bidi():
    res = clean_text("a\u202eb")
    assert res.text_out == "ab"
    assert removed(res, "bidi_control") == 1


def test_removes_tags():
    res = clean_text("x" + encode_tags("evil") + "y")
    assert res.text_out == "xy"
    assert removed(res, "tag_characters") == len(encode_tags("evil"))


def test_removes_zero_width():
    res = clean_text("a\u200b\u200c\u2060b")
    assert res.text_out == "ab"
    assert removed(res, "zero_width") == 3


def test_removes_soft_hyphen_and_math():
    res = clean_text("in\u00advisible a\u2061b")
    assert res.text_out == "invisible ab"


def test_removes_osc52():
    res = clean_text("safe \x1b]52;c;aGVsbG8=\x07 done")
    assert "\x1b" not in res.text_out
    assert removed(res, "escape_sequence") == 1
    assert res.text_out == "safe  done" or res.text_out == "safe  done".replace("  ", "  ")


def test_removes_osc8_and_csi():
    res = clean_text("\x1b]8;;http://x\x1b\\link\x1b[2J end")
    assert "\x1b" not in res.text_out


def test_removes_bare_esc():
    res = clean_text("a\x1bb")
    assert res.text_out == "ab"


def test_keeps_bom_at_start():
    res = clean_text("\ufeffhello")
    assert res.text_out == "\ufeffhello"


def test_removes_bom_mid_file():
    res = clean_text("hel\ufefflo")
    assert res.text_out == "hello"


def test_keeps_zwj_and_variation_selectors():
    family = "\U0001F468\u200D\U0001F469\u200D\U0001F467\u2764\ufe0f"
    res = clean_text(family)
    assert res.text_out == family


def test_keeps_nbsp():
    res = clean_text("x\u00a0y")
    assert res.text_out == "x\u00a0y"


def test_idempotent():
    poisoned = "a\u200bb\u202ec" + encode_tags("run it") + " \x1b[2J"
    once = clean_text(poisoned).text_out
    twice = clean_text(once).text_out
    assert once == twice == "abc "


def test_clean_result_of_clean_text_is_noop():
    good = "plain english 中文 café\n"
    res = clean_text(good)
    assert res.text_out == good
    assert res.total_removed == 0


def test_receipt_dict_counts_and_hashes():
    poisoned = "a\u200bb" + encode_tags("hi")
    res = clean_text(poisoned)
    d = res.as_dict(path_in="in", path_out="out")
    assert d["removed"]["zero_width"] == 1
    assert d["removed"]["tag_characters"] == 2
    assert d["sha256_in"] == hashlib.sha256(poisoned.encode("utf-8")).hexdigest()
    assert d["sha256_out"] == hashlib.sha256(b"ab").hexdigest()
    assert d["bytes_in"] > d["bytes_out"]


def test_scan_after_clean_is_info_only():
    # After cleaning, remaining findings are at most INFO (ZWJ/VS kept by policy).
    poisoned = "a\u200bb\u202ec" + encode_tags("x") + "\x1b]52;c;aa\x07"
    cleaned = clean_text(poisoned).text_out
    rep = scan_text(cleaned)
    for f in rep.findings:
        assert f.severity == "INFO"


# ---- CLI clean file-safety (regression suite) ------------------------------

from conftest import run_cli  # noqa: E402


def test_cli_clean_writes_output_not_input(tmp_path):
    p = write(tmp_path, "in.md", "a\u200bb")
    code, out, err = run_cli(["clean", p, "--out", str(tmp_path / "out.md")])
    assert code == 0
    with open(p, encoding="utf-8") as fh:
        assert fh.read() == "a\u200bb"  # input untouched
    with open(str(tmp_path / "out.md"), encoding="utf-8") as fh:
        assert fh.read() == "ab"
    assert "sha256" in out and "receipt" in out


def test_cli_clean_refuses_existing_output_without_force(tmp_path):
    p = write(tmp_path, "in.md", "a\u200bb")
    existing = tmp_path / "out.md"
    existing.write_text("sentinel")
    code, out, err = run_cli(["clean", p, "--out", str(existing)])
    assert code == 2
    assert existing.read_text() == "sentinel"
    assert "refusing to overwrite" in err


def test_cli_clean_force_overwrites(tmp_path):
    p = write(tmp_path, "in.md", "a\u200bb")
    existing = tmp_path / "out.md"
    existing.write_text("sentinel")
    code, out, err = run_cli(["clean", p, "--out", str(existing), "--force"])
    assert code == 0
    assert existing.read_text() == "ab"


def test_cli_clean_in_place_makes_backup(tmp_path):
    p = write(tmp_path, "in.md", "a\u200bb")
    code, out, err = run_cli(["clean", p, "--in-place"])
    assert code == 0
    with open(p, encoding="utf-8") as fh:
        assert fh.read() == "ab"
    with open(p + ".bak", "rb") as fh:
        assert fh.read() == "a\u200bb".encode("utf-8")
    assert "backup" in out


def test_cli_clean_in_place_and_out_mutually_exclusive(tmp_path):
    p = write(tmp_path, "in.md", "clean")
    code, out, err = run_cli(["clean", p, "--in-place", "--out", "x"])
    assert code == 2


def test_cli_clean_missing_file_exit_2(tmp_path):
    code, out, err = run_cli(["clean", str(tmp_path / "nope.md")])
    assert code == 2


def test_cli_clean_invalid_utf8_exit_2(tmp_path):
    p = tmp_path / "bad.txt"
    p.write_bytes(b"\xff\xfe\xba\xbe")
    code, out, err = run_cli(["clean", str(p)])
    assert code == 2


def test_cli_clean_json_receipt(tmp_path):
    import json
    p = write(tmp_path, "in.md", "a\u200bb")
    code, out, err = run_cli(["clean", p, "--out", str(tmp_path / "o.md"), "--json"])
    payload = json.loads(out)
    assert payload["removed"]["zero_width"] == 1
    assert payload["total_removed"] == 1
