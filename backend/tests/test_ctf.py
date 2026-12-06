"""
Unit tests for the CTF flag hunter (backend/services/ctf.py).

These cover the contract the agent depends on: real matches are returned with
provenance, source code is NOT mistaken for a flag, and a miss is reported as a
miss rather than a fake finding.
"""

import asyncio
import base64

import pytest

from backend.services.ctf import (
    find_flags,
    scan_path,
    ctf_flag_hunt_executor,
)


# ── matching ──────────────────────────────────────────────────────────────

def test_finds_plain_flag():
    hits = find_flags("noise before flag{th1s_1s_4_fl4g} noise after")
    assert len(hits) == 1
    assert hits[0].flag == "flag{th1s_1s_4_fl4g}"
    assert hits[0].via == "plain"
    assert hits[0].offset > 0


@pytest.mark.parametrize("value,platform", [
    ("picoCTF{d0nt_us3_w34k_p4ssw0rds}", "picoCTF"),
    ("HTB{r3v3rs3_3ng1n33r}", "Hack The Box"),
    ("THM{pr1v_3sc}", "TryHackMe"),
    ("root{local_lab}", "generic"),
])
def test_named_platform_prefixes(value, platform):
    hits = find_flags(f"the flag is {value}")
    assert [h.flag for h in hits] == [value]
    assert hits[0].platform == platform


def test_finds_generic_custom_prefix():
    hits = find_flags("submit W1ARK{custom_ctf_2026} to the scoreboard")
    assert [h.flag for h in hits] == ["W1ARK{custom_ctf_2026}"]


def test_deduplicates_repeated_flag():
    text = "flag{a} flag{a} flag{a}"
    assert len(find_flags(text)) == 1


@pytest.mark.parametrize("code", [
    "if (x) { return 1; }",
    "const s = `${user.id}`;",
    "function f(ab { }",
    "def g(): return {'k': 1}",
    'SELECT * FROM t WHERE a="b"',
])
def test_source_code_is_not_a_flag(code):
    assert find_flags(code) == []


def test_empty_and_none_are_safe():
    assert find_flags("") == []
    assert find_flags(None) == []  # type: ignore[arg-type]


# ── decoding ──────────────────────────────────────────────────────────────

def test_decodes_base64_hidden_flag():
    blob = base64.b64encode(b"flag{b64_h1dd3n}").decode()
    hits = find_flags(f"payload: {blob}", decode=True)
    assert [h.flag for h in hits] == ["flag{b64_h1dd3n}"]
    assert hits[0].via == "base64"


def test_decodes_hex_hidden_flag():
    blob = b"flag{h3x_3nc0d3d}".hex()
    hits = find_flags(f"data={blob}", decode=True)
    assert [h.flag for h in hits] == ["flag{h3x_3nc0d3d}"]
    assert hits[0].via == "hex"


def test_decodes_rot13_hidden_flag():
    # rot13("synt{ebg13_s0yirq}") == "flag{rot13_f0lved}"
    hits = find_flags("synt{ebg13_s0yirq}", decode=True)
    assert "flag{rot13_f0lved}" in [h.flag for h in hits]


def test_rot13_does_not_invent_generic_flags():
    # flag{r34l} rot13s to synt{e34y}; that must never be reported as a flag.
    hits = find_flags("flag{r34l}", decode=True)
    assert [h.flag for h in hits] == ["flag{r34l}"]


def test_decoding_is_off_by_default():
    blob = base64.b64encode(b"flag{n0p3}").decode()
    assert find_flags(f"blob {blob}") == []


# ── local file scanning ───────────────────────────────────────────────────

def test_scan_single_file(tmp_path):
    f = tmp_path / "notes.txt"
    f.write_text("nothing here\nflag{f0und_1n_f1l3}\n", encoding="utf-8")
    report = scan_path(str(f))
    assert report.files_scanned == 1
    assert [h.flag for h in report.flags] == ["flag{f0und_1n_f1l3}"]


def test_scan_directory_recursive(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_text("flag{4}", encoding="utf-8")
    (tmp_path / "sub" / "b.py").write_text("x = 'flag{b}'", encoding="utf-8")
    report = scan_path(str(tmp_path), recursive=True)
    found = sorted(h.flag for h in report.flags)
    assert found == ["flag{4}", "flag{b}"]


def test_scan_directory_non_recursive(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_text("flag{top}", encoding="utf-8")
    (tmp_path / "sub" / "b.txt").write_text("flag{nested}", encoding="utf-8")
    report = scan_path(str(tmp_path), recursive=False)
    assert [h.flag for h in report.flags] == ["flag{top}"]


def test_scan_skips_binary_files(tmp_path):
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01flag{fake}\x00")
    (tmp_path / "real.txt").write_text("flag{r34l}", encoding="utf-8")
    report = scan_path(str(tmp_path))
    assert [h.flag for h in report.flags] == ["flag{r34l}"]
    assert report.files_skipped >= 1


def test_scan_missing_path_reports_error_not_flag():
    report = scan_path("C:/definitely/not/here/at/all")
    assert report.flags == []
    assert "does not exist" in report.error.lower()


def test_miss_is_reported_as_miss(tmp_path):
    f = tmp_path / "plain.txt"
    f.write_text("just ordinary text", encoding="utf-8")
    payload = scan_path(str(f)).to_dict()
    assert payload["flag_count"] == 0
    assert "No flag matched" in payload["note"]
    assert "evidence" not in payload


# ── executor contract ─────────────────────────────────────────────────────

def test_executor_requires_path():
    result = asyncio.run(ctf_flag_hunt_executor({}))
    assert "error" in result and result["error"]


def test_executor_returns_evidence_on_hit(tmp_path):
    f = tmp_path / "flag.txt"
    f.write_text("flag{3x3cut0r}", encoding="utf-8")
    result = asyncio.run(ctf_flag_hunt_executor({"path": str(f)}))
    assert result["flag_count"] == 1
    assert result["evidence"]
    assert "error" not in result
