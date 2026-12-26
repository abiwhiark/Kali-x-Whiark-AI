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


# ── binary strings, ZIP inspection, extended & chained decoding ──────────

def test_binary_strings_scanned_when_enabled(tmp_path):
    b = tmp_path / "sample.bin"
    b.write_bytes(b"\x7fELF\x02\x01\x00\x00junk\x00flag{in_binary_strings}\x00\xff")
    report = scan_path(str(b), scan_binaries=True)
    assert [h.flag for h in report.flags] == ["flag{in_binary_strings}"]

    exec_res = asyncio.run(ctf_flag_hunt_executor({"path": str(b)}))
    assert exec_res["flag_count"] == 1


def test_zip_archive_members_scanned(tmp_path):
    import zipfile
    zpath = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("secret/flag.txt", "picoCTF{z1pp3d_fl4g}")
    report = scan_path(str(zpath), scan_binaries=True)
    assert [h.flag for h in report.flags] == ["picoCTF{z1pp3d_fl4g}"]


def test_extended_and_chained_decoders():
    import urllib.parse

    # base32
    b32 = base64.b32encode(b"flag{b32_ok}").decode()
    assert "flag{b32_ok}" in [h.flag for h in find_flags(b32, decode=True)]

    # binary 8-bit ASCII
    binary_str = " ".join(f"{ord(c):08b}" for c in "flag{bin_ok}")
    assert "flag{bin_ok}" in [h.flag for h in find_flags(binary_str, decode=True)]

    # decimal ASCII
    dec_str = " ".join(str(ord(c)) for c in "flag{dec_ok}")
    assert "flag{dec_ok}" in [h.flag for h in find_flags(dec_str, decode=True)]

    # Caesar shift +5 (encoding "flag{c43s4r}") -> decode shift +21
    caesar = "".join(
        chr((ord(c) - 97 + 5) % 26 + 97) if "a" <= c <= "z" else c
        for c in "flag{caesar}"
    )
    assert "flag{caesar}" in [h.flag for h in find_flags(caesar, decode=True)]

    # chained: url(base64(hex("flag{chain}")))
    inner_hex = b"flag{chain}".hex()
    mid_b64 = base64.b64encode(inner_hex.encode()).decode()
    outer_url = urllib.parse.quote(mid_b64, safe="")
    hits = find_flags(outer_url, decode=True)
    assert "flag{chain}" in [h.flag for h in hits]


def test_web_hunt_decodes_headers_crawls_links_and_reads_zip(monkeypatch):
    import io
    import zipfile
    from backend.services import ctf as ctf_mod

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("inner.txt", "flag{web_zip}")
    zip_bytes = zbuf.getvalue()

    b64_hdr = base64.b64encode(b"flag{b64_header}").decode()
    fake_site = {
        "http://ctf.local/": (
            200,
            {"Content-Type": "text/html", "X-Flag": b64_hdr},
            b'<a href="/hidden.js">js</a><a href="/src.zip">zip</a>',
        ),
        "http://ctf.local/hidden.js": (
            200,
            {"Content-Type": "application/javascript"},
            b"const k = 'flag{crawled_js}';",
        ),
        "http://ctf.local/src.zip": (
            200,
            {"Content-Type": "application/zip"},
            zip_bytes,
        ),
    }

    def fake_get_raw(url, timeout):
        return fake_site.get(url, (404, {}, b""))

    monkeypatch.setattr(ctf_mod, "_http_get_raw", fake_get_raw)
    res = ctf_mod.hunt_web("http://ctf.local", paths=["/"], crawl=True)
    found = {f["flag"] for f in res["flags"]}
    assert "flag{b64_header}" in found
    assert "flag{crawled_js}" in found
    assert "flag{web_zip}" in found


def test_ctf_triage_identifies_elf_embedded_zip_and_flags(tmp_path):
    from backend.services.ctf import triage_challenge

    # Build a fake ELF with an appended ZIP signature and embedded flag string
    payload = b"\x7fELF\x02\x01\x00\x00" + b"A" * 32 + b"PK\x03\x04dummy" + b"\x00flag{triaged}\x00"
    sample = tmp_path / "crackme"
    sample.write_bytes(payload)

    res = triage_challenge(str(sample))
    assert res["file_type"] == "ELF binary"
    assert res["flag_count"] == 1
    assert res["flags"][0]["flag"] == "flag{triaged}"
    assert any(s["type"] == "ZIP archive" for s in res["embedded_signatures"])
    tool_names = {s["tool"] for s in res["recommended_next_steps"]}
    assert {"checksec", "strings", "radare2", "gdb", "binwalk"} <= tool_names


def test_chat_mode_exposes_all_ctf_tools():
    from backend.services.agent.orchestrator import AgentOrchestrator

    orch = AgentOrchestrator()
    chat_ids = {t.id for t in orch._get_chat_tools()}
    assert {"ctf_flag_hunt", "ctf_web_hunt", "ctf_triage"} <= chat_ids
