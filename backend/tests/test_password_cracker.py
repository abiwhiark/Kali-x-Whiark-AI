"""
Tests for the password cracking module
======================================
Hydra/John/Hashcat are never executed: `run_tool` is replaced with a stub, so
these tests cover the consent gate in front of `crack_online`, the argument
hand-off to each tool, the output parsers, the strength assessment, the audit
log and the report rendering.
"""

from __future__ import annotations

import pytest

from backend.services import password_cracker as pc
from backend.services.kali_tool_runner import ToolResult
from backend.services.security.consent_gate import (
    get_consent_gate,
    reset_consent_gate,
)


@pytest.fixture(autouse=True)
def clean_state():
    """No consent and no crack log may leak in from another test."""
    reset_consent_gate()
    pc._CRACK_LOG.clear()
    yield
    reset_consent_gate()
    pc._CRACK_LOG.clear()


class _Runner:
    """Stand-in for `run_tool` that records calls and returns a fixed result."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.result = ToolResult(tool="hydra", target="t", success=True, exit_code=0)

    async def __call__(self, tool_id, args, timeout=120):
        self.calls.append({"tool_id": tool_id, "args": args, "timeout": timeout})
        return self.result


@pytest.fixture
def runner(monkeypatch):
    r = _Runner()
    monkeypatch.setattr(pc, "run_tool", r)
    return r


# ─── Consent gate ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_crack_online_refuses_without_consent(runner):
    result = await pc.crack_online("10.0.0.5", "ssh")

    assert result.success is False
    assert result.cracked_credentials == []
    assert "Consent required" in result.error
    assert "LEGAL NOTICE" in result.error
    assert "10.0.0.5" in result.error
    # Nothing may reach Hydra before the user authorizes the target
    assert runner.calls == []


@pytest.mark.asyncio
async def test_crack_online_runs_after_consent_and_parses_credentials(runner):
    get_consent_gate().grant_consent("10.0.0.5", acknowledgement="i have permission")
    runner.result = ToolResult(
        tool="hydra",
        target="10.0.0.5",
        success=True,
        exit_code=0,
        stdout="[22][ssh] host: 10.0.0.5   login: admin   password: toor\n",
    )

    result = await pc.crack_online("10.0.0.5", "ssh")

    assert result.success is True
    assert result.cracked_credentials == [
        "[22][ssh] host: 10.0.0.5   login: admin   password: toor"
    ]
    assert "LOW" in result.strength_assessment
    assert runner.calls[0]["tool_id"] == "hydra"
    assert runner.calls[0]["args"]["service"] == "ssh"
    assert runner.calls[0]["timeout"] == 300
    assert pc.get_crack_log()[-1]["cracked_count"] == 1


@pytest.mark.asyncio
async def test_crack_online_uses_kali_wordlist_defaults(runner):
    get_consent_gate().grant_consent("10.0.0.5")

    await pc.crack_online("10.0.0.5", "ftp")
    defaults = runner.calls[-1]["args"]

    assert defaults["userlist"] == "/usr/share/wordlists/metasploit/unix_users.txt"
    assert defaults["passlist"] == "/usr/share/wordlists/rockyou.txt"

    await pc.crack_online("10.0.0.5", "ftp", userlist="/tmp/users.txt")
    assert runner.calls[-1]["args"]["userlist"] == "/tmp/users.txt"


# ─── Offline hash cracking ───────────────────────────────────────────

@pytest.mark.asyncio
async def test_crack_hashes_rejects_missing_file(runner, tmp_path):
    missing = tmp_path / "hashes.txt"

    result = await pc.crack_hashes(str(missing))

    assert result.success is False
    assert f"Hash file not found: {missing}" == result.error
    assert runner.calls == []


@pytest.mark.asyncio
async def test_crack_hashes_runs_john(runner, tmp_path):
    hashfile = tmp_path / "hashes.txt"
    hashfile.write_text("alice:$1$deadbeef$cafebabe:0:0:alice:/root:/bin/bash\n")
    runner.result = ToolResult(
        tool="john",
        target=str(hashfile),
        success=True,
        exit_code=0,
        stdout="Loaded 1 password hash (md5crypt)\n\nhunter2          (alice)\nSession completed.\n",
    )

    result = await pc.crack_hashes(str(hashfile))

    assert result.tool == "john"
    assert runner.calls[0]["tool_id"] == "john"
    assert runner.calls[0]["args"]["hashfile"] == str(hashfile)
    assert runner.calls[0]["timeout"] == 600
    assert any("hunter2" in line for line in result.cracked_credentials)
    assert pc.get_crack_log()[-1]["tool"] == "john"


@pytest.mark.asyncio
async def test_crack_hashes_runs_hashcat_with_hash_type(runner, tmp_path):
    hashfile = tmp_path / "ntlm.txt"
    hashfile.write_text("8846f7eaee8fb117ad06bdd830b7586c\n")
    runner.result = ToolResult(
        tool="hashcat",
        target=str(hashfile),
        success=True,
        exit_code=0,
        stdout=(
            "Session..........: hashcat\n"
            "Status...........: Cracked\n"
            "8846f7eaee8fb117ad06bdd830b7586c:password\n"
        ),
    )

    result = await pc.crack_hashes(str(hashfile), mode="hashcat", hash_type="1000")

    assert result.tool == "hashcat"
    assert runner.calls[0]["tool_id"] == "hashcat"
    assert runner.calls[0]["args"]["mode"] == "1000"
    assert result.cracked_credentials == ["8846f7eaee8fb117ad06bdd830b7586c:password"]


@pytest.mark.asyncio
async def test_crack_hashes_is_offline_so_no_consent_needed(runner, tmp_path):
    hashfile = tmp_path / "hashes.txt"
    hashfile.write_text("x\n")
    runner.result = ToolResult(tool="john", target=str(hashfile), success=True, exit_code=0)

    result = await pc.crack_hashes(str(hashfile))

    assert result.success is True
    assert get_consent_gate().all_consented_targets() == []


# ─── Parsers ─────────────────────────────────────────────────────────

def test_parse_hydra_output_keeps_only_matched_credentials():
    output = (
        "Hydra v9.5 starting\n"
        "[22][ssh] host: 10.0.0.5   login: admin   password: toor\n"
        "[DATA] attacking ssh://10.0.0.5:22/\n"
        "[22][ssh] host: 10.0.0.5   login: root   password: 123456\n"
        "1 of 1 target successfully completed, 2 valid passwords found\n"
    )

    parsed = pc._parse_hydra_output(output)

    assert len(parsed) == 2
    assert all("login:" in line and "password:" in line for line in parsed)


def test_parse_john_output_skips_progress_lines():
    output = "Using default input encoding: UTF-8\nLoaded 1 password hash\n\nhunter2          (alice)\nSession completed.\n"

    parsed = pc._parse_john_output(output)

    assert all("Using" not in line for line in parsed)
    assert any("hunter2" in line for line in parsed)


def test_parse_hashcat_output_keeps_hash_plain_pairs():
    output = (
        "Session..........: hashcat\n"
        "Status...........: Cracked\n"
        "\n"
        "8846f7eaee8fb117ad06bdd830b7586c:password\n"
    )

    parsed = pc._parse_hashcat_output(output)

    assert parsed == ["8846f7eaee8fb117ad06bdd830b7586c:password"]


def test_parsers_return_empty_list_for_empty_output():
    assert pc._parse_hydra_output("") == []
    assert pc._parse_john_output("") == []
    assert pc._parse_hashcat_output("") == []


# ─── Strength assessment ─────────────────────────────────────────────

@pytest.mark.parametrize(
    ("count", "expected"),
    [
        (0, "STRONG"),
        (1, "LOW"),
        (2, "WEAK"),
        (4, "WEAK"),
        (5, "CRITICALLY WEAK"),
    ],
)
def test_assess_strength_scales_with_cracked_count(count, expected):
    result = ToolResult(tool="hydra", target="t", success=True)

    assert expected in pc._assess_strength(["cred"] * count, result)


# ─── Report rendering ────────────────────────────────────────────────

def test_report_section_lists_cracked_credentials_and_remediation():
    result = pc.CrackResult(
        tool="hydra",
        target="10.0.0.5",
        success=True,
        cracked_credentials=["login: admin   password: toor"],
        strength_assessment="Password strength is LOW — 1 credential cracked.",
        raw_output="[22][ssh] host: 10.0.0.5",
    )

    report = result.report_section()

    assert "Password Strength Assessment — 10.0.0.5" in report
    assert "Cracked Credentials Found" in report
    assert "login: admin   password: toor" in report
    assert "Remediation" in report
    assert "MFA" in report
    assert "**Assessment:**" in report
    assert "[22][ssh] host: 10.0.0.5" in report


def test_report_section_celebrates_strong_passwords_when_nothing_cracked():
    result = pc.CrackResult(tool="john", target="/tmp/hashes.txt", success=True)

    report = result.report_section()

    assert "🔒 Not cracked / Strong" in report
    assert "No weak credentials found." in report
    assert "Cracked Credentials Found" not in report


def test_report_section_truncates_huge_raw_output():
    result = pc.CrackResult(
        tool="hashcat", target="h", success=True, raw_output="A" * 4000
    )

    report = result.report_section()

    assert "A" * 3000 in report
    assert "A" * 3001 not in report


# ─── Audit log ───────────────────────────────────────────────────────

def test_get_crack_log_returns_a_copy():
    log = pc.get_crack_log()
    log.append({"tool": "injected"})

    assert pc.get_crack_log() == []
