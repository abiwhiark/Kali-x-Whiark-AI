"""
Tests for the real subprocess execution path
============================================
The rest of the suite mocks or skips subprocesses. These tests actually spawn
shells through `run_system_command` (and through the `execute_command` tool)
to verify stdout/stderr capture, exit codes, timeouts, cwd handling and the
destructive-command guard.
"""

from __future__ import annotations

import os

import pytest

from backend.models.schemas import ToolCallRequest
from backend.services.system_executor import (
    SysCommandResult,
    is_dangerous_ai_command,
    run_system_command,
)


@pytest.mark.asyncio
async def test_run_system_command_captures_stdout_and_zero_exit():
    result = await run_system_command("echo kali-ai-subprocess-ok", timeout=20)

    assert result.success is True
    assert result.exit_code == 0
    assert result.stdout == "kali-ai-subprocess-ok"
    assert result.error == ""
    assert result.runtime >= 0


@pytest.mark.asyncio
async def test_run_system_command_reports_nonzero_exit():
    result = await run_system_command("exit 3", timeout=20)

    assert result.success is False
    assert result.exit_code == 3


@pytest.mark.asyncio
async def test_run_system_command_captures_stderr():
    result = await run_system_command("echo boom 1>&2", timeout=20)

    assert result.stderr.strip() == "boom"
    assert "boom" in result.to_output()


@pytest.mark.asyncio
async def test_run_system_command_kills_process_on_timeout():
    # 6 ping attempts (~5s) on Windows, sleep 5 elsewhere — both outlive timeout=1
    command = "ping -n 6 127.0.0.1 > NUL" if os.name == "nt" else "sleep 5"

    result = await run_system_command(command, timeout=1)

    assert result.success is False
    assert result.exit_code == -1
    assert "timed out" in result.error.lower()


@pytest.mark.asyncio
async def test_run_system_command_honours_cwd(tmp_path):
    command = "cd" if os.name == "nt" else "pwd"

    result = await run_system_command(command, timeout=20, cwd=str(tmp_path))

    assert result.success is True
    reported = os.path.normcase(os.path.normpath(result.stdout))
    expected = os.path.normcase(os.path.normpath(str(tmp_path)))
    assert reported == expected


@pytest.mark.asyncio
async def test_run_system_command_survives_missing_binary():
    result = await run_system_command("definitely-not-a-real-binary-kali-ai", timeout=20)

    assert result.success is False
    assert result.exit_code != 0


def test_syscommandresult_to_output_variants():
    both = SysCommandResult(
        command="c", stdout="out", stderr="err", exit_code=0, success=True, runtime=0.1
    )
    empty = SysCommandResult(
        command="c", stdout="", stderr="", exit_code=0, success=True, runtime=0.1
    )

    assert both.to_output() == "out\n\n[stderr]\nerr"
    assert empty.to_output() == "(no output, exit code 0)"


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "mkfs.ext4 /dev/sda1",
        "dd if=/dev/zero of=/dev/sda",
        "shutdown -h now",
    ],
)
def test_destructive_commands_are_refused(command):
    blocked, reason = is_dangerous_ai_command(command)

    assert blocked is True
    assert reason


def test_empty_command_is_refused():
    blocked, reason = is_dangerous_ai_command("   ")

    assert blocked is True
    assert reason == "Empty command."


@pytest.mark.parametrize("command", ["echo hi", "df -h", "ls -la /tmp", "whoami"])
def test_harmless_commands_are_allowed(command):
    blocked, reason = is_dangerous_ai_command(command)

    assert blocked is False
    assert reason == ""


@pytest.mark.asyncio
async def test_execute_command_tool_runs_real_subprocess():
    from backend.services.tool_registry.registry import create_registry

    registry = create_registry()
    request = ToolCallRequest(
        tool_id="execute_command",
        arguments={"command": "echo kali-ai-tool-ok", "timeout": 20},
        target="localhost",
    )

    result = await registry.execute(request, timeout=30)

    assert result.success is True
    assert result.output["success"] is True
    assert result.output["exit_code"] == 0
    assert "kali-ai-tool-ok" in result.output["stdout"]


@pytest.mark.asyncio
async def test_execute_command_tool_blocks_destructive_command():
    from backend.services.tool_registry.registry import create_registry

    registry = create_registry()
    request = ToolCallRequest(
        tool_id="execute_command",
        arguments={"command": "rm -rf /"},
        target="localhost",
    )

    result = await registry.execute(request, timeout=30)

    # The executor returns a structured refusal instead of spawning a process,
    # and the registry must surface that refusal as a failed tool call.
    assert result.success is False
    assert result.output["success"] is False
    assert "Refusing" in result.output["error"]
    assert "Refusing" in result.error
