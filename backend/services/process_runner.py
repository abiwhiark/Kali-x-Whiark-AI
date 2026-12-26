"""
Kali AI - Shared Subprocess Runner
==================================
Single place for executing external binaries and shell commands with:
  - cross-platform binary resolution (handles Windows PATHEXT wrappers);
  - strict timeouts;
  - safe pipe transport cleanup after kill() so Windows Proactor loops do not
    hang on surviving grandchildren or emit "Event loop is closed" warnings;
  - consistent ProcResult output shape.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import time
from dataclasses import dataclass
from typing import Any


@dataclass
class ProcResult:
    """Normalized subprocess execution outcome."""

    command: list[str] | str
    stdout: str
    stderr: str
    exit_code: int
    runtime: float
    timed_out: bool = False
    error: str = ""

    @property
    def success(self) -> bool:
        return not self.timed_out and self.exit_code == 0 and not self.error


def close_process_pipes(proc: Any) -> None:
    """Release asyncio pipe transports of a killed subprocess while the loop is alive."""
    for stream in (
        getattr(proc, "stdin", None),
        getattr(proc, "stdout", None),
        getattr(proc, "stderr", None),
    ):
        transport = getattr(stream, "transport", None) or getattr(stream, "_transport", None)
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()

    parent = getattr(proc, "_transport", None)
    if parent is not None:
        with contextlib.suppress(Exception):
            parent.close()


def resolve_binary(command: list[str]) -> list[str]:
    """Replace argv[0] with its resolved path (required for .cmd/.exe wrappers on Windows)."""
    if not command:
        return command
    executable = command[0]
    if not executable or os.sep in executable or (os.altsep and os.altsep in executable):
        return command
    found = shutil.which(executable)
    return [found, *command[1:]] if found else command


async def run_argv(
    command: list[str],
    timeout: int = 120,
    input_data: bytes | None = None,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
) -> ProcResult:
    """Execute an argv list without a shell (no shell-injection surface)."""
    resolved = resolve_binary(command)
    start = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *resolved,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE if input_data is not None else None,
            env=env,
            cwd=cwd,
        )
    except FileNotFoundError:
        return ProcResult(
            command=command,
            stdout="",
            stderr=f"binary not found: {command[0]}",
            exit_code=-1,
            runtime=round(time.monotonic() - start, 2),
            error=f"binary not found: {command[0]}",
        )
    except Exception as exc:
        return ProcResult(
            command=command,
            stdout="",
            stderr=f"{type(exc).__name__}: {exc}",
            exit_code=-1,
            runtime=round(time.monotonic() - start, 2),
            error=f"{type(exc).__name__}: {exc}",
        )

    try:
        out_b, err_b = await asyncio.wait_for(
            proc.communicate(input=input_data), timeout=timeout
        )
    except asyncio.TimeoutError:
        with contextlib.suppress(Exception):
            proc.kill()
        close_process_pipes(proc)
        return ProcResult(
            command=command,
            stdout="",
            stderr=f"timed out after {timeout}s",
            exit_code=-9,
            runtime=round(time.monotonic() - start, 2),
            timed_out=True,
            error=f"Command timed out after {timeout}s",
        )
    except Exception as exc:
        with contextlib.suppress(Exception):
            proc.kill()
        close_process_pipes(proc)
        return ProcResult(
            command=command,
            stdout="",
            stderr=f"{type(exc).__name__}: {exc}",
            exit_code=-1,
            runtime=round(time.monotonic() - start, 2),
            error=f"{type(exc).__name__}: {exc}",
        )

    return ProcResult(
        command=command,
        stdout=out_b.decode("utf-8", errors="replace"),
        stderr=err_b.decode("utf-8", errors="replace"),
        exit_code=proc.returncode if proc.returncode is not None else -1,
        runtime=round(time.monotonic() - start, 2),
    )


async def run_shell(
    command: str,
    timeout: int = 30,
    cwd: str | None = None,
) -> ProcResult:
    """Execute a shell command string with timeout and safe pipe cleanup."""
    start = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
    except Exception as exc:
        return ProcResult(
            command=command,
            stdout="",
            stderr="",
            exit_code=-1,
            runtime=round(time.monotonic() - start, 2),
            error=str(exc),
        )

    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        with contextlib.suppress(Exception):
            proc.kill()
        close_process_pipes(proc)
        return ProcResult(
            command=command,
            stdout="",
            stderr="",
            exit_code=-1,
            runtime=round(time.monotonic() - start, 2),
            timed_out=True,
            error=f"Command timed out after {timeout}s",
        )
    except Exception as exc:
        with contextlib.suppress(Exception):
            proc.kill()
        close_process_pipes(proc)
        return ProcResult(
            command=command,
            stdout="",
            stderr="",
            exit_code=-1,
            runtime=round(time.monotonic() - start, 2),
            error=str(exc),
        )

    return ProcResult(
        command=command,
        stdout=out_b.decode("utf-8", errors="replace"),
        stderr=err_b.decode("utf-8", errors="replace"),
        exit_code=proc.returncode or 0,
        runtime=round(time.monotonic() - start, 2),
    )
