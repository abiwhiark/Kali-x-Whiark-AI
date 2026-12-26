"""
The REPL prompt must never crash the CLI.

`python cli.py` on Kali (POSIX) died with a traceback from prompt_toolkit's
session.prompt(); POSIX input() already provides cursor keys and history, so the
session is Windows-only and any failure falls back to plain input.
"""

import os

import pytest


@pytest.fixture
def cli(monkeypatch):
    """Import cli, then undo the .env loading its import performs.

    cli.load_dotenv() writes the project's .env into os.environ, which would
    otherwise leak real GEMINI_MODEL values into every later test.
    """
    before = dict(os.environ)
    import cli as cli_module

    os.environ.clear()
    os.environ.update(before)
    return cli_module


class BrokenSession:
    """Stands in for a PromptSession the terminal refuses to drive."""

    def prompt(self, *args, **kwargs):
        raise RuntimeError("no console screen buffer")


class EofSession:
    def prompt(self, *args, **kwargs):
        raise EOFError


def test_posix_uses_native_readline_instead_of_prompt_toolkit(cli, monkeypatch):
    monkeypatch.setattr(cli, "_HAS_NATIVE_READLINE", True)
    assert cli._make_command_session() is None


def test_prompt_failure_falls_back_to_input(cli, monkeypatch):
    monkeypatch.setattr(cli, "_EDITING_DISABLED", False)
    monkeypatch.setattr("builtins.input", lambda *args: "scan 127.0.0.1")

    assert cli._read_command(BrokenSession(), "") == "scan 127.0.0.1"
    assert cli._EDITING_DISABLED is True
    assert cli._make_command_session() is None


def test_eof_still_ends_the_repl(cli, monkeypatch):
    monkeypatch.setattr(cli, "_EDITING_DISABLED", False)
    with pytest.raises(EOFError):
        cli._read_command(EofSession(), "")
