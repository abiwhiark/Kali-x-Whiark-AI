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


def test_init_readline_configures_history_and_bindings(cli, monkeypatch, tmp_path):
    calls = []

    class FakeReadline:
        __doc__ = "Importing this module enables command line editing using GNU readline."

        def parse_and_bind(self, spec):
            calls.append(("bind", spec))

        def set_history_length(self, length):
            calls.append(("len", length))

        def read_history_file(self, path):
            calls.append(("read", path))

        def write_history_file(self, path):
            calls.append(("write", path))

    hist_file = tmp_path / ".cli_history"
    hist_file.write_text("help\n", encoding="utf-8")

    monkeypatch.setattr(cli, "_READLINE_MOD", None)
    monkeypatch.setattr(cli, "_HAS_NATIVE_READLINE", True)
    monkeypatch.setattr(cli, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(cli, "_HISTORY_FILE", hist_file)
    monkeypatch.setitem(__import__("sys").modules, "readline", FakeReadline())

    rl = cli._init_readline()
    assert rl is not None
    assert ("bind", "tab: complete") in calls
    assert ("len", 500) in calls
    assert ("read", str(hist_file)) in calls


def test_readline_prompt_wraps_ansi_and_passes_prompt_to_input(cli, monkeypatch):
    seen_prompts = []
    monkeypatch.setattr(cli, "_READLINE_MOD", object())
    monkeypatch.setattr(cli, "_HAS_NATIVE_READLINE", True)
    monkeypatch.setattr(cli, "HAS_RICH", True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p="": (seen_prompts.append(p), "tools")[1])

    result = cli._read_command(None, " (localhost)")
    assert result == "tools"
    assert len(seen_prompts) == 1
    prompt = seen_prompts[0]
    assert not prompt.startswith("\n")
    assert "\x01" in prompt and "\x02" in prompt
    assert "KaliAI (localhost)" in prompt
