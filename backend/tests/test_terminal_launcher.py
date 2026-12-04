"""
Tests for the terminal launcher
===============================
No terminal window is ever opened: `subprocess.Popen` is replaced with a stub,
so these tests cover emulator detection, the per-emulator argv construction,
session bookkeeping, output reading and error handling.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend.services import terminal_launcher as tl


class FakePopen:
    next_pid = 4321

    def __init__(self, cmd, **kwargs):
        self.cmd = cmd
        self.kwargs = kwargs
        self.pid = FakePopen.next_pid


@pytest.fixture(autouse=True)
def clean_sessions():
    tl._sessions.clear()
    yield
    tl._sessions.clear()


@pytest.fixture
def fake_popen(monkeypatch):
    """Replace Popen in the launcher and hand back the list of spawned argv."""
    spawned: list[FakePopen] = []

    def _popen(cmd, **kwargs):
        proc = FakePopen(cmd, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(tl.subprocess, "Popen", _popen)
    return spawned


@pytest.fixture
def terminal_available(monkeypatch):
    monkeypatch.setattr(tl, "_find_terminal", lambda: "xterm")


# ─── Emulator detection ──────────────────────────────────────────────

def test_find_terminal_returns_first_emulator_on_path(monkeypatch):
    monkeypatch.setattr(
        tl,
        "shutil",
        SimpleNamespace(
            which=lambda name: "/usr/bin/gnome-terminal"
            if name == "gnome-terminal"
            else None
        ),
    )

    # xterm is preferred but missing, so the next one wins
    assert tl._find_terminal() == "gnome-terminal"


def test_find_terminal_returns_none_when_nothing_is_installed(monkeypatch):
    monkeypatch.setattr(tl, "shutil", SimpleNamespace(which=lambda name: None))

    assert tl._find_terminal() is None


# ─── argv construction ───────────────────────────────────────────────

@pytest.mark.parametrize(
    "terminal", ["xterm", "gnome-terminal", "xfce4-terminal", "konsole", "tilix"]
)
def test_build_terminal_command_wraps_command_and_logs(terminal):
    cmd = tl._build_terminal_command(terminal, "Kali Scan", "nmap -sV 10.0.0.1", "/tmp/out.log")

    assert cmd[0] == terminal
    # The tool command and its log target must both reach the shell
    assert any("nmap -sV 10.0.0.1" in part for part in cmd)
    assert any("/tmp/out.log" in part for part in cmd)
    # ...and the window stays open so the user can read the output
    assert any("read" in part for part in cmd)


def test_build_terminal_command_sets_the_title_for_each_emulator():
    for terminal in ("xterm", "gnome-terminal", "xfce4-terminal", "konsole", "tilix"):
        cmd = tl._build_terminal_command(terminal, "My Title", "id", "/tmp/l.log")
        assert any("My Title" in part for part in cmd), terminal


def test_build_terminal_command_uses_e_flag_for_unknown_emulators():
    cmd = tl._build_terminal_command("some-term", "T", "id", "/tmp/l.log")

    assert cmd[0] == "some-term"
    assert cmd[1] == "-e"
    assert "id" in cmd[2]


def test_gnome_terminal_keeps_its_double_dash_separator():
    cmd = tl._build_terminal_command("gnome-terminal", "T", "id", "/tmp/l.log")

    assert "--title=T" in cmd
    assert cmd[1] == "--title=T"
    assert cmd[2] == "--"


# ─── open_terminal ───────────────────────────────────────────────────

def test_open_terminal_reports_missing_emulator(monkeypatch):
    monkeypatch.setattr(tl, "_find_terminal", lambda: None)

    result = tl.open_terminal("nmap -sV 10.0.0.1")

    assert isinstance(result, str)
    assert "No terminal emulator found" in result
    assert "apt install xterm" in result


def test_open_terminal_spawns_detached_window(terminal_available, fake_popen):
    session = tl.open_terminal("nmap -sV 10.0.0.1", title="Kali Scan")

    assert isinstance(session, tl.TerminalSession)
    assert session.terminal == "xterm"
    assert session.command == "nmap -sV 10.0.0.1"
    assert session.title == "Kali Scan"
    assert session.pid == 4321
    assert fake_popen[0].kwargs["start_new_session"] is True
    # A log file is created so output can be harvested later
    assert tl.Path(session.log_file).exists()
    assert session.session_id in [s["session_id"] for s in tl.list_sessions()]


def test_open_terminal_registers_session_for_later_output_lookup(terminal_available, fake_popen):
    session = tl.open_terminal("id", title="Check")

    tl.Path(session.log_file).write_text("uid=0(root) gid=0(root)\n", encoding="utf-8")

    assert tl.get_session_output(session.session_id) == "uid=0(root) gid=0(root)\n"
    assert session.read_output() == "uid=0(root) gid=0(root)\n"


def test_open_terminal_waits_before_reading_when_asked(
    terminal_available, fake_popen, monkeypatch
):
    slept: list[float] = []
    monkeypatch.setattr(tl.time, "sleep", lambda seconds: slept.append(seconds))

    session = tl.open_terminal("id", wait_for_output=True, wait_seconds=2.5)

    assert isinstance(session, tl.TerminalSession)
    assert slept == [2.5]
    # The fake window never wrote anything, so the captured log is empty
    assert session.output == ""


def test_open_terminal_reports_spawn_failure(terminal_available, monkeypatch):
    def _boom(cmd, **kwargs):
        raise OSError("no display available")

    monkeypatch.setattr(tl.subprocess, "Popen", _boom)

    result = tl.open_terminal("id")

    assert isinstance(result, str)
    assert result == "Failed to open terminal: no display available"
    assert tl.list_sessions() == []


def test_get_session_output_reports_unknown_session():
    assert tl.get_session_output("term_does_not_exist") == "Session 'term_does_not_exist' not found."


def test_session_to_dict_exposes_metadata(terminal_available, fake_popen):
    session = tl.open_terminal("id", title="Meta")
    data = session.to_dict()

    assert set(data) == {
        "session_id", "title", "command", "terminal", "log_file", "pid", "opened_at",
    }
    assert data["pid"] == 4321
    assert data["command"] == "id"


# ─── Convenience wrappers ────────────────────────────────────────────

@pytest.fixture
def captured_open(monkeypatch):
    calls: list[dict] = []

    def _open(command, title="", **kwargs):
        calls.append({"command": command, "title": title, **kwargs})
        return tl.TerminalSession(
            session_id="term_fake", title=title, command=command,
            terminal="xterm", log_file="/tmp/fake.log",
        )

    monkeypatch.setattr(tl, "open_terminal", _open)
    return calls


def test_open_tool_terminal_builds_nmap_command(captured_open):
    tl.open_tool_terminal("nmap", target="10.0.0.1")

    assert captured_open[0]["command"] == "nmap -sV -sC --open 10.0.0.1"
    assert "NMAP" in captured_open[0]["title"]
    assert "10.0.0.1" in captured_open[0]["title"]


def test_open_tool_terminal_appends_extra_args(captured_open):
    tl.open_tool_terminal("nmap", args="--fast", target="10.0.0.1")

    assert captured_open[0]["command"] == "nmap -sV -sC --open 10.0.0.1 --fast"


def test_open_tool_terminal_falls_back_for_unknown_tools(captured_open):
    tl.open_tool_terminal("my-tool", args="--flag", target="10.0.0.1")

    assert captured_open[0]["command"] == "my-tool --flag 10.0.0.1"


def test_open_metasploit_terminal_starts_quiet_console(captured_open):
    tl.open_metasploit_terminal()

    assert captured_open[0]["command"] == "msfconsole -q"
    assert "Metasploit" in captured_open[0]["title"]
