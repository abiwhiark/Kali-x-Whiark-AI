"""Tests for the system tool manager.

Everything is resolver-injected, so no test depends on what is installed on the
machine running the suite.
"""

from __future__ import annotations

import pytest

from backend.services import tool_manager as tm


def _resolver(mapping: dict[str, str]):
    def _resolve(binary: str) -> str | None:
        return mapping.get(binary)
    return _resolve


LINUX_MANAGERS = {"apt-get": "/usr/bin/apt-get", "pip3": "/usr/bin/pip3", "go": "/usr/bin/go"}


def test_catalog_entries_are_unique_and_well_formed():
    ids = [spec.id for spec in tm.CATALOG]
    assert len(ids) == len(set(ids))
    for spec in tm.CATALOG:
        assert spec.binaries, spec.id
        assert spec.description and spec.category
        assert spec.apt or spec.pip or spec.go or spec.winget or spec.choco or spec.manual, spec.id


def test_scan_installed_only_reports_present_binaries():
    resolver = _resolver({"nmap": "/usr/bin/nmap", "sqlmap": "/usr/bin/sqlmap"})
    found = tm.scan_installed(resolver)
    assert set(found) == {"nmap", "sqlmap"}
    assert found["nmap"]["path"] == "/usr/bin/nmap"


def test_scan_installed_accepts_alternative_binary_names():
    resolver = _resolver({"ncat": "/usr/bin/ncat"})
    assert "netcat" in tm.scan_installed(resolver)


def test_resolve_tool_name_handles_aliases_and_binaries():
    assert tm.resolve_tool_name("nmap") == "nmap"
    assert tm.resolve_tool_name("msf") == "metasploit"
    assert tm.resolve_tool_name("nxc") == "netexec"
    assert tm.resolve_tool_name("msfconsole") == "metasploit"
    assert tm.resolve_tool_name("nc") == "netcat"
    assert tm.resolve_tool_name("not-a-tool") == ""


def test_needs_for_query_finds_the_tools_a_request_implies():
    needed = tm.needs_for_query("find sql injection and xss on this wordpress site")
    assert "sqlmap" in needed
    assert "wpscan" in needed
    assert any(tool in needed for tool in ("dalfox", "xsstrike"))
    assert tm.needs_for_query("just say hello") == []


def test_missing_for_query_separates_installed_from_missing():
    resolver = _resolver({"nmap": "/usr/bin/nmap", "apt-get": "/usr/bin/apt-get"})
    report = tm.missing_for_query("run a port scan and a nuclei vuln scan", resolver)
    assert "nmap" in report["installed"]
    assert "nuclei" in report["missing"]
    assert "nuclei" in report["plans"]


def test_inventory_summarises_platform_and_catalogue(monkeypatch):
    monkeypatch.setattr(tm, "list_system_executables", lambda limit=4000: ["a", "b", "c"])
    resolver = _resolver({"nmap": "/usr/bin/nmap"})
    data = tm.inventory(resolver)
    assert data["installed_count"] == 1
    assert data["path_binaries"] == 3
    assert [item["id"] for item in data["catalog_installed"]] == ["nmap"]
    assert "nuclei" in data["missing"]
    assert "managers" in data["platform"]
    assert "catalog tools installed" in tm.summarise_inventory(data)


def test_plan_install_prefers_winget_on_windows(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "win32")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    resolver = _resolver({"winget": r"C:\winget.exe", "pip": r"C:\pip.exe"})
    plans = tm.plan_install("nmap", resolver)
    assert plans[0].manager == "winget"
    assert plans[0].command[:3] == ["winget", "install", "--id"]
    assert plans[0].needs_root is False


def test_plan_install_uses_pip_when_that_is_all_there_is(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "win32")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    resolver = _resolver({"pip": r"C:\pip.exe"})
    plans = tm.plan_install("impacket", resolver)
    assert plans and plans[0].manager == "pip"
    assert "impacket" in plans[0].command


def test_plan_install_marks_apt_as_needing_root(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    plans = tm.plan_install("nmap", _resolver({"apt-get": "/usr/bin/apt-get"}))
    assert plans[0].manager == "apt"
    assert plans[0].needs_root is True


@pytest.mark.asyncio
async def test_install_without_confirmation_runs_nothing(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    calls: list[list[str]] = []

    async def _exec(command, timeout):
        calls.append(command)
        return 0, "", ""

    result = await tm.install_tool(
        "nmap", confirm=False,
        resolver=_resolver({"apt-get": "/usr/bin/apt-get"}), exec_fn=_exec,
    )
    assert result["status"] == "needs_confirmation"
    assert calls == []
    assert result["plans"]


@pytest.mark.asyncio
async def test_install_reports_already_installed():
    async def _exec(command, timeout):  # pragma: no cover - must not run
        raise AssertionError("installer must not run for an installed tool")

    result = await tm.install_tool(
        "nmap", confirm=True,
        resolver=_resolver({"nmap": "/usr/bin/nmap", "apt-get": "/usr/bin/apt-get"}),
        exec_fn=_exec,
    )
    assert result["status"] == "already_installed"
    assert result["path"] == "/usr/bin/nmap"


@pytest.mark.asyncio
async def test_install_never_runs_sudo_and_hands_the_command_back(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    calls: list[list[str]] = []

    async def _exec(command, timeout):
        calls.append(command)
        return 0, "", ""

    result = await tm.install_tool(
        "nmap", confirm=True,
        resolver=_resolver({"apt-get": "/usr/bin/apt-get"}), exec_fn=_exec,
    )
    assert result["status"] == "manual"
    assert "sudo apt-get install -y nmap" in result["hint"]
    assert calls == []


@pytest.mark.asyncio
async def test_install_succeeds_only_when_the_binary_appears(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: True)
    state = {"apt-get": "/usr/bin/apt-get", "pip": "/usr/bin/pip"}

    def resolver(binary: str):
        return state.get(binary)

    async def _exec(command, timeout):
        state["impacket-smbserver"] = "/usr/local/bin/impacket-smbserver"
        return 0, "Successfully installed impacket", ""

    result = await tm.install_tool("impacket", confirm=True, resolver=resolver, exec_fn=_exec)
    assert result["status"] == "installed"
    assert result["path"] == "/usr/local/bin/impacket-smbserver"


@pytest.mark.asyncio
async def test_install_fails_honestly_when_the_binary_stays_missing(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: True)

    async def _exec(command, timeout):
        return 0, "E: Unable to locate package nuclei", ""

    result = await tm.install_tool(
        "nuclei", confirm=True,
        resolver=_resolver({"apt-get": "/usr/bin/apt-get"}), exec_fn=_exec,
    )
    assert result["status"] == "failed"
    assert "Unable to locate" in result["error"]


@pytest.mark.asyncio
async def test_install_unknown_tool_is_refused():
    result = await tm.install_tool("definitely-not-a-tool", confirm=True,
                                   resolver=_resolver({}))
    assert result["status"] == "unknown_tool"


def test_install_plan_for_uninstallable_tool_is_manual(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "win32")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    result = tm.plan_install("sqlmap", _resolver({}))
    assert result == []
    spec = tm.CATALOG_BY_ID["sqlmap"]
    assert "WSL" in spec.manual
