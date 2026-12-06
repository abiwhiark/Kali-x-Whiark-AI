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


@pytest.fixture(autouse=True)
def _no_install_dir_scan(request, monkeypatch):
    """Post-install verification must never scan this machine's real disk here."""
    if "install_dir_scan" in request.node.name:
        return
    monkeypatch.setattr(tm, "_search_install_dirs", lambda binaries: "")


def test_catalog_entries_are_unique_and_well_formed():
    ids = [spec.id for spec in tm.CATALOG]
    assert len(ids) == len(set(ids))
    for spec in tm.CATALOG:
        assert spec.binaries, spec.id
        assert spec.description and spec.category
        assert (spec.apt or spec.pip or spec.go or spec.winget or spec.choco
                or spec.gem or spec.cargo or spec.manual), spec.id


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
async def test_install_of_an_uncatalogued_tool_is_manual_without_a_package_manager():
    result = await tm.install_tool("definitely-not-a-tool", confirm=True,
                                   resolver=_resolver({}))
    assert result["status"] == "manual"
    assert "package manager" in result["hint"]


@pytest.mark.asyncio
async def test_install_without_a_name_is_refused():
    result = await tm.install_tool("   ", confirm=True, resolver=_resolver({}))
    assert result["status"] == "unknown_tool"


def test_install_dir_scan_finds_a_binary_that_is_not_on_path(monkeypatch, tmp_path):
    monkeypatch.setattr(tm.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "missing"))
    vendor = tmp_path / "Wireshark"
    vendor.mkdir()
    (vendor / "tshark.exe").write_text("")
    found = tm._search_install_dirs(["tshark"])
    assert found.endswith("tshark.exe")
    assert tm._search_install_dirs(["definitely-not-installed"]) == ""


def test_catalog_covers_a_wide_slice_of_kali_tools():
    for tool_id in ("nmap", "nuclei", "sqlmap", "hydra", "searchsploit", "kerbrute",
                    "gitleaks", "volatility3", "wafw00f", "testssl", "evil-winrm",
                    "sleuthkit", "ghidra", "sslyze", "httpx", "katana", "bettercap"):
        assert tool_id in tm.CATALOG_BY_ID, tool_id
    assert len(tm.CATALOG) > 100


def test_installing_wireshark_maps_to_the_package_that_ships_tshark():
    assert tm.resolve_tool_name("wireshark") == "tshark"
    spec = tm.CATALOG_BY_ID["tshark"]
    assert spec.winget == "WiresharkFoundation.Wireshark"
    assert "tshark" in spec.binaries


def test_search_catalog_finds_tools_by_purpose():
    ids = {spec.id for spec in tm.search_catalog("screenshot every host")}
    assert "gowitness" in ids
    assert tm.search_catalog("") == []


def test_generic_plan_installs_an_uncatalogued_package(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "win32")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    plans = tm.plan_install("some-new-tool", _resolver({"winget": r"C:\winget.exe"}))
    assert plans and plans[0].manager == "winget"
    assert plans[0].command[-1] == "some-new-tool"
    assert plans[0].needs_root is False


def test_generic_plan_needs_root_on_linux(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    plans = tm.plan_install("some-new-tool", _resolver({"apt-get": "/usr/bin/apt-get"}))
    assert plans[0].manager == "apt"
    assert plans[0].needs_root is True


def test_generic_plan_refuses_shell_metacharacters(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    plans = tm.plan_install("nmap; rm -rf /", _resolver({"apt-get": "/usr/bin/apt-get"}))
    assert plans == []
    plans = tm.plan_install("--force", _resolver({"apt-get": "/usr/bin/apt-get"}))
    assert plans == []


@pytest.mark.asyncio
async def test_generic_install_preview_runs_nothing(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: True)
    calls: list[list[str]] = []

    async def _exec(command, timeout):
        calls.append(command)
        return 0, "", ""

    result = await tm.install_tool(
        "some-new-tool", confirm=False,
        resolver=_resolver({"apt-get": "/usr/bin/apt-get"}), exec_fn=_exec,
    )
    assert result["status"] == "needs_confirmation"
    assert calls == []


@pytest.mark.asyncio
async def test_generic_install_succeeds_only_when_the_binary_appears(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: True)
    state = {"apt-get": "/usr/bin/apt-get"}

    def resolver(binary: str):
        return state.get(binary)

    async def _exec(command, timeout):
        state["some-new-tool"] = "/usr/bin/some-new-tool"
        return 0, "done", ""

    result = await tm.install_tool("some-new-tool", confirm=True,
                                   resolver=resolver, exec_fn=_exec)
    assert result["status"] == "installed"
    assert result["path"] == "/usr/bin/some-new-tool"


@pytest.mark.asyncio
async def test_generic_install_never_claims_unverified_success(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "linux")
    monkeypatch.setattr(tm, "_is_elevated", lambda: True)

    async def _exec(command, timeout):
        return 0, "Successfully installed", ""

    result = await tm.install_tool(
        "some-new-tool", confirm=True,
        resolver=_resolver({"apt-get": "/usr/bin/apt-get"}), exec_fn=_exec,
    )
    assert result["status"] == "installed_unverified"
    assert result["error"] == ""


def test_install_plan_for_uninstallable_tool_is_manual(monkeypatch):
    monkeypatch.setattr(tm.sys, "platform", "win32")
    monkeypatch.setattr(tm, "_is_elevated", lambda: False)
    result = tm.plan_install("sqlmap", _resolver({}))
    assert result == []
    spec = tm.CATALOG_BY_ID["sqlmap"]
    assert "WSL" in spec.manual
