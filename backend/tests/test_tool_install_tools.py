"""Tests for the self-installation tools the agent can call.

The registry tools look at the real machine only through tool_manager, which is
monkeypatched here so the suite never installs anything or depends on what this
host happens to have.
"""

from __future__ import annotations

import pytest

from backend.services import tool_manager as tm
from backend.services.tool_registry import registry as registry_module


@pytest.fixture(autouse=True)
def _clean_install_state():
    registry_module._PENDING_INSTALLS.clear()
    registry_module._INSTALLS_THIS_SESSION = 0
    yield
    registry_module._PENDING_INSTALLS.clear()
    registry_module._INSTALLS_THIS_SESSION = 0


@pytest.fixture
def registry():
    return registry_module.create_registry()


def test_installation_tools_are_registered(registry):
    for tool_id in ("tool_inventory", "tool_gap_analysis", "tool_install"):
        assert registry.tool_exists(tool_id), tool_id


@pytest.mark.asyncio
async def test_inventory_tool_reports_installed_and_missing(monkeypatch, registry):
    monkeypatch.setattr(
        tm, "inventory",
        lambda resolver=None: {
            "platform": {"os": "linux", "distro": "Kali", "elevated": False,
                         "managers": {"apt": "/usr/bin/apt-get"}},
            "installed": {"nmap": {"binary": "nmap", "path": "/usr/bin/nmap"}},
            "missing": ["nuclei"],
            "installed_count": 1,
            "catalog_count": 2,
            "path_binaries": 5,
            "catalog_installed": [{"id": "nmap", "category": "Recon",
                                   "description": "port scan", "path": "/usr/bin/nmap"}],
            "catalog_missing": [{"id": "nuclei", "category": "Web", "description": "scanner"}],
        },
    )

    result = await registry.execute(
        registry_module.ToolCallRequest(tool_id="tool_inventory", arguments={}, target="localhost")
    )
    assert result.success
    assert result.output["installed"] == ["nmap"]
    assert result.output["missing"] == ["nuclei"]
    assert "1/2 catalog tools" in result.output["summary"]


@pytest.mark.asyncio
async def test_gap_analysis_names_the_missing_tools_and_their_commands(monkeypatch, registry):
    report = {
        "query": "scan a wordpress site for xss",
        "needed": ["wpscan", "dalfox"],
        "installed": ["wpscan"],
        "missing": ["dalfox"],
        "plans": {"dalfox": [tm.InstallPlan("apt", ["apt-get", "install", "-y", "dalfox"],
                                            True, "apt-get install dalfox")]},
    }
    monkeypatch.setattr(tm, "missing_for_query", lambda query, resolver=None: report)

    result = await registry.execute(
        registry_module.ToolCallRequest(
            tool_id="tool_gap_analysis",
            arguments={"task": "scan a wordpress site for xss"},
            target="localhost",
        )
    )
    assert result.success
    assert result.output["missing"] == ["dalfox"]
    assert result.output["install_plans"]["dalfox"][0]["label"] == "apt-get install dalfox"
    assert "tool_install" in result.output["next_step"]


@pytest.mark.asyncio
async def test_install_tool_preview_does_not_install(monkeypatch, registry):
    calls: list[tuple[str, bool]] = []

    async def _install(tool, confirm=False, resolver=None, exec_fn=None, timeout=900):
        calls.append((tool, confirm))
        return {"status": "needs_confirmation", "tool": tool,
                "plans": [tm.InstallPlan("apt", ["apt-get", "install", "-y", "nmap"],
                                         True, "apt-get install nmap").to_dict()]}

    monkeypatch.setattr(tm, "install_tool", _install)

    result = await registry.execute(
        registry_module.ToolCallRequest(tool_id="tool_install", arguments={"tool": "nmap"},
                                        target="localhost")
    )
    assert result.success
    assert calls == [("nmap", False)]
    assert "confirm=true" in result.output["message"]
    assert "nmap" in registry_module._PENDING_INSTALLS


@pytest.mark.asyncio
async def test_install_tool_refuses_to_run_without_a_preview(monkeypatch, registry):
    calls: list[tuple[str, bool]] = []

    async def _install(tool, confirm=False, resolver=None, exec_fn=None, timeout=900):
        calls.append((tool, confirm))
        return {"status": "installed", "tool": tool, "path": "/usr/bin/nmap"}

    monkeypatch.setattr(tm, "install_tool", _install)

    result = await registry.execute(
        registry_module.ToolCallRequest(
            tool_id="tool_install", arguments={"tool": "nmap", "confirm": True},
            target="localhost",
        )
    )
    assert not result.success
    assert result.output["status"] == "confirmation_required"
    assert calls == []


@pytest.mark.asyncio
async def test_install_tool_runs_after_the_user_agrees(monkeypatch, registry):
    calls: list[tuple[str, bool]] = []

    async def _install(tool, confirm=False, resolver=None, exec_fn=None, timeout=900):
        calls.append((tool, confirm))
        if not confirm:
            return {"status": "needs_confirmation", "tool": tool,
                    "plans": [tm.InstallPlan("winget", ["winget", "install", "nmap"], False,
                                             "winget install nmap").to_dict()]}
        return {"status": "installed", "tool": tool, "path": r"C:\nmap.exe"}

    monkeypatch.setattr(tm, "install_tool", _install)

    preview = await registry.execute(
        registry_module.ToolCallRequest(tool_id="tool_install", arguments={"tool": "nmap"},
                                        target="localhost")
    )
    assert preview.success

    confirmed = await registry.execute(
        registry_module.ToolCallRequest(
            tool_id="tool_install", arguments={"tool": "nmap", "confirm": True},
            target="localhost",
        )
    )
    assert confirmed.success
    assert calls == [("nmap", False), ("nmap", True)]
    assert confirmed.output["path"] == r"C:\nmap.exe"
    assert "Installed nmap" in confirmed.output["message"]


@pytest.mark.asyncio
async def test_install_tool_reports_a_failed_install_as_failure(monkeypatch, registry):
    async def _install(tool, confirm=False, resolver=None, exec_fn=None, timeout=900):
        if not confirm:
            return {"status": "needs_confirmation", "tool": tool, "plans": []}
        return {"status": "failed", "tool": tool, "error": "E: Unable to locate package nuclei"}

    monkeypatch.setattr(tm, "install_tool", _install)

    await registry.execute(
        registry_module.ToolCallRequest(tool_id="tool_install", arguments={"tool": "nuclei"},
                                        target="localhost")
    )
    result = await registry.execute(
        registry_module.ToolCallRequest(
            tool_id="tool_install", arguments={"tool": "nuclei", "confirm": True},
            target="localhost",
        )
    )
    assert not result.success
    assert "Unable to locate" in result.error
