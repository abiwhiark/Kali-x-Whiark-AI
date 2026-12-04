"""
Unit tests for the Tool Registry and mock tool implementations.

Binary-dependent tests force the mock path via monkeypatch: asserting the
mock payload must not depend on whether nmap/whatweb happen to be installed
on the machine running the suite.
"""

import asyncio

import pytest

from backend.models.schemas import ToolCallRequest, ToolDefinition, ToolCategory, ToolStatus
from backend.services.tool_registry import registry as registry_module
from backend.services.tool_registry.registry import (
    ToolRegistry,
    create_default_registry,
    _mock_nmap,
    _real_nmap,
)


@pytest.fixture
def registry():
    return create_default_registry()


@pytest.fixture
def mock_only_registry(monkeypatch):
    """Registry built as if no Kali binaries were installed on this machine."""
    monkeypatch.setattr(registry_module, "_find_binary", lambda name: None)
    return registry_module.create_registry()


@pytest.fixture
def all_binaries_registry(monkeypatch):
    """Registry built as if every Kali binary were installed on this machine."""
    monkeypatch.setattr(registry_module, "_find_binary", lambda name: f"/usr/bin/{name}")
    return registry_module.create_registry()


def test_registry_contains_all_seven_tools(registry):
    expected_tools = [
        "nmap_scan", "whatweb_scan", "nuclei_scan", "nikto_scan",
        "sslyze_scan", "zap_scan", "gobuster_scan",
        # Stage 3 tools
        "sqlmap_scan", "hydra_scan", "wpscan_scan", "subfinder_scan",
        "amass_scan", "dirb_scan", "masscan_scan", "enum4linux_scan",
        "fierce_scan", "dnsrecon_scan", "curl_probe",
        "open_terminal", "open_browser", "open_tool_terminal", "execute_command",
    ]
    for tid in expected_tools:
        assert registry.tool_exists(tid), f"Expected tool {tid} missing in registry"
        defn = registry.get_definition(tid)
        assert defn is not None
        assert defn.name


@pytest.mark.asyncio
async def test_tool_execution_nmap_fallback_runs_a_real_scan(mock_only_registry):
    """Without nmap the registry runs a genuine TCP connect scan, not fake data."""
    req = ToolCallRequest(
        tool_id="nmap_scan",
        arguments={"target": "127.0.0.1", "profile": "quick"},
        target="127.0.0.1",
    )
    result = await mock_only_registry.execute(req)

    assert result.success is True
    assert result.output.get("mock") is False
    assert result.output.get("engine") == "python_tcp_connect"
    assert isinstance(result.output["ports"], list)
    for port in result.output["ports"]:
        assert port["state"] == "open"
    assert result.execution_time >= 0.0


@pytest.mark.asyncio
async def test_tool_execution_whatweb_reports_unreachable_target(mock_only_registry):
    """A dead target is reported as a failure instead of a fabricated fingerprint."""
    req = ToolCallRequest(
        tool_id="whatweb_scan",
        arguments={"target": "127.0.0.1:1"},
        target="127.0.0.1:1",
    )
    result = await mock_only_registry.execute(req)

    assert result.success is False
    assert result.error
    assert result.output.get("mock") is False
    assert result.output.get("technologies") == []


def test_pick_executor_uses_builtin_engine_when_binary_missing(monkeypatch):
    monkeypatch.setattr(registry_module, "_find_binary", lambda name: None)

    executor, status = registry_module._pick_executor(_real_nmap, _mock_nmap, "nmap")

    assert executor is _mock_nmap
    assert status is ToolStatus.BUILTIN


def test_pick_executor_uses_real_executor_when_binary_found(monkeypatch):
    monkeypatch.setattr(registry_module, "_find_binary", lambda name: f"/usr/bin/{name}")

    executor, status = registry_module._pick_executor(_real_nmap, _mock_nmap, "nmap")

    assert executor is _real_nmap
    assert status is ToolStatus.AVAILABLE


def test_registry_reports_availability_from_binary_detection(mock_only_registry, all_binaries_registry):
    assert mock_only_registry.get_definition("nmap_scan").status is ToolStatus.BUILTIN
    assert all_binaries_registry.get_definition("nmap_scan").status is ToolStatus.AVAILABLE


@pytest.mark.asyncio
async def test_tool_execution_nonexistent(registry):
    req = ToolCallRequest(tool_id="nonexistent_tool_xyz", arguments={"target": "localhost"}, target="localhost")
    result = await registry.execute(req)
    assert result.success is False
    assert "not found" in result.error


@pytest.mark.asyncio
async def test_tool_timeout_handling():
    reg = ToolRegistry()

    async def slow_executor(args):
        await asyncio.sleep(5)
        return {"done": True}

    defn = ToolDefinition(
        id="slow_tool",
        name="Slow Tool",
        description="A tool that takes too long",
        category=ToolCategory.RECONNAISSANCE,
        status=ToolStatus.MOCK,
    )
    reg.register(defn, slow_executor)

    req = ToolCallRequest(tool_id="slow_tool", arguments={}, target="localhost")
    result = await reg.execute(req, timeout=1)

    assert result.success is False
    assert "timed out" in result.error.lower()
