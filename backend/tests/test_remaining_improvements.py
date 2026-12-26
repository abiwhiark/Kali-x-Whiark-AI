"""
Tests for the remaining Kali AI improvements:
  - Shared ProcessRunner (run_argv, run_shell, resolve_binary, timeout)
  - OpenAI & Anthropic native tool schema + message conversion + backoff retries
  - Orchestrator RiskLevel approval gate & rolling context compaction
  - Expanded cross-tool FindingCorrelator rules & source_tool attribution
  - ReportGenerator JSON, HTML (escaped), SARIF 2.1.0, and diff_assessments
  - Database find_assessment (prefix lookup) & delete_assessment
  - Full Kali/system tool discovery & safe inspect_tool_help
"""

from __future__ import annotations

import asyncio
import json
import sys

import pytest

from backend.database import db
from backend.models.schemas import (
    Assessment,
    AssessmentStatus,
    Confidence,
    Finding,
    RiskLevel,
    Severity,
    ToolCategory,
    ToolDefinition,
    ToolStatus,
)
from backend.services import process_runner as pr
from backend.services import tool_manager as tm
from backend.services.agent.orchestrator import AgentOrchestrator
from backend.services.analysis.correlator import FindingCorrelator
from backend.services.gemini.client import AnthropicClient, OpenAIClient, _call_with_backoff
from backend.services.reporting.generator import ReportGenerator
from backend.services.tool_registry.registry import create_registry


@pytest.mark.asyncio
async def test_process_runner_argv_and_missing_binary():
    ok = await pr.run_argv([sys.executable, "-c", "print('runner-ok')"], timeout=10)
    assert ok.success is True
    assert "runner-ok" in ok.stdout

    missing = await pr.run_argv(["no-such-kali-binary-xyz"], timeout=5)
    assert missing.success is False
    assert missing.exit_code == -1
    assert "not found" in missing.error.lower()


@pytest.mark.asyncio
async def test_process_runner_timeout():
    res = await pr.run_argv([sys.executable, "-c", "import time; time.sleep(5)"], timeout=1)
    assert res.timed_out is True
    assert res.success is False
    assert res.exit_code == -9


def test_openai_and_anthropic_native_tool_formatting():
    tool = ToolDefinition(
        id="nmap_scan",
        name="Nmap",
        description="Port scan",
        category=ToolCategory.RECONNAISSANCE,
        input_schema={
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
        status=ToolStatus.AVAILABLE,
    )
    oai_tools = OpenAIClient._build_openai_tools([tool])
    assert oai_tools[0]["type"] == "function"
    assert oai_tools[0]["function"]["name"] == "nmap_scan"

    msgs = [
        {"role": "user", "content": "scan"},
        {"role": "model_function_call", "name": "nmap_scan", "args": {"target": "127.0.0.1"}},
        {"role": "function_result", "name": "nmap_scan", "content": {"ports": [80]}},
    ]
    oai_msgs = OpenAIClient._build_openai_messages(msgs, "sys")
    assert oai_msgs[0] == {"role": "system", "content": "sys"}
    assert oai_msgs[2]["role"] == "assistant"
    assert oai_msgs[2]["tool_calls"][0]["function"]["name"] == "nmap_scan"
    assert oai_msgs[3]["role"] == "tool"
    assert oai_msgs[3]["tool_call_id"] == oai_msgs[2]["tool_calls"][0]["id"]

    ant_tools = AnthropicClient._build_anthropic_tools([tool])
    assert ant_tools[0]["name"] == "nmap_scan"
    assert "input_schema" in ant_tools[0]

    ant_msgs = AnthropicClient._build_anthropic_messages(msgs)
    assert ant_msgs[1]["content"][0]["type"] == "tool_use"
    assert ant_msgs[2]["content"][0]["type"] == "tool_result"
    assert ant_msgs[2]["content"][0]["tool_use_id"] == ant_msgs[1]["content"][0]["id"]


@pytest.mark.asyncio
async def test_call_with_backoff_retries_transient_error():
    attempts = 0

    async def flaky():
        nonlocal attempts
        attempts += 1
        if attempts < 2:
            raise RuntimeError("HTTP 429 rate limit exceeded")
        return "ok"

    result = await _call_with_backoff(flaky, timeout=5.0, max_retries=2)
    assert result == "ok"
    assert attempts == 2


@pytest.mark.asyncio
async def test_orchestrator_risk_approval_gate():
    seen: list[str] = []

    def deny_high(defn, args):
        seen.append(defn.id)
        return False

    orch = AgentOrchestrator(approval_callback=deny_high)
    high_tool = ToolDefinition(
        id="metasploit", name="MSF", description="d",
        category=ToolCategory.EXPLOITATION, risk_level=RiskLevel.HIGH,
    )
    low_tool = ToolDefinition(
        id="nmap_scan", name="Nmap", description="d",
        category=ToolCategory.RECONNAISSANCE, risk_level=RiskLevel.LOW,
    )
    install_preview = ToolDefinition(
        id="tool_install", name="Install", description="d",
        category=ToolCategory.UTILITY, risk_level=RiskLevel.HIGH,
    )

    ok_low, _ = await orch._check_risk_approval(low_tool, {})
    assert ok_low is True
    ok_preview, _ = await orch._check_risk_approval(install_preview, {"tool": "nmap", "confirm": False})
    assert ok_preview is True
    ok_high, reason = await orch._check_risk_approval(high_tool, {"target": "127.0.0.1"})
    assert ok_high is False
    assert "denied" in reason.lower()
    assert seen == ["metasploit"]


def test_orchestrator_compacts_long_conversations():
    messages = [{"role": "user", "content": "initial objective"}]
    for i in range(30):
        messages.append({"role": "model_function_call", "name": f"tool_{i}", "args": {}})
        messages.append({"role": "function_result", "name": f"tool_{i}", "content": {"blob": "x" * 2000}})
    compacted = AgentOrchestrator._compact_conversation(messages, max_messages=16)
    assert len(compacted) == 16
    assert compacted[0]["content"] == "initial objective"
    assert "Context compacted" in compacted[1]["content"]


def test_correlator_merges_sources_and_applies_new_rules():
    f_env = Finding(
        title="Exposed .env file", severity=Severity.HIGH, confidence=Confidence.POTENTIAL,
        category="Exposure", affected_asset="http://t/.env", description="env file leaked",
        source_tool="nikto",
    )
    f_env_dup = Finding(
        title="Exposed .env file", severity=Severity.HIGH, confidence=Confidence.CONFIRMED,
        category="Exposure", affected_asset="http://t/.env", description="env file leaked",
        source_tool="nuclei",
    )
    f_db = Finding(
        title="MySQL port 3306 open", severity=Severity.HIGH, confidence=Confidence.CONFIRMED,
        category="Network exposure", affected_asset="t:3306", description="mysql exposed",
        source_tool="nmap_scan",
    )
    f_csp = Finding(
        title="Missing Content-Security-Policy header", severity=Severity.LOW,
        confidence=Confidence.CONFIRMED, category="Web server configuration",
        affected_asset="http://t/", description="no csp", source_tool="whatweb_scan",
    )
    f_xss = Finding(
        title="Reflected XSS in q", severity=Severity.HIGH, confidence=Confidence.CONFIRMED,
        category="Injection", affected_asset="http://t/?q=1", description="xss",
        source_tool="xss_exploit",
    )
    f_tls = Finding(
        title="Weak TLS 1.0 enabled", severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
        category="Cryptography", affected_asset="t:443", description="weak tls",
        source_tool="sslyze_scan",
    )
    f_cookie = Finding(
        title="Session cookie missing Secure flag", severity=Severity.LOW,
        confidence=Confidence.CONFIRMED, category="Session management",
        affected_asset="http://t/login", description="cookie exposed", source_tool="auto_attack",
    )

    deduped = FindingCorrelator.deduplicate([f_env, f_env_dup, f_db, f_csp, f_xss, f_tls, f_cookie])
    env_merged = next(f for f in deduped if ".env" in f.title)
    assert "nikto" in env_merged.source_tool and "nuclei" in env_merged.source_tool

    correlated = FindingCorrelator.correlate_cross_tool_evidence(deduped)
    assert any("rotate credentials" in e.lower() for e in next(f for f in correlated if ".env" in f.title).evidence)
    assert any("data-theft" in e.lower() for e in next(f for f in correlated if "mysql" in f.title.lower()).evidence)
    assert any("content-security-policy" in e.lower() for e in next(f for f in correlated if "xss" in f.title.lower()).evidence)
    assert any("transport-layer" in e.lower() for e in next(f for f in correlated if "cookie" in f.title.lower()).evidence)


def test_report_exports_json_sarif_html_and_diff():
    f1 = Finding(
        title="SQL Injection <script>alert(1)</script>",
        severity=Severity.CRITICAL,
        confidence=Confidence.CONFIRMED,
        category="Injection",
        affected_asset="http://t/?id=1",
        description="desc",
        evidence=["payload ' OR 1=1--"],
        source_tool="sqlmap",
    )
    f2 = Finding(
        title="Missing HSTS",
        severity=Severity.LOW,
        confidence=Confidence.CONFIRMED,
        category="Headers",
        affected_asset="http://t/",
        description="desc",
        source_tool="whatweb",
    )
    older = Assessment(objective="run 1", status=AssessmentStatus.COMPLETED, findings=[f1])
    newer = Assessment(objective="run 2", status=AssessmentStatus.COMPLETED, findings=[f2])

    js = json.loads(ReportGenerator.generate_json(older, provider="OLLAMA"))
    assert js["provider"] == "OLLAMA"
    assert len(js["findings"]) == 1

    sarif = json.loads(ReportGenerator.generate_sarif(older))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["level"] == "error"

    rendered_html = ReportGenerator.generate_html(older, provider="OPENAI")
    assert "<script>alert(1)</script>" not in rendered_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered_html

    diff = ReportGenerator.diff_assessments(older, newer)
    assert len(diff["new"]) == 1 and diff["new"][0].title == "Missing HSTS"
    assert len(diff["resolved"]) == 1 and "SQL Injection" in diff["resolved"][0].title
    assert diff["unchanged"] == []


@pytest.mark.asyncio
async def test_db_find_by_prefix_and_delete(tmp_path):
    test_db = str(tmp_path / "test_history.db")
    db.set_db_path(test_db)
    try:
        a = Assessment(id="abcdef12-3456-7890-abcd-ef1234567890", objective="demo")
        await db.save_assessment(a)
        found = await db.find_assessment("abcdef12")
        assert found is not None and found.id == a.id
        assert await db.delete_assessment(a.id) is True
        assert await db.find_assessment("abcdef12") is None
    finally:
        db.set_db_path(None)


def test_discover_all_installed_tools_includes_uncatalogued(monkeypatch):
    monkeypatch.setattr(tm, "list_system_executables", lambda limit=20000: ["nmap", "custom-kali-bin"])
    monkeypatch.setattr(tm, "_get_dpkg_descriptions", lambda: {"custom-kali-bin": "Custom recon tool"})

    def fake_resolve(name):
        return f"/usr/bin/{name}" if name in ("nmap", "custom-kali-bin") else None

    all_tools = tm.discover_all_installed_tools(resolver=fake_resolve)
    names = {t["name"] for t in all_tools["tools"]}
    assert "nmap" in names
    assert "custom-kali-bin" in names

    recon_tools = tm.discover_all_installed_tools(query="recon", resolver=fake_resolve)
    assert {t["name"] for t in recon_tools["tools"]} == {"nmap", "custom-kali-bin"}

    filtered = tm.discover_all_installed_tools(query="custom recon", resolver=fake_resolve)
    assert [t["name"] for t in filtered["tools"]] == ["custom-kali-bin"]


@pytest.mark.asyncio
async def test_inspect_tool_help_validates_and_runs():
    bad = await tm.inspect_tool_help("nmap; rm -rf /")
    assert bad["success"] is False

    reg = create_registry()
    assert reg.tool_exists("discover_kali_tools")
    assert reg.tool_exists("tool_help")
