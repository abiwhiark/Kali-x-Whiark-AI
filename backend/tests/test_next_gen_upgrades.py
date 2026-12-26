"""
Tests for next-gen Kali AI upgrades:
  - CVE & CISA KEV intelligence enrichment (mocked NVD + KEV feeds)
  - Optional Playwright SPA crawler graceful fallback
  - Custom declarative JSON check templates
  - Persistent SQLite target asset graph
  - Assessment resume support in AgentOrchestrator
  - Registry exposure of cve_lookup
  - CLI parsing of --spa and --no-cve flags
"""

from __future__ import annotations

import json

import pytest

from backend.core.config import get_settings
from backend.database import db
from backend.models.schemas import (
    AgentStep,
    Assessment,
    AssessmentStatus,
    ToolCallRequest,
    ToolCallResult,
)
from backend.services import cve_intel, custom_checks, spa_crawler
from backend.services.agent.orchestrator import AgentOrchestrator
from backend.services.gemini.client import AIResponse
from backend.services.tool_registry.registry import create_registry
from cli import _parse_attack_line


def test_cve_intel_enriches_and_prioritizes_cisa_kev(monkeypatch):
    cve_intel.clear_caches()

    def fake_fetch(url, headers=None, timeout=8.0):
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2021-41773"}]}
        return {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-11111",
                        "descriptions": [{"lang": "en", "value": "Minor bug"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3, "baseSeverity": "MEDIUM"}}]},
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2021-41773",
                        "descriptions": [{"lang": "en", "value": "Apache path traversal"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
                    }
                },
            ]
        }

    monkeypatch.setattr(cve_intel, "_fetch_json", fake_fetch)
    hits = cve_intel.query_nvd_sync("Apache", "2.4.49", max_results=5)
    assert len(hits) == 2
    # KEV entry must sort first and escalate from high -> critical
    assert hits[0]["cve_id"] == "CVE-2021-41773"
    assert hits[0]["in_cisa_kev"] is True
    assert hits[0]["severity"] == "critical"
    cve_intel.clear_caches()


@pytest.mark.asyncio
async def test_spa_crawler_degrades_gracefully_without_playwright(monkeypatch):
    monkeypatch.setattr(spa_crawler, "playwright_available", lambda: False)
    res = await spa_crawler.crawl_spa("https://spa.example")
    assert res["available"] is False
    assert "playwright" in res["install_hint"].lower()


@pytest.mark.asyncio
async def test_custom_templates_load_and_match(tmp_path, monkeypatch):
    tmpl_file = tmp_path / "debug_header.json"
    tmpl_file.write_text(json.dumps({
        "id": "exposed-debug-header",
        "name": "Debug header enabled",
        "severity": "medium",
        "path": "/health",
        "match_status": [200],
        "match_header": {"x-debug-mode": "true"},
        "match_body": ["status"],
    }), encoding="utf-8")

    templates = custom_checks.load_templates(tmp_path)
    assert len(templates) == 1

    async def fake_http(url, timeout=6.0, cookies=None):
        return {
            "status": 200,
            "headers": {"X-Debug-Mode": "true"},
            "body": '{"status":"ok"}',
        }

    monkeypatch.setattr(custom_checks.ps, "http_request", fake_http)
    findings = await custom_checks.run_custom_templates("https://app.example", templates=templates)
    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["source_tool"] == "template:exposed-debug-header"


@pytest.mark.asyncio
async def test_asset_graph_upserts_and_lists_targets(tmp_path):
    db.set_db_path(str(tmp_path / "assets.db"))
    try:
        n = await db.record_assets("example.org", [
            {"kind": "port", "value": "443/tcp", "source_tool": "nmap"},
            {"kind": "waf", "value": "Cloudflare", "source_tool": "auto_attack:waf"},
            {"kind": "endpoint", "value": "https://example.org/api/v1/me", "source_tool": "auto_attack:js"},
        ])
        assert n == 3
        known = await db.list_known_targets()
        assert known[0]["target"] == "example.org"
        assert known[0]["asset_count"] == 3
        wafs = await db.get_target_assets("example.org", kind="waf")
        assert [w["value"] for w in wafs] == ["Cloudflare"]
    finally:
        db.set_db_path(None)


@pytest.mark.asyncio
async def test_orchestrator_resumes_prior_assessment(tmp_path, monkeypatch):
    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost")
    get_settings.cache_clear()
    db.set_db_path(str(tmp_path / "resume.db"))
    try:
        prior = Assessment(
            id="resumable-0001-aaaa-bbbb-ccccddddeeee",
            objective="test 127.0.0.1",
            status=AssessmentStatus.INCOMPLETE,
            steps=[
                AgentStep(
                    step_number=1,
                    action="tool_call",
                    description="ran nmap",
                    tool_call=ToolCallRequest(tool_id="nmap_scan", arguments={"target": "127.0.0.1"}, target="127.0.0.1"),
                    tool_result=ToolCallResult(tool_id="nmap_scan", success=True, output={"ports": []}),
                )
            ],
        )
        await db.save_assessment(prior)

        seen_prompts: list[str] = []

        class _Scripted:
            async def chat(self, messages, tools, system_prompt="", temperature=0.2):
                seen_prompts.append(json.dumps(messages))
                return AIResponse(text="Resumed and finalized.")

        orch = AgentOrchestrator()
        orch._ai_client = _Scripted()

        events = [ev async for ev in orch.run_assessment(
            objective=prior.objective,
            target="127.0.0.1",
            resume_assessment_id=prior.id[:12],
        )]
        assert any("RESUMING assessment" in p for p in seen_prompts)
        assert any(e.event_type == "assessment_start" and e.data["assessment_id"] == prior.id for e in events)
    finally:
        db.set_db_path(None)
        get_settings.cache_clear()


def test_registry_has_cve_lookup_and_cli_parses_new_flags():
    reg = create_registry()
    assert reg.tool_exists("cve_lookup")

    target, deep, opts = _parse_attack_line("https://spa.example deep --spa --no-cve")
    assert target == "https://spa.example"
    assert deep is True
    assert opts["use_spa"] is True
    assert opts["enrich_cves"] is False
