"""Tests for accurate website content inspection, CDN header handling, and LLM failure reporting."""

from __future__ import annotations

import pytest

from backend.core.config import get_settings
from backend.database import db
from backend.models.schemas import Assessment, AssessmentStatus, Confidence, Finding, Severity
from backend.services import web_content
from backend.services.agent.orchestrator import AgentOrchestrator
from backend.services.analysis.normalizer import FindingNormalizer
from backend.services.gemini.client import AIResponse
from backend.services.reporting.generator import ReportGenerator
from backend.services.tool_registry.registry import create_registry
import cli


def test_extract_page_summary_parses_content_and_contacts():
    html = """
    <html>
      <head>
        <title>Anna Caterers - Event Catering</title>
        <meta name="description" content="Traditional vegetarian and wedding catering in Chennai.">
        <style>.x { color: red; }</style>
        <script>console.log("ignore me")</script>
      </head>
      <body>
        <h1>Wedding &amp; Corporate Catering</h1>
        <h2>Our Services</h2>
        <p>We offer custom banquet menus, live counters, and outdoor event catering.</p>
        <a href="/menu">View Menu</a>
        <a href="mailto:hello@annacaterers.in">Email Us</a>
        <p>Call us at +91 98765 43210</p>
      </body>
    </html>
    """
    summary = web_content.extract_page_summary(html, url="https://annacaterers.in/")
    assert summary["title"] == "Anna Caterers - Event Catering"
    assert "wedding catering" in summary["meta_description"].lower()
    assert "Wedding & Corporate Catering" in summary["headings"]
    assert "custom banquet menus" in summary["text_excerpt"].lower()
    assert "ignore me" not in summary["text_excerpt"]
    assert "hello@annacaterers.in" in summary["emails"]
    assert any("98765" in p for p in summary["phones"])


def test_whatweb_cdn_header_is_informational_not_nginx_bug():
    raw = {"tool": "whatweb", "target": "https://annacaterers.in", "headers": {"Server": "cloudflare"}}
    findings = FindingNormalizer.normalize("whatweb_scan", raw, "https://annacaterers.in")
    assert len(findings) == 1
    assert findings[0].severity == Severity.INFORMATIONAL
    assert "cloudflare" in findings[0].title.lower()
    assert "nginx" not in findings[0].remediation.lower()
    assert "version" in findings[0].description.lower() and "not disclosed" in findings[0].description.lower()


def test_report_roadmap_reflects_actual_findings():
    assessment = Assessment(
        objective="Check example.com",
        status=AssessmentStatus.COMPLETED,
        findings=[
            Finding(
                title="CDN/Edge Proxy Detected (cloudflare)",
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.CONFIRMED,
                category="Technology Identification",
                affected_asset="https://example.com",
                description="Cloudflare edge header.",
            )
        ],
    )
    md = ReportGenerator.generate_markdown(assessment, tested=True)
    assert "Remediate Critical and High-risk" not in md
    assert "No urgent remediation items" in md


def test_is_scan_request_routes_site_purpose_to_chat():
    msg = "i want you to scan annacaterers.in and tell what is the purpose of annacaterers.in website what do they offer"
    assert cli.is_scan_request(msg) is False
    assert cli.is_scan_request("run nmap scan on annacaterers.in") is True
    assert cli.is_scan_request("scan annacaterers.in for vulnerabilities") is True


def test_registry_and_fast_chat_expose_fetch_webpage():
    reg = create_registry()
    assert reg.tool_exists("fetch_webpage")
    assert AgentOrchestrator.is_fast_chat("what is the purpose of annacaterers.in") is False


@pytest.mark.asyncio
async def test_orchestrator_marks_provider_error_as_failed(tmp_path, monkeypatch):
    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost")
    get_settings.cache_clear()
    db.set_db_path(str(tmp_path / "fail.db"))
    try:
        class _FailingClient:
            async def chat(self, messages, tools, system_prompt="", temperature=0.2):
                return AIResponse(
                    text="⚠️ **All Gemini models failed or returned 404 / rate limit.**\n\nLast error: `HTTP 429`",
                    finish_reason="error",
                    provider="gemini",
                )

        orch = AgentOrchestrator()
        orch._ai_client = _FailingClient()
        events = [ev async for ev in orch.run_assessment("scan 127.0.0.1", "127.0.0.1")]
        assert any(e.event_type == "error" for e in events)
        end = next(e for e in events if e.event_type == "assessment_end")
        assert end.data["status"] == "failed"
    finally:
        db.set_db_path(None)
        get_settings.cache_clear()
