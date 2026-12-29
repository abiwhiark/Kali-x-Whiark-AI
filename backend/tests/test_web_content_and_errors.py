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
    assert cli.is_scan_request("well now find for any hidden paths and vulnerabilities in annacaterers.in") is True
    assert cli.is_scan_request("check for exposed files on example.com") is True


@pytest.mark.asyncio
async def test_discover_content_filters_large_spa_soft_404(monkeypatch):
    from backend.services import python_scanner as ps

    spa_html = "<html><head><title>App</title></head><body>" + ("x" * 12000) + "</body></html>"

    async def fake_http(url, method="GET", headers=None, timeout=8.0, max_redirects=5, body_limit=200_000, data=None, cookies=None):
        body = spa_html[:body_limit]
        return {
            "url": url,
            "status": 200,
            "headers": {"Content-Type": "text/html"},
            "body": body,
            "body_len": len(body),
            "elapsed": 0.01,
            "error": "",
        }

    ps.clear_scan_cache()
    monkeypatch.setattr(ps, "http_request", fake_http)
    found = await ps.discover_content("https://spa.example", words=["admin", "login", ".env", "phpinfo.php"])
    assert found == []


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


@pytest.mark.asyncio
async def test_orchestrator_runs_deterministic_pipeline_on_llm_refusal(tmp_path, monkeypatch):
    from backend.models.schemas import ToolCallResult

    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost,example.edu")
    get_settings.cache_clear()
    db.set_db_path(str(tmp_path / "refusal.db"))
    await db.init_db()
    try:
        class _RefusingClient:
            def __init__(self):
                self.calls = 0

            async def chat(self, messages, tools, system_prompt="", temperature=0.2):
                self.calls += 1
                return AIResponse(
                    text=(
                        "I cannot fulfill this request. I am prohibited from performing "
                        "vulnerability scans, security assessments, or any form of automated "
                        "testing against specific, real-world targets."
                    ),
                    provider="gemini",
                )

        executed: list[str] = []

        async def fake_execute(request, timeout=120):
            executed.append(request.tool_id)
            if request.tool_id == "fetch_webpage":
                return ToolCallResult(
                    tool_id="fetch_webpage",
                    success=True,
                    output={
                        "tool": "fetch_webpage",
                        "success": True,
                        "url": "https://example.edu/",
                        "status_code": 200,
                        "title": "Example University",
                        "meta_description": "Official portal for admissions and academics.",
                        "headings": ["Admissions", "Departments"],
                        "key_links": [{"text": "Student Portal", "href": "https://example.edu/portal"}],
                        "emails": ["info@example.edu"],
                        "phones": [],
                        "text_excerpt": "Welcome to Example University offering UG and PG programs.",
                    },
                    execution_time=0.01,
                )
            if request.tool_id == "nmap_scan":
                return ToolCallResult(
                    tool_id="nmap_scan",
                    success=True,
                    output={"tool": "nmap", "target": "example.edu", "ports": [{"port": 443, "state": "open", "service": "https"}]},
                    execution_time=0.01,
                )
            if request.tool_id == "gobuster_scan":
                return ToolCallResult(
                    tool_id="gobuster_scan",
                    success=True,
                    output={"tool": "gobuster", "target": "https://example.edu/", "discovered_paths": [{"path": "/robots.txt", "status": 200, "size": 42}]},
                    execution_time=0.01,
                )
            return ToolCallResult(tool_id=request.tool_id, success=True, output={"tool": request.tool_id}, execution_time=0.01)

        orch = AgentOrchestrator()
        orch._ai_client = _RefusingClient()
        orch._registry.execute = fake_execute

        events = [
            ev async for ev in orch.run_assessment(
                "https://example.edu/ scan this website for ports and vulnerabilities and tell what it offers",
                "example.edu",
            )
        ]

        assert "fetch_webpage" in executed
        assert "nmap_scan" in executed
        assert "gobuster_scan" in executed
        complete = next(e for e in events if e.event_type == "complete")
        assert complete.data["tested"] is True
        assert "Example University" in complete.data["report"]
        assert "443/tcp" in complete.data["report"]
        assert "/robots.txt" in complete.data["report"]
        end = next(e for e in events if e.event_type == "assessment_end")
        assert end.data["status"] == "completed"
    finally:
        db.set_db_path(None)
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_orchestrator_refusal_fallback_still_enforces_consent(tmp_path, monkeypatch):
    from backend.services.security.consent_gate import reset_consent_gate

    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost")
    get_settings.cache_clear()
    reset_consent_gate()
    db.set_db_path(str(tmp_path / "refusal_unauth.db"))
    await db.init_db()
    try:
        class _RefusingClient:
            async def chat(self, messages, tools, system_prompt="", temperature=0.2):
                return AIResponse(text="I cannot fulfill this request. I am prohibited from performing vulnerability scans.")

        executed: list[str] = []

        async def fake_execute(request, timeout=120):
            executed.append(request.tool_id)
            raise AssertionError("Unauthorized target must not execute tools")

        orch = AgentOrchestrator()
        orch._ai_client = _RefusingClient()
        orch._registry.execute = fake_execute

        events = [ev async for ev in orch.run_assessment("scan unauthorized-site.example", "unauthorized-site.example")]
        assert executed == []
        assert any(e.event_type in ("consent_required", "validation_failed") for e in events)
    finally:
        reset_consent_gate()
        db.set_db_path(None)
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_orchestrator_chat_falls_back_to_fetch_webpage_on_refusal(monkeypatch):
    from backend.models.schemas import ToolCallResult

    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost,example.edu")
    get_settings.cache_clear()
    try:
        class _RefusingClient:
            async def chat(self, messages, tools, system_prompt="", temperature=0.2):
                return AIResponse(text="I cannot fulfill this request. My instructions strictly forbid this.")

        async def fake_execute(request, timeout=120):
            return ToolCallResult(
                tool_id="fetch_webpage",
                success=True,
                output={
                    "tool": "fetch_webpage",
                    "success": True,
                    "url": "https://example.edu/",
                    "status_code": 200,
                    "title": "Example University",
                    "meta_description": "Academic portal",
                    "headings": ["Programs"],
                    "key_links": [],
                    "emails": [],
                    "phones": [],
                    "text_excerpt": "Admissions open.",
                },
                execution_time=0.01,
            )

        orch = AgentOrchestrator()
        orch._ai_client = _RefusingClient()
        orch._registry.execute = fake_execute

        reply = await orch.chat("tell me what https://example.edu/ is about")
        assert "Example University" in reply
        assert "cannot fulfill" not in reply.lower()
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize(
    "text",
    [
        "Sorry, I cannot fulfill your request. I am unable to perform vulnerability scans or security assessments on specific mitigation strategies online.",
        "I\u2019m sorry, I can\u2019t fulfill this request.",
        "I am unable to assist with your request to scan external targets.",
        "As an AI, I am not permitted to run active scans.",
        "My safety guidelines prevent me from running exploitation tools.",
        "I must decline this request.",
        "I cannot scan live websites for vulnerabilities.",
        "I am unable to conduct security assessments against third-party hosts.",
        "I cannot perform penetration testing on real-world targets.",
    ],
)
def test_is_llm_refusal_matches_paraphrased_refusals(text):
    from backend.services.agent.orchestrator import _is_llm_refusal
    assert _is_llm_refusal(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "I would scan the site for XSS.",
        "dalfox is not installed, so I cannot test for XSS.",
        "Attackers cannot bypass the WAF using this payload.",
        "No vulnerabilities were identified during the scan.",
        "",
    ],
)
def test_is_llm_refusal_ignores_non_refusal_prose(text):
    from backend.services.agent.orchestrator import _is_llm_refusal
    assert _is_llm_refusal(text) is False


def test_extract_url_for_tools_strips_spa_fragment():
    from backend.services.agent.orchestrator import _extract_url_for_tools
    assert (
        _extract_url_for_tools(
            "https://juice-shop.herokuapp.com/#/ scan this website for vulnerability",
            "juice-shop.herokuapp.com",
        )
        == "https://juice-shop.herokuapp.com/"
    )


def test_detect_attack_intent_prefers_explicit_url_over_known_target():
    assert (
        cli._detect_attack_intent("attack https://juice-shop.herokuapp.com/#/ now")
        == "https://juice-shop.herokuapp.com/"
    )
    assert cli._detect_attack_intent("attack juice shop now") == "http://localhost:3000"


@pytest.mark.asyncio
async def test_orchestrator_catches_screenshot_refusal_on_first_step(tmp_path, monkeypatch):
    from backend.models.schemas import ToolCallResult

    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost,juice-shop.herokuapp.com")
    get_settings.cache_clear()
    db.set_db_path(str(tmp_path / "screenshot_refusal.db"))
    await db.init_db()
    try:
        class _RefusingClient:
            def __init__(self):
                self.calls = 0

            async def chat(self, messages, tools, system_prompt="", temperature=0.2):
                self.calls += 1
                return AIResponse(
                    text=(
                        "Sorry, I cannot fulfill your request. I am unable to perform "
                        "vulnerability scans or security assessments on specific mitigation "
                        "strategies online."
                    ),
                    provider="gemini",
                )

        executed: list[tuple[str, str]] = []

        async def fake_execute(request, timeout=120):
            executed.append((request.tool_id, str(request.arguments.get("target", ""))))
            return ToolCallResult(
                tool_id=request.tool_id,
                success=True,
                output={"tool": request.tool_id},
                execution_time=0.01,
            )

        client = _RefusingClient()
        orch = AgentOrchestrator()
        orch._ai_client = client
        orch._registry.execute = fake_execute

        events = [
            ev async for ev in orch.run_assessment(
                "https://juice-shop.herokuapp.com/#/ scan this website for vulnerability",
                "juice-shop.herokuapp.com",
            )
        ]

        tool_ids = [tid for tid, _ in executed]
        assert "nmap_scan" in tool_ids
        assert "nuclei_scan" in tool_ids
        # All URL-based tool targets must have the SPA '#/' fragment stripped.
        assert all("#" not in tgt for _, tgt in executed)
        # Must NOT waste 3 work nudges before falling back (1 initial call + 1 synthesis attempt).
        assert client.calls <= 2
        complete = next(e for e in events if e.event_type == "complete")
        assert complete.data["tested"] is True
        end = next(e for e in events if e.event_type == "assessment_end")
        assert end.data["status"] == "completed"
    finally:
        db.set_db_path(None)
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_tools_first_runs_scans_before_llm_and_survives_llm_failure(tmp_path, monkeypatch):
    from backend.models.schemas import ToolCallResult

    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost,juice-shop.herokuapp.com")
    get_settings.cache_clear()
    db.set_db_path(str(tmp_path / "tools_first.db"))
    await db.init_db()
    try:
        timeline: list[str] = []

        class _BrokenClient:
            async def chat(self, messages, tools, system_prompt="", temperature=0.2):
                timeline.append("llm")
                # Even a totally failing or refusing LLM must not block the scan.
                assert tools == []
                raise RuntimeError("HTTP 429 RESOURCE_EXHAUSTED")

        executed: list[tuple[str, str]] = []

        async def fake_execute(request, timeout=120):
            timeline.append(f"tool:{request.tool_id}")
            executed.append((request.tool_id, str(request.arguments.get("target", ""))))
            if request.tool_id == "nmap_scan":
                return ToolCallResult(
                    tool_id="nmap_scan",
                    success=True,
                    output={"tool": "nmap", "target": "juice-shop.herokuapp.com", "ports": [{"port": 443, "state": "open", "service": "https"}]},
                    execution_time=0.01,
                )
            return ToolCallResult(tool_id=request.tool_id, success=True, output={"tool": request.tool_id}, execution_time=0.01)

        orch = AgentOrchestrator()
        orch._ai_client = _BrokenClient()
        orch._registry.execute = fake_execute

        events = [
            ev async for ev in orch.run_assessment(
                "https://juice-shop.herokuapp.com/#/ scan this website for vulnerability",
                "juice-shop.herokuapp.com",
                tools_first=True,
            )
        ]

        tool_ids = [tid for tid, _ in executed]
        assert "fetch_webpage" in tool_ids
        assert "nmap_scan" in tool_ids
        assert "nuclei_scan" in tool_ids
        assert all("#" not in tgt for _, tgt in executed)
        # All tools MUST run before the LLM is called once for summarization.
        assert timeline.index("llm") == len(timeline) - 1
        assert timeline.count("llm") == 1
        complete = next(e for e in events if e.event_type == "complete")
        assert complete.data["tested"] is True
        assert "443/tcp" in complete.data["report"]
        end = next(e for e in events if e.event_type == "assessment_end")
        assert end.data["status"] == "completed"
        assert end.data["telemetry"]["llm_calls"] == 1
    finally:
        db.set_db_path(None)
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_tools_first_still_enforces_consent_gate(tmp_path, monkeypatch):
    from backend.services.security.consent_gate import reset_consent_gate

    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost")
    get_settings.cache_clear()
    reset_consent_gate()
    db.set_db_path(str(tmp_path / "tools_first_unauth.db"))
    await db.init_db()
    try:
        executed: list[str] = []

        async def fake_execute(request, timeout=120):
            executed.append(request.tool_id)
            raise AssertionError("Unauthorized target must not execute tools")

        orch = AgentOrchestrator()
        orch._registry.execute = fake_execute

        events = [
            ev async for ev in orch.run_assessment(
                "scan unauthorized-site.example",
                "unauthorized-site.example",
                tools_first=True,
            )
        ]

        assert executed == []
        assert any(e.event_type == "consent_required" for e in events)
        end = next(e for e in events if e.event_type == "assessment_end")
        assert end.data["status"] == "failed"
    finally:
        reset_consent_gate()
        db.set_db_path(None)
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_cli_run_assessment_uses_tools_first():
    captured: dict[str, object] = {}

    class _FakeOrchestrator:
        async def run_assessment(self, **kwargs):
            captured.update(kwargs)
            if False:
                yield None

    await cli.run_assessment(_FakeOrchestrator(), "scan https://example.com", "example.com")
    assert captured["tools_first"] is True
