"""
Tests for pro Kali AI upgrades:
  - Dual-session access-control diffing (unauth + secondary account vs baseline)
  - WAF / rate-limit / proxy block classification
  - Finding verification re-check pass
  - Structured findings preserved in compacted orchestrator context + telemetry
  - Flag sanitization in kali_tool_runner
  - Webhook notifier validation
  - Registry exposure of auth_diff_audit
"""

from __future__ import annotations

import json

import pytest

from backend.core.config import get_settings
from backend.database import db
from backend.models.schemas import Confidence, Finding, Severity
from backend.services import auth_diff, notifier, python_scanner as ps
from backend.services.agent.orchestrator import AgentOrchestrator
from backend.services.attack_pipeline import LiveAttackPipeline
from backend.services.gemini.client import AIResponse
from backend.services.kali_tool_runner import _sanitize_flags
from backend.services.tool_registry.registry import create_registry


@pytest.mark.asyncio
async def test_auth_diff_flags_missing_auth_and_idor(monkeypatch):
    async def fake_http(url, headers=None, cookies=None, timeout=6.0):
        auth = (headers or {}).get("Authorization", "")
        if url.endswith("/admin/stats"):
            # Same data regardless of auth -> flags missing auth AND secondary access
            return {"status": 200, "body": json.dumps({"users": 42, "revenue": 1000})}
        if url.endswith("/private/profile"):
            if auth == "Bearer tokA":
                return {"status": 200, "body": json.dumps({"user": "alice", "email": "a@x.com"})}
            return {"status": 403, "body": "Forbidden"}
        return {"status": 404, "body": ""}

    monkeypatch.setattr(ps, "http_request", fake_http)
    res = await auth_diff.diff_access_control(
        ["https://app.example/admin/stats", "https://app.example/private/profile"],
        auth_a_headers={"Authorization": "Bearer tokA"},
        auth_b_headers={"Authorization": "Bearer tokB"},
        check_unauth=True,
    )
    assert res["tested"] == 2
    titles = [f["title"] for f in res["findings"]]
    assert any("missing authentication" in t.lower() and "/admin/stats" in t for t in titles)
    assert any("idor" in t.lower() and "/private/profile" not in t for t in titles)
    assert not any("/private/profile" in t for t in titles)


def test_classify_http_block_detects_429_502_and_waf():
    assert "rate_limited" in ps.classify_http_block({"status": 429, "body": ""})
    assert "proxy_or_gateway_error" in ps.classify_http_block({"status": 502, "body": ""})
    assert "waf_block" in ps.classify_http_block({"status": 403, "body": "Attention Required! | Cloudflare"})
    assert "waf_block" in ps.classify_http_block({"status": 403, "body": "", "headers": {"CF-Mitigated": "challenge"}})
    assert ps.classify_http_block({"status": 200, "body": "<html>ok</html>"}) == ""


@pytest.mark.asyncio
async def test_recheck_findings_downgrades_flaky_exposure(monkeypatch):
    pipe = LiveAttackPipeline("https://app.example")
    pipe.findings = [
        {
            "title": "Exposed file",
            "category": "Exposure",
            "confidence": "confirmed",
            "endpoint": "https://app.example/.env",
        },
        {
            "title": "Stable file",
            "category": "Exposure",
            "confidence": "confirmed",
            "endpoint": "https://app.example/robots.txt",
        },
    ]

    async def fake_http(url, timeout=6.0, cookies=None):
        if url.endswith("/.env"):
            return {"status": 429, "body": "Too many requests"}
        return {"status": 200, "body": "User-agent: *"}

    monkeypatch.setattr(ps, "http_request", fake_http)
    checked = await pipe._recheck_findings()
    assert checked == 2
    assert pipe.findings[0]["verified"] is False
    assert pipe.findings[0]["confidence"] == "potential"
    assert pipe.findings[1]["verified"] is True
    assert pipe.findings[1]["confidence"] == "confirmed"


def test_compact_conversation_preserves_known_findings():
    messages = [{"role": "user", "content": "objective"}]
    for i in range(30):
        messages.append({"role": "model_function_call", "name": f"t_{i}", "args": {}})
    finding = Finding(
        title="SQLi in q",
        severity=Severity.CRITICAL,
        confidence=Confidence.CONFIRMED,
        category="Injection",
        affected_asset="http://t/?q=1",
        description="sqli",
    )
    compacted = AgentOrchestrator._compact_conversation(messages, max_messages=16, findings=[finding])
    assert "Known findings (1 total)" in compacted[1]["content"]
    assert "SQLi in q" in compacted[1]["content"]


@pytest.mark.asyncio
async def test_orchestrator_emits_telemetry(tmp_path, monkeypatch):
    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost")
    get_settings.cache_clear()
    db.set_db_path(str(tmp_path / "telemetry.db"))
    try:
        class _Scripted:
            async def chat(self, messages, tools, system_prompt="", temperature=0.2):
                return AIResponse(text="Complete.")

        orch = AgentOrchestrator()
        orch._ai_client = _Scripted()
        events = [ev async for ev in orch.run_assessment("check 127.0.0.1", "127.0.0.1")]
        end = next(e for e in events if e.event_type == "assessment_end")
        assert end.data["telemetry"]["llm_calls"] >= 1
        assert end.data["telemetry"]["estimated_prompt_chars"] > 0
    finally:
        db.set_db_path(None)
        get_settings.cache_clear()


def test_sanitize_flags_blocks_dangerous_tokens():
    cleaned = _sanitize_flags("--batch --level=2;rm --eval=1+1 --os-shell -sV")
    assert cleaned == ["--batch", "-sV"]


def test_notifier_rejects_invalid_url():
    res = notifier.send_webhook_sync("ftp://invalid", "t", "m")
    assert res["ok"] is False
    assert "Invalid webhook URL" in res["error"]


def test_registry_exposes_auth_diff_audit():
    reg = create_registry()
    assert reg.tool_exists("auth_diff_audit")


def test_is_fast_chat_routes_qa_vs_tools():
    assert AgentOrchestrator.is_fast_chat("hi") is True
    assert AgentOrchestrator.is_fast_chat("what is cross-site scripting?") is True
    assert AgentOrchestrator.is_fast_chat("explain how JWT signing works") is True
    assert AgentOrchestrator.is_fast_chat("scan https://example.com") is False
    assert AgentOrchestrator.is_fast_chat("what is my ip") is False
    assert AgentOrchestrator.is_fast_chat("find the flag in C:\\ctf\\chal.zip") is False
    assert AgentOrchestrator.is_fast_chat("run nmap on 192.168.1.1") is False


@pytest.mark.asyncio
async def test_gemini_caches_dead_models_and_streams_chunks(monkeypatch):
    from backend.services.gemini.client import GeminiClient

    client = GeminiClient(api_key="AIzaFake", model="gemini-broken-99")
    client._client = None  # Force REST path so monkeypatched _generate_via_rest is used
    calls: list[str] = []

    def fake_rest(model_name, payload):
        calls.append(model_name)
        if model_name == "gemini-broken-99":
            raise RuntimeError("HTTP 404: NOT_FOUND")
        return {"candidates": [{"content": {"parts": [{"text": "fast reply"}]}}]}

    monkeypatch.setattr(client, "_generate_via_rest", fake_rest)
    monkeypatch.setattr("backend.services.gemini.client.list_gemini_models", lambda key: [])

    r1 = await client.chat([{"role": "user", "content": "hi"}], [])
    assert r1.text == "fast reply"
    assert "gemini-broken-99" in client._dead_models

    calls.clear()
    r2 = await client.chat([{"role": "user", "content": "again"}], [])
    assert r2.text == "fast reply"
    assert "gemini-broken-99" not in calls

    def fake_stream(model_name, payload):
        yield "Hello "
        yield "world!"

    monkeypatch.setattr(client, "_stream_via_rest", fake_stream)
    chunks = [c async for c in client.stream_chat([{"role": "user", "content": "hi"}])]
    assert "".join(chunks) == "Hello world!"


@pytest.mark.asyncio
async def test_orchestrator_stream_chat_yields_chunks():
    class _StreamingFake:
        async def stream_chat(self, messages, system_prompt="", temperature=0.4):
            yield "Instant "
            yield "answer."

        async def chat(self, messages, tools, system_prompt="", temperature=0.4):
            raise AssertionError("Should use stream_chat directly")

    orch = AgentOrchestrator()
    orch._ai_client = _StreamingFake()
    out = [ch async for ch in orch.stream_chat("what is CORS?")]
    assert "".join(out) == "Instant answer."
