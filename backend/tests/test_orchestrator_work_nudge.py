"""
Regression: an assessment must not end when the model only inspected the tool
inventory. Before this, a request like "do an xss attack on <site>" ran
tool_gap_analysis, saw dalfox was missing, answered in prose, and the run closed
with zero findings and zero tests against the target.
"""

import pytest

from backend.core.config import get_settings
from backend.database import db
from backend.models.schemas import ToolCallResult
from backend.services.agent.orchestrator import AgentOrchestrator
from backend.services.gemini.client import AIResponse


@pytest.fixture(autouse=True)
async def live_mode_db(tmp_path, monkeypatch):
    """A fake key keeps the run out of demo mode without touching the network."""
    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-used")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,localhost")
    get_settings.cache_clear()
    test_db = str(tmp_path / "test_work_nudge.db")
    db.set_db_path(test_db)
    await db.init_db()
    yield
    db.set_db_path(None)
    get_settings.cache_clear()


class ScriptedClient:
    """Returns canned responses so no provider is ever contacted."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    async def chat(self, messages, tools, system_prompt="", temperature=0.2):
        self.calls += 1
        if self._responses:
            return self._responses.pop(0)
        return AIResponse(text="Nothing further to do.")


def scripted_orchestrator(responses):
    orchestrator = AgentOrchestrator()
    orchestrator._ai_client = ScriptedClient(responses)
    executed = []

    async def fake_execute(request, timeout=120):
        executed.append(request.tool_id)
        return ToolCallResult(
            tool_id=request.tool_id,
            success=True,
            output={"tool": request.tool_id, "xss_found": False},
            execution_time=0.01,
        )

    orchestrator._registry.execute = fake_execute
    return orchestrator, executed


@pytest.mark.asyncio
async def test_prose_after_gap_analysis_does_not_end_the_assessment():
    orchestrator, executed = scripted_orchestrator([
        AIResponse(text="## Assessment Plan\n- probe the site for reflected XSS"),
        AIResponse(function_call={
            "name": "tool_gap_analysis",
            "args": {"task": "xss on 127.0.0.1"},
        }),
        # The model gives up here in the bug report: "dalfox is not installed".
        AIResponse(text="dalfox is not installed, so I cannot test for XSS."),
        AIResponse(function_call={
            "name": "xss_exploit",
            "args": {"target": "127.0.0.1"},
        }),
        AIResponse(text="## Results\nNo reflected payloads were found."),
    ])

    events = [event async for event in orchestrator.run_assessment(
        objective="do an xss attack on 127.0.0.1 and report it to me",
        target="127.0.0.1",
    )]

    assert executed == ["tool_gap_analysis", "xss_exploit"]
    complete = next(event for event in events if event.event_type == "complete")
    assert complete.data["tested"] is True
    end = next(event for event in events if event.event_type == "assessment_end")
    assert end.data["status"] == "completed"


@pytest.mark.asyncio
async def test_pure_prose_stops_after_the_nudge_budget():
    """A model that never calls a tool must not loop forever."""
    orchestrator, executed = scripted_orchestrator(
        [AIResponse(text="I would scan the site for XSS.") for _ in range(12)]
    )

    events = [event async for event in orchestrator.run_assessment(
        objective="do an xss attack on 127.0.0.1 and report it to me",
        target="127.0.0.1",
    )]

    assert executed == []
    assert orchestrator._ai_client.calls <= 6, orchestrator._ai_client.calls

    # Nothing was tested, so the run must not close as a clean COMPLETED run.
    end = next(event for event in events if event.event_type == "assessment_end")
    assert end.data["status"] == "incomplete"
    complete = next(event for event in events if event.event_type == "complete")
    report = complete.data["report"]
    assert complete.data["tested"] is False
    assert "NOTHING WAS TESTED" in report
    assert "not a clean bill of health" in report
