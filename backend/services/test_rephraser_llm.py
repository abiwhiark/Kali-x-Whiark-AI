"""Step 5 tests: failure / timeout / partial with a MOCKED LLM.

The rephraser is sealed: it receives only the finished raw result.
These tests monkeypatch GeminiClient.chat to simulate:
  - a good rephrasing that preserves every number (must be returned)
  - a rephrasing that drops a number (must fall back to raw)
  - an LLM exception (must return raw, honestly)
  - an LLM timeout (must return raw, honestly)
  - partial / failed / unreachable backend results (reported verbatim)
"""
import asyncio
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.services import rephraser


class FakeResp:
    def __init__(self, text):
        self.text = text


def _fake_client_factory(text=None, exc=None, delay=0.0):
    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def chat(self, **kwargs):
            if delay:
                await asyncio.sleep(delay)
            if exc:
                raise exc
            return FakeResp(text)
    return FakeClient


RAW = {
    "target": "http://127.0.0.1:8899",
    "status": "completed",
    "findings": 22,
    "critical": 3,
    "high": 3,
    "duration_s": 0.1,
    "note": "LFI read /etc/passwd, SQLi and XSS confirmed",
}


def _run_with_mock(text=None, exc=None, delay=0.0, timeout=30.0, raw=None):
    """Patch settings + GeminiClient, then rephrase via the real code path."""
    fake_settings = type("S", (), {"GEMINI_API_KEY": "fake-key", "GEMINI_MODEL": "fake"})()
    with patch("backend.core.config.get_settings", return_value=fake_settings), \
         patch("backend.services.gemini.client.GeminiClient",
               side_effect=lambda **kw: _fake_client_factory(text, exc, delay)()):
        return rephraser.rephrase_result_sync(raw if raw is not None else RAW,
                                              timeout=timeout)


def test_good_rephrase_preserves_facts():
    out = _run_with_mock(
        text="The scan of http://127.0.0.1:8899 finished with 22 findings "
             "(3 critical, 3 high) in 0.1 seconds. LFI read /etc/passwd; "
             "SQLi and XSS were confirmed.")
    assert "22" in out and "3" in out and "0.1" in out
    assert "findings" in out.lower()


def test_rephrase_dropping_number_falls_back_to_raw():
    # LLM drops "22" -> guard must reject and return raw text
    out = _run_with_mock(text="The scan finished with findings (3 critical, 3 high).")
    assert "22" in out  # raw fallback, not the LLM's lossy text


def test_llm_exception_returns_raw():
    out = _run_with_mock(exc=RuntimeError("model exploded"))
    assert "22" in out and "completed" in out


def test_llm_timeout_returns_raw():
    out = _run_with_mock(delay=5.0, timeout=0.5)
    assert "22" in out and "completed" in out


def test_failed_partial_unreachable_reported_honestly():
    cases = [
        ({"target": "http://127.0.0.1:8899", "status": "failed",
          "error": "Connection timeout after 30 seconds", "findings": 0},
         ["failed", "30"]),
        ({"target": "http://127.0.0.1:8899", "status": "partial",
          "findings": 3, "note": "nmap timed out after 180 seconds"},
         ["partial", "3", "180"]),
        ({"target": "http://127.0.0.1:8899", "status": "unreachable",
          "findings": 0, "note": "DNS resolution failed"},
         ["unreachable", "0"]),
    ]
    for raw, needles in cases:
        out = _run_with_mock(exc=RuntimeError("llm down"), raw=raw)
        for n in needles:
            assert n in out, f"{n!r} lost for status {raw['status']}"


if __name__ == "__main__":
    test_good_rephrase_preserves_facts()
    test_rephrase_dropping_number_falls_back_to_raw()
    test_llm_exception_returns_raw()
    test_llm_timeout_returns_raw()
    test_failed_partial_unreachable_reported_honestly()
    print("ALL LLM MOCK TESTS PASS")