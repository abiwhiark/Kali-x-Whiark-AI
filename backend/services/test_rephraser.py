"""Tests for the sealed LLM rephraser — no key needed, no LLM needed.

Covers: raw passthrough (no key / LLM down), number-preservation guard,
and honest reporting of failure / timeout / partial results.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.services.rephraser import _numbers_match, _raw_to_text, rephrase_result_sync


def test_raw_dict_to_text():
    raw = {"target": "http://127.0.0.1:8899", "findings": 22, "duration_s": 0.1}
    text = _raw_to_text(raw)
    assert "22" in text and "127.0.0.1" in text
    assert isinstance(_raw_to_text("plain text"), str)


def test_numbers_match_guard():
    assert _numbers_match("22 findings in 0.1s", "Twenty-two findings in 0.1 seconds") is False
    assert _numbers_match("22 findings in 0.1s", "22 findings in 0.1s") is True
    assert _numbers_match("12 findings (critical=3, high=3)", "12 findings (critical=3, high=3)") is True
    # dropped number must fail
    assert _numbers_match("22 findings", "findings") is False


def test_no_key_returns_raw_unchanged():
    raw = {"target": "http://127.0.0.1:8899", "findings": 22, "status": "completed"}
    out = rephrase_result_sync(raw)
    # No GEMINI_API_KEY in this env → must return raw text, not an LLM guess
    assert "22" in out and "completed" in out


def test_failure_and_partial_reported_honestly():
    # Failure / timeout / partial raw results must pass through verbatim
    for raw in [
        {"target": "http://127.0.0.1:8899", "status": "failed", "error": "Connection timeout"},
        {"target": "http://127.0.0.1:8899", "status": "partial", "findings": 3, "note": "nmap timed out"},
        {"target": "http://127.0.0.1:8899", "status": "unreachable", "findings": 0},
    ]:
        out = rephrase_result_sync(raw)
        assert raw["status"] in out, f"status {raw['status']} lost in rephrase"
        if "findings" in raw:
            assert str(raw["findings"]) in out
        if "error" in raw:
            assert raw["error"] in out


if __name__ == "__main__":
    test_raw_dict_to_text()
    test_numbers_match_guard()
    test_no_key_returns_raw_unchanged()
    test_failure_and_partial_reported_honestly()
    print("ALL REPHRASER TESTS PASS")