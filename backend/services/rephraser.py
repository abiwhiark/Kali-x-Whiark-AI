"""
Kali AI - Sealed LLM Rephraser
================================
Runs AFTER the backend brain has finished. Receives ONLY the finished
raw result (plain text / structured dict) — no tools, no controls, no
stop/cancel/approve/retry/edit, no API key checks, no model rules.

The LLM's only job: rephrase the finished raw result into clean,
understandable words. It cannot fix, halt, retry, or invent actions.
On any LLM failure (timeout, error, empty, fact mismatch) it returns
the raw result unchanged — the backend result is already final.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

logger = logging.getLogger(__name__)

# Sealed prompt: the model gets finished text only. No tools, no actions.
SYSTEM_PROMPT = (
    "You are a rephraser only. You receive a FINISHED penetration-test result "
    "that has already been produced by the backend. Do not stop, cancel, "
    "approve, retry, edit, fix, or invent anything. Do not ask questions. "
    "Do not change any fact, number, severity, error, or status. "
    "Rephrase the given result into clean, understandable words only. "
    "If the result says something failed, timed out, or is partial, report "
    "it honestly in your own words. Return only the rephrased text."
)


def _raw_to_text(raw: Any) -> str:
    """Convert the finished backend result into plain text for the LLM."""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, dict):
        try:
            return json.dumps(raw, indent=2, ensure_ascii=False)
        except Exception:
            return str(raw)
    return str(raw)


def _numbers_match(raw_text: str, rephrased: str) -> bool:
    """Guard: every integer in the raw result must appear in the rephrasing.

    This catches invented/dropped facts (counts, ports, durations). If the
    LLM changed or dropped a number, we fall back to the raw result.
    """
    import re

    def nums(t: str) -> list[str]:
        return re.findall(r"\b\d+(?:\.\d+)?\b", t)

    raw_nums = nums(raw_text)
    out_nums = nums(rephrased)
    # Every raw number must be preserved (multiset check).
    from collections import Counter

    return Counter(raw_nums) == Counter(out_nums)


async def rephrase_result(raw_result: Any, *, timeout: float = 30.0) -> str:
    """Rephrase a FINISHED backend result via the LLM.

    Sealed: input is finished text only. No controls, no actions, no
    invented facts. On any failure, returns the raw result unchanged.
    """
    raw_text = _raw_to_text(raw_result)
    if not raw_text.strip():
        return raw_text

    try:
        from backend.core.config import get_settings
        from backend.services.gemini.client import GeminiClient

        settings = get_settings()
        if not settings.GEMINI_API_KEY:
            return raw_text  # no key — backend result stands as-is

        client = GeminiClient(api_key=settings.GEMINI_API_KEY, model=settings.GEMINI_MODEL)
        resp = await asyncio.wait_for(
            client.chat(
                messages=[{"role": "user", "content": raw_text}],
                tools=[],
                system_prompt=SYSTEM_PROMPT,
                temperature=0.1,
            ),
            timeout=timeout,
        )
        text = (getattr(resp, "text", "") or "").strip()
        if not text:
            return raw_text
        if not _numbers_match(raw_text, text):
            logger.warning("Rephraser changed/dropped numbers — falling back to raw result")
            return raw_text
        return text
    except asyncio.TimeoutError:
        logger.warning("Rephraser timed out — returning raw result")
        return raw_text
    except Exception as exc:
        logger.warning("Rephraser failed (%s) — returning raw result", exc)
        return raw_text


def rephrase_result_sync(raw_result: Any, *, timeout: float = 30.0) -> str:
    """Synchronous wrapper used by non-async callers (cli.py)."""
    try:
        return asyncio.run(rephrase_result(raw_result, timeout=timeout))
    except Exception:
        return _raw_to_text(raw_result)