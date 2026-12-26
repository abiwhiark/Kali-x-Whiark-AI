"""
Kali AI - Webhook Alert Notifier
================================
Zero-dependency webhook helper for continuous monitoring / diff alerts
(supports Slack, Discord, and generic JSON webhooks).

Only sends when the operator explicitly supplies a webhook URL.
"""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def _validate_webhook_url(url: str) -> str:
    cleaned = (url or "").strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid webhook URL: {url!r}")
    return cleaned


def send_webhook_sync(
    webhook_url: str,
    title: str,
    summary: str,
    *,
    details: dict[str, Any] | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """POST a JSON notification to a Slack, Discord, or generic webhook URL."""
    try:
        url = _validate_webhook_url(webhook_url)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    text = f"**{title}**\n{summary}"
    payload: dict[str, Any] = {
        "text": text,          # Slack / generic
        "content": text,       # Discord
        "title": title,
        "summary": summary,
        "details": details or {},
    }
    body = json.dumps(payload, default=str).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "KaliAI-Notifier/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"ok": 200 <= resp.status < 300, "status": resp.status}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


async def send_webhook(
    webhook_url: str,
    title: str,
    summary: str,
    *,
    details: dict[str, Any] | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    return await asyncio.to_thread(
        send_webhook_sync, webhook_url, title, summary, details=details, timeout=timeout
    )
