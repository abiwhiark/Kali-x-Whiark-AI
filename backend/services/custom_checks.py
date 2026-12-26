"""
Kali AI - Custom Declarative Posture Check Templates
=====================================================
Lets teams drop custom read-only HTTP configuration checks (JSON files) into
``data/templates/`` — similar in spirit to lightweight Burp BChecks or passive
exposure templates.

Only safe GET requests + response header/status/body matching are supported.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from backend.services import python_scanner as ps

DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "templates"


def load_templates(directory: Path | str | None = None) -> list[dict[str, Any]]:
    """Load validated JSON check templates from *directory*."""
    root = Path(directory) if directory else DEFAULT_TEMPLATES_DIR
    if not root.is_dir():
        return []
    templates: list[dict[str, Any]] = []
    for path in sorted(root.glob("*.json"))[:100]:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        if not doc.get("id") or not doc.get("name"):
            continue
        templates.append(doc)
    return templates


def _matches_template(tmpl: dict[str, Any], response: dict[str, Any]) -> list[str]:
    """Return evidence lines when all declared matchers succeed, else []."""
    expected_status = tmpl.get("match_status")
    status = int(response.get("status") or 0)
    if expected_status is not None:
        allowed = expected_status if isinstance(expected_status, list) else [expected_status]
        if status not in allowed:
            return []

    evidence: list[str] = []
    hdrs = {str(k).lower(): str(v) for k, v in (response.get("headers") or {}).items()}
    body = str(response.get("body") or "")

    for word in tmpl.get("match_body") or []:
        if str(word) not in body:
            return []
        evidence.append(f"body contains: {str(word)[:80]}")

    for pattern in tmpl.get("match_regex") or []:
        try:
            if not re.search(str(pattern), body, re.IGNORECASE):
                return []
            evidence.append(f"regex matched: {str(pattern)[:80]}")
        except re.error:
            return []

    for h_key, h_val in (tmpl.get("match_header") or {}).items():
        actual = hdrs.get(str(h_key).lower(), "")
        if str(h_val).lower() not in actual.lower():
            return []
        evidence.append(f"header {h_key}: {actual[:80]}")

    for h_key in tmpl.get("missing_header") or []:
        if str(h_key).lower() in hdrs:
            return []
        evidence.append(f"missing header: {h_key}")

    return evidence or ([f"HTTP {status}"] if expected_status is not None else [])


async def run_custom_templates(
    root: str,
    *,
    templates: list[dict[str, Any]] | None = None,
    directory: Path | str | None = None,
    timeout: float = 6.0,
    cookies: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Run all custom declarative checks against *root* and return normalized findings."""
    loaded = templates if templates is not None else load_templates(directory)
    if not loaded:
        return []
    base = ps.base_url(root).rstrip("/")
    findings: list[dict[str, Any]] = []
    for tmpl in loaded:
        rel = str(tmpl.get("path") or "/")
        if not rel.startswith("/"):
            rel = "/" + rel
        url = base + rel
        res = await ps.http_request(url, timeout=timeout, cookies=cookies)
        if res.get("status") == 0:
            continue
        evidence = _matches_template(tmpl, res)
        if not evidence:
            continue
        sev = str(tmpl.get("severity") or "low").lower()
        if sev not in ("critical", "high", "medium", "low", "informational"):
            sev = "low"
        findings.append({
            "title": f"{tmpl['name']} ({tmpl['id']})",
            "severity": sev,
            "confidence": "confirmed",
            "category": str(tmpl.get("category") or "Custom template"),
            "endpoint": url,
            "description": str(tmpl.get("description") or f"Custom template '{tmpl['id']}' matched."),
            "evidence": evidence,
            "remediation": str(tmpl.get("remediation") or "Review the matched configuration."),
            "source_tool": f"template:{tmpl['id']}",
        })
    return findings
