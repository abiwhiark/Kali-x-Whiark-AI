"""
Kali AI - Dual-Session Access-Control Diffing (Autorize-style)
==============================================================
Compares responses for a list of authorized read-only (GET) endpoints across:
  - Baseline (Account A / primary authorized session)
  - Optional Secondary (Account B / lower-privilege session)
  - Unauthenticated (no cookies, no Authorization header)

Flags endpoints where a lower-privilege or unauthenticated request receives
substantially the same data as the authorized baseline — surfacing potential
missing authentication or broken access control (IDOR) for human review.

Read-only GET requests only; never modifies target state.
"""

from __future__ import annotations

import asyncio
import difflib
import json
from typing import Any

from backend.services import python_scanner as ps


def _normalize_body(body: str, limit: int = 8000) -> str:
    return (body or "")[:limit].strip()


def _body_similarity(a: str, b: str) -> float:
    na, nb = _normalize_body(a), _normalize_body(b)
    if not na and not nb:
        return 1.0
    if not na or not nb:
        return 0.0
    return round(difflib.SequenceMatcher(None, na, nb).ratio(), 3)


def _json_keys(body: str) -> set[str]:
    text = (body or "").strip()
    if not text.startswith(("{", "[")):
        return set()
    try:
        obj = json.loads(text)
    except Exception:
        return set()
    if isinstance(obj, dict):
        return set(str(k) for k in obj.keys())
    if isinstance(obj, list) and obj and isinstance(obj[0], dict):
        return set(str(k) for k in obj[0].keys())
    return set()


def _compare_pair(baseline: dict[str, Any], probe: dict[str, Any], label: str) -> dict[str, Any] | None:
    b_status = int(baseline.get("status") or 0)
    p_status = int(probe.get("status") or 0)
    if b_status != 200 or p_status == 0:
        return None
    if p_status in (401, 403, 404, 301, 302, 303, 307, 308):
        return None
    if p_status != 200:
        return None

    b_body = str(baseline.get("body") or "")
    p_body = str(probe.get("body") or "")
    sim = _body_similarity(b_body, p_body)
    b_keys = _json_keys(b_body)
    p_keys = _json_keys(p_body)
    key_overlap = (len(b_keys & p_keys) / len(b_keys)) if b_keys else 0.0

    # Treat very similar bodies or identical JSON schemas as potential authorization gaps.
    if sim >= 0.85 or (b_keys and key_overlap >= 0.8 and len(p_body) >= 0.5 * len(b_body)):
        severity = "high" if label == "unauthenticated" else "high"
        confidence = "potential" if sim < 0.98 else "potential"
        return {
            "issue": f"Potential broken access control ({label} matches baseline HTTP 200)",
            "comparison": label,
            "severity": severity,
            "confidence": confidence,
            "baseline_status": b_status,
            "probe_status": p_status,
            "similarity": sim,
            "json_key_overlap": round(key_overlap, 3),
            "baseline_bytes": len(b_body),
            "probe_bytes": len(p_body),
        }
    return None


async def _fetch_with_auth(
    url: str,
    *,
    headers: dict[str, str] | None,
    cookies: dict[str, str] | None,
    timeout: float,
) -> dict[str, Any]:
    return await ps.http_request(
        url,
        headers=headers or None,
        cookies=cookies or None,
        timeout=timeout,
    )


async def diff_access_control(
    endpoints: list[str],
    *,
    auth_a_headers: dict[str, str] | None = None,
    auth_a_cookies: dict[str, str] | None = None,
    auth_b_headers: dict[str, str] | None = None,
    auth_b_cookies: dict[str, str] | None = None,
    check_unauth: bool = True,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Compare authorized endpoints across baseline, secondary, and unauthenticated sessions."""
    clean_urls = [u.strip() for u in (endpoints or []) if u and u.strip()][:50]
    if not clean_urls:
        return {"tested": 0, "findings": [], "results": [], "error": "No endpoints provided."}

    has_b = bool(auth_b_headers or auth_b_cookies)
    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for url in clean_urls:
        baseline = await _fetch_with_auth(
            url, headers=auth_a_headers, cookies=auth_a_cookies, timeout=timeout
        )
        entry: dict[str, Any] = {
            "url": url,
            "baseline_status": baseline.get("status", 0),
            "comparisons": [],
        }
        if check_unauth:
            unauth = await _fetch_with_auth(url, headers=None, cookies=None, timeout=timeout)
            entry["unauth_status"] = unauth.get("status", 0)
            hit = _compare_pair(baseline, unauth, "unauthenticated")
            if hit:
                entry["comparisons"].append(hit)
                findings.append({
                    "title": f"Potential missing authentication: {url}",
                    "severity": hit["severity"],
                    "confidence": hit["confidence"],
                    "category": "Access Control",
                    "endpoint": url,
                    "description": (
                        "An unauthenticated GET returned HTTP 200 with content closely matching "
                        "the authenticated baseline response. Manually confirm whether this endpoint "
                        "should require authentication or intentionally serves public data."
                    ),
                    "evidence": [
                        f"baseline HTTP {hit['baseline_status']} ({hit['baseline_bytes']} B) vs "
                        f"unauth HTTP {hit['probe_status']} ({hit['probe_bytes']} B)",
                        f"body similarity: {hit['similarity']}, JSON key overlap: {hit['json_key_overlap']}",
                    ],
                    "remediation": "Enforce server-side authentication and authorization checks on all non-public routes.",
                    "source_tool": "auth_diff:unauth",
                })
        if has_b:
            sec = await _fetch_with_auth(
                url, headers=auth_b_headers, cookies=auth_b_cookies, timeout=timeout
            )
            entry["secondary_status"] = sec.get("status", 0)
            hit = _compare_pair(baseline, sec, "secondary_account")
            if hit:
                entry["comparisons"].append(hit)
                findings.append({
                    "title": f"Potential broken access control / IDOR: {url}",
                    "severity": hit["severity"],
                    "confidence": hit["confidence"],
                    "category": "Access Control",
                    "endpoint": url,
                    "description": (
                        "Account B received HTTP 200 with content closely matching Account A's "
                        "response. Manually verify whether this resource is tenant/user-scoped."
                    ),
                    "evidence": [
                        f"Account A HTTP {hit['baseline_status']} ({hit['baseline_bytes']} B) vs "
                        f"Account B HTTP {hit['probe_status']} ({hit['probe_bytes']} B)",
                        f"body similarity: {hit['similarity']}, JSON key overlap: {hit['json_key_overlap']}",
                    ],
                    "remediation": "Enforce object-level ownership and role checks server-side for every request.",
                    "source_tool": "auth_diff:role",
                })
        results.append(entry)

    return {
        "tested": len(clean_urls),
        "finding_count": len(findings),
        "findings": findings,
        "results": results,
    }


async def auth_diff_executor(args: dict[str, Any]) -> dict[str, Any]:
    """Registry-facing executor for read-only dual-session access-control diffing."""
    endpoints = args.get("endpoints") or []
    if isinstance(endpoints, str):
        endpoints = [e.strip() for e in endpoints.split(",") if e.strip()]
    bearer_a = str(args.get("bearer_a") or "").strip()
    bearer_b = str(args.get("bearer_b") or "").strip()
    cookie_a = str(args.get("cookie_a") or "").strip()
    cookie_b = str(args.get("cookie_b") or "").strip()

    headers_a = {"Authorization": f"Bearer {bearer_a}"} if bearer_a else None
    headers_b = {"Authorization": f"Bearer {bearer_b}"} if bearer_b else None
    cookies_a = ps.parse_cookie_string(cookie_a) if cookie_a else None
    cookies_b = ps.parse_cookie_string(cookie_b) if cookie_b else None

    return await diff_access_control(
        list(endpoints),
        auth_a_headers=headers_a,
        auth_a_cookies=cookies_a,
        auth_b_headers=headers_b,
        auth_b_cookies=cookies_b,
        check_unauth=bool(args.get("check_unauth", True)),
    )
