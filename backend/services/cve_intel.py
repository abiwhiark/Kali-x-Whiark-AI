"""
Kali AI - Defensive CVE & CISA KEV Intelligence Enrichment
===========================================================
Enriches fingerprinted software/version pairs (e.g., ``nginx 1.18.0``,
``WordPress 6.4``) against:
  - NIST NVD API v2 (optional ``NVD_API_KEY`` env var for higher rate limits)
  - CISA Known Exploited Vulnerabilities (KEV) catalog (TTL-cached)

Read-only, defensive prioritization: degrades gracefully offline (never raises
and never invents CVEs when a feed cannot be reached).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/feeds/known_exploited_vulnerabilities.json"
CACHE_TTL_SECONDS = 6 * 3600

_KEV_CACHE: tuple[float, set[str]] | None = None
_NVD_CACHE: dict[tuple[str, str], tuple[float, list[dict[str, Any]]]] = {}


def _fetch_json(url: str, headers: dict[str, str] | None = None, timeout: float = 8.0) -> dict[str, Any] | None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "KaliAI-CVEIntel/1.0", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def clear_caches() -> None:
    """Reset in-memory CVE/KEV caches (useful for tests)."""
    global _KEV_CACHE
    _KEV_CACHE = None
    _NVD_CACHE.clear()


def _load_kev_ids(timeout: float = 8.0) -> set[str]:
    global _KEV_CACHE
    now = time.monotonic()
    if _KEV_CACHE is not None and (now - _KEV_CACHE[0]) < CACHE_TTL_SECONDS:
        return _KEV_CACHE[1]
    data = _fetch_json(CISA_KEV_URL, timeout=timeout)
    if not isinstance(data, dict):
        return _KEV_CACHE[1] if _KEV_CACHE else set()
    ids = {
        str(item.get("cveID", "")).upper()
        for item in (data.get("vulnerabilities") or [])
        if isinstance(item, dict) and item.get("cveID")
    }
    _KEV_CACHE = (now, ids)
    return ids


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries or not isinstance(entries[0], dict):
            continue
        cvss = entries[0].get("cvssData") or {}
        score = cvss.get("baseScore")
        sev = str(cvss.get("baseSeverity") or entries[0].get("baseSeverity") or "medium").lower()
        return (float(score) if isinstance(score, (int, float)) else None), sev
    return None, "medium"


def _normalize_query(product: str, version: str = "") -> tuple[str, str]:
    prod = re.sub(r"[^A-Za-z0-9._\- ]+", "", (product or "").strip()).strip()
    ver = re.sub(r"[^A-Za-z0-9._\-+]+", "", (version or "").strip()).strip()
    return prod, ver


def query_nvd_sync(
    product: str,
    version: str = "",
    *,
    max_results: int = 5,
    timeout: float = 8.0,
) -> list[dict[str, Any]]:
    """Query NVD API v2 for CVEs matching *product*/*version* and tag CISA KEV status."""
    prod, ver = _normalize_query(product, version)
    if not prod:
        return []
    key = (prod.lower(), ver.lower())
    now = time.monotonic()
    cached = _NVD_CACHE.get(key)
    if cached and (now - cached[0]) < CACHE_TTL_SECONDS:
        return list(cached[1][:max_results])

    keyword = f"{prod} {ver}".strip()
    params = urllib.parse.urlencode({
        "keywordSearch": keyword,
        "resultsPerPage": max(1, min(max_results, 20)),
    })
    headers: dict[str, str] = {}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    data = _fetch_json(f"{NVD_API_URL}?{params}", headers=headers, timeout=timeout)
    if not isinstance(data, dict):
        return []

    kev_ids = _load_kev_ids(timeout=timeout)
    results: list[dict[str, Any]] = []
    for item in data.get("vulnerabilities") or []:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "").upper()
        if not cve_id:
            continue
        descriptions = cve.get("descriptions") or []
        summary = next(
            (str(d.get("value", "")) for d in descriptions if isinstance(d, dict) and d.get("lang") == "en"),
            "",
        )
        score, severity = _extract_cvss(cve.get("metrics") or {})
        in_kev = cve_id in kev_ids
        results.append({
            "cve_id": cve_id,
            "product": prod,
            "version": ver,
            "cvss": score,
            "severity": "critical" if in_kev and severity == "high" else severity,
            "in_cisa_kev": in_kev,
            "summary": summary[:320],
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        })

    # Prioritize CISA KEV items and highest CVSS score first.
    results.sort(key=lambda r: (0 if r["in_cisa_kev"] else 1, -(r["cvss"] or 0.0)))
    _NVD_CACHE[key] = (now, results)
    return results[:max_results]


async def enrich_technologies(
    technologies: list[dict[str, Any]],
    *,
    max_techs: int = 5,
    per_tech: int = 3,
    timeout: float = 6.0,
) -> list[dict[str, Any]]:
    """Enrich detected ``[{name, version}]`` entries with NVD/KEV CVE matches."""
    versioned = [
        t for t in (technologies or [])
        if isinstance(t, dict) and t.get("name") and str(t.get("version") or "").strip()
    ][:max_techs]
    if not versioned:
        return []

    def _run_all() -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        seen: set[str] = set()
        for tech in versioned:
            hits = query_nvd_sync(
                str(tech["name"]),
                str(tech.get("version", "")),
                max_results=per_tech,
                timeout=timeout,
            )
            for hit in hits:
                if hit["cve_id"] not in seen:
                    seen.add(hit["cve_id"])
                    collected.append(hit)
        return collected

    return await asyncio.to_thread(_run_all)


async def cve_lookup_executor(args: dict[str, Any]) -> dict[str, Any]:
    """Registry-facing tool executor for defensive NVD + CISA KEV lookups."""
    product = str(args.get("product") or args.get("software") or "").strip()
    version = str(args.get("version") or "").strip()
    if not product:
        return {"success": False, "error": "Missing 'product' argument (e.g. 'nginx', 'WordPress')."}
    try:
        limit = int(args.get("limit") or 5)
    except (TypeError, ValueError):
        limit = 5
    limit = max(1, min(limit, 15))
    matches = await asyncio.to_thread(query_nvd_sync, product, version, max_results=limit)
    return {
        "success": True,
        "product": product,
        "version": version,
        "count": len(matches),
        "cves": matches,
        "note": (
            "Matches come from NVD API v2 tagged with CISA KEV status. "
            "Verify exact distribution backports before treating version-based matches as confirmed."
            if matches
            else "No CVEs returned (either none matched or NVD was unreachable offline)."
        ),
    }
