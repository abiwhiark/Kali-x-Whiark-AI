"""
OSINT Data Manager
===================
Downloads and caches two open-source OSINT datasets locally:

  1. WhatsMyName  (WebBreacher/WhatsMyName) — 690+ platform definitions for
     username enumeration with exact match-string validation.

  2. OSINT Framework (lockfale/OSINT-Framework) — Categorised tree of free
     OSINT tools & web resources covering Username, Email, Domain, IP,
     Phone, People Search, Social Networks, etc.

Both are stored in <project_root>/data/osint/ so the tool works offline
after the first pull.  `refresh_data()` updates them silently in the background.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ── Storage paths ──────────────────────────────────────────────────────────────
_ROOT = Path(__file__).resolve().parent.parent.parent.parent  # project root
DATA_DIR = _ROOT / "data" / "osint"

WMN_URL = (
    "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
)
ARF_URL = (
    "https://raw.githubusercontent.com/lockfale/OSINT-Framework/master/public/arf.json"
)

WMN_PATH = DATA_DIR / "wmn-data.json"
ARF_PATH = DATA_DIR / "arf.json"

# Refresh if cached file is older than 7 days
_CACHE_TTL_SECONDS = 7 * 24 * 3600


def _fetch(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": "KaliAI-OSINT/1.0 (github.com/abiwhiark)"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _needs_refresh(path: Path) -> bool:
    if not path.exists():
        return True
    age = time.time() - path.stat().st_mtime
    return age > _CACHE_TTL_SECONDS


def _ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def _download(url: str, path: Path, label: str) -> bool:
    """Download url → path.  Returns True on success."""
    try:
        _ensure_data_dir()
        raw = _fetch(url)
        # Validate JSON before writing
        json.loads(raw)
        path.write_bytes(raw)
        logger.info("OSINT data refreshed: %s (%d bytes)", label, len(raw))
        return True
    except Exception as exc:
        logger.warning("Could not refresh %s: %s", label, exc)
        return False


def refresh_data(force: bool = False) -> None:
    """Download/refresh both datasets (skips if cache is fresh)."""
    if force or _needs_refresh(WMN_PATH):
        _download(WMN_URL, WMN_PATH, "WhatsMyName")
    if force or _needs_refresh(ARF_PATH):
        _download(ARF_URL, ARF_PATH, "OSINT-Framework")


def refresh_data_async(force: bool = False) -> None:
    """Non-blocking background refresh — call at CLI startup."""
    t = threading.Thread(target=refresh_data, args=(force,), daemon=True)
    t.start()


# ── WhatsMyName loader ─────────────────────────────────────────────────────────

def load_wmn_sites() -> list[dict[str, Any]]:
    """
    Returns the WhatsMyName site list (691+ platforms).
    Fields: name, uri_check, e_code, e_string, m_string, m_code, cat, protection
    """
    if not WMN_PATH.exists():
        refresh_data()
    if not WMN_PATH.exists():
        logger.error("WhatsMyName data unavailable — offline and no cache.")
        return []
    try:
        data = json.loads(WMN_PATH.read_bytes())
        return data.get("sites", [])
    except Exception as exc:
        logger.error("Failed to load wmn-data.json: %s", exc)
        return []


# ── OSINT Framework loader ─────────────────────────────────────────────────────

def load_arf() -> dict[str, Any]:
    """Returns the full OSINT Framework tree (arf.json)."""
    if not ARF_PATH.exists():
        refresh_data()
    if not ARF_PATH.exists():
        return {}
    try:
        return json.loads(ARF_PATH.read_bytes())
    except Exception as exc:
        logger.error("Failed to load arf.json: %s", exc)
        return {}


def _flatten_arf(node: dict, path: list[str]) -> list[dict[str, Any]]:
    """Recursively flatten the ARF tree into a list of leaf (url) entries."""
    results = []
    name = node.get("name", "")
    node_type = node.get("type", "")

    current_path = path + [name]

    if node_type == "url":
        results.append({
            "name": name,
            "url": node.get("url", ""),
            "description": node.get("description", ""),
            "category": " > ".join(path),
            "pricing": node.get("pricing", "unknown"),
            "status": node.get("status", "unknown"),
            "localInstall": node.get("localInstall", False),
            "input": node.get("input", ""),
            "output": node.get("output", ""),
            "opsec": node.get("opsec", ""),
            "bestFor": node.get("bestFor", ""),
        })
    for child in node.get("children", []):
        results.extend(_flatten_arf(child, current_path))
    return results


def search_arf(
    query: str,
    category_filter: str = "",
    max_results: int = 20,
) -> list[dict[str, Any]]:
    """
    Search the OSINT Framework catalog.

    Args:
        query: Keywords to match against name, description, bestFor, input.
        category_filter: Filter by top-level category (e.g. 'Username', 'Email').
        max_results: Max entries to return.

    Returns:
        Ranked list of matching ARF tool entries.
    """
    tree = load_arf()
    if not tree:
        return []

    all_tools: list[dict[str, Any]] = []
    for top_node in tree.get("children", []):
        if category_filter and category_filter.lower() not in top_node.get("name", "").lower():
            continue
        all_tools.extend(_flatten_arf(top_node, [top_node.get("name", "")]))

    q = query.lower()
    scored: list[tuple[int, dict]] = []
    for tool in all_tools:
        score = 0
        name_l = tool["name"].lower()
        desc_l = tool["description"].lower()
        cat_l = tool["category"].lower()
        for word in q.split():
            if word in name_l:
                score += 3
            if word in desc_l:
                score += 2
            if word in cat_l:
                score += 1
            if word in tool.get("bestFor", "").lower():
                score += 2
            if word in tool.get("input", "").lower():
                score += 2
        if score > 0:
            scored.append((score, tool))

    scored.sort(key=lambda x: x[0], reverse=True)
    return [t for _, t in scored[:max_results]]


def get_arf_categories() -> list[str]:
    """Return top-level category names from the OSINT Framework."""
    tree = load_arf()
    return [c.get("name", "") for c in tree.get("children", [])]
