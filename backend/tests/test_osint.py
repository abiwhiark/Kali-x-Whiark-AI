"""
OSINT Module Tests
===================
Tests for the OSINT data manager, scanner engine, and tool registry.
Runs fully offline (no real HTTP requests) via monkeypatching.
"""

from __future__ import annotations

import asyncio
import json
import pathlib
import pytest
from unittest.mock import patch, MagicMock


# ── Data manager tests ─────────────────────────────────────────────────────────

def test_detect_osint_target_type_all():
    from backend.services.osint.scanner import detect_osint_target_type

    assert detect_osint_target_type("john_doe123") == "username"
    assert detect_osint_target_type("admin@gmail.com") == "email"
    assert detect_osint_target_type("test@protonmail.com") == "email"
    assert detect_osint_target_type("example.com") == "domain"
    assert detect_osint_target_type("sub.example.co.uk") == "domain"
    assert detect_osint_target_type("+14155551234") == "phone"
    assert detect_osint_target_type("14155551234") == "phone"
    assert detect_osint_target_type("John Smith") == "person"
    assert detect_osint_target_type("Jane Doe") == "person"


def test_wmn_sites_structure(tmp_path, monkeypatch):
    """load_wmn_sites() correctly parses WhatsMyName JSON format."""
    from backend.services.osint import data_manager

    fake_data = {
        "sites": [
            {
                "name": "github",
                "uri_check": "https://github.com/{account}",
                "e_code": 200,
                "e_string": "class=\"p-name\"",
                "m_string": "Not Found",
                "m_code": 404,
                "cat": "code",
                "protection": [],
            },
            {
                "name": "twitter",
                "uri_check": "https://twitter.com/{account}",
                "e_code": 200,
                "e_string": "data-screen-name",
                "m_string": "doesn't exist",
                "m_code": 200,
                "cat": "social",
                "protection": [],
            },
        ]
    }

    wmn_path = tmp_path / "wmn-data.json"
    wmn_path.write_text(json.dumps(fake_data), encoding="utf-8")
    monkeypatch.setattr(data_manager, "WMN_PATH", wmn_path)
    monkeypatch.setattr(data_manager, "DATA_DIR", tmp_path)

    sites = data_manager.load_wmn_sites()
    assert len(sites) == 2
    assert sites[0]["name"] == "github"
    assert "{account}" in sites[0]["uri_check"]


def test_arf_search_and_flatten(tmp_path, monkeypatch):
    """search_arf() finds and ranks tools by keyword match."""
    from backend.services.osint import data_manager

    fake_arf = {
        "name": "OSINT Framework",
        "type": "folder",
        "children": [
            {
                "name": "Username",
                "type": "folder",
                "children": [
                    {
                        "name": "Username Search Engines",
                        "type": "folder",
                        "children": [
                            {
                                "name": "WhatsMyName Web",
                                "type": "url",
                                "url": "https://whatsmyname.app/",
                                "description": "Free username enumeration tool across 1500+ websites.",
                                "pricing": "free",
                                "status": "live",
                                "localInstall": False,
                                "input": "Username",
                                "output": "Profile list",
                                "opsec": "active",
                                "bestFor": "Quick username enumeration",
                            }
                        ],
                    }
                ],
            },
            {
                "name": "Email",
                "type": "folder",
                "children": [
                    {
                        "name": "Hunter.io",
                        "type": "url",
                        "url": "https://hunter.io/",
                        "description": "Find email addresses for any domain.",
                        "pricing": "freemium",
                        "status": "live",
                        "localInstall": False,
                        "input": "Domain or Name",
                        "output": "Email addresses",
                        "opsec": "passive",
                        "bestFor": "Corporate email discovery",
                    }
                ],
            },
        ],
    }

    arf_path = tmp_path / "arf.json"
    arf_path.write_text(json.dumps(fake_arf), encoding="utf-8")
    monkeypatch.setattr(data_manager, "ARF_PATH", arf_path)
    monkeypatch.setattr(data_manager, "DATA_DIR", tmp_path)

    # search by keyword
    results = data_manager.search_arf("username")
    assert len(results) >= 1
    assert results[0]["name"] == "WhatsMyName Web"
    assert results[0]["pricing"] == "free"

    # search with category filter
    email_results = data_manager.search_arf("email", category_filter="Email")
    assert any(r["name"] == "Hunter.io" for r in email_results)

    # categories
    cats = data_manager.get_arf_categories()
    assert "Username" in cats
    assert "Email" in cats


# ── Scanner engine tests ───────────────────────────────────────────────────────

def test_osint_hit_and_report_to_markdown():
    from backend.services.osint.scanner import OSINTHit, OSINTReport

    hits = [
        OSINTHit(platform="GitHub", url="https://github.com/testuser", category="code"),
        OSINTHit(platform="Reddit", url="https://reddit.com/user/testuser", category="social"),
    ]
    pivots = ["https://github.com/search?q=testuser&type=commits"]
    report = OSINTReport(
        target="testuser",
        scan_type="username",
        hits=hits,
        pivots=pivots,
        stats={"checked": 150, "total": 150, "mode": "quick"},
        elapsed=4.2,
    )

    md = report.to_markdown()
    assert "testuser" in md
    assert "GitHub" in md
    assert "Reddit" in md
    assert "2 profiles" in md or "Found:** 2" in md
    assert "Pivot" in md

    d = report.to_dict()
    assert d["target"] == "testuser"
    assert len(d["hits"]) == 2
    assert d["hits"][0]["platform"] == "GitHub"


@pytest.mark.asyncio
async def test_username_scan_offline(tmp_path, monkeypatch):
    """username_scan() finds hits using exact WhatsMyName match logic."""
    import backend.services.osint.data_manager as dm

    fake_wmn = {
        "sites": [
            {
                "name": "github",
                "uri_check": "https://github.com/{account}",
                "e_code": 200,
                "e_string": "class=\"p-name\"",
                "m_string": "Not Found",
                "m_code": 404,
                "cat": "code",
                "protection": [],
            },
            {
                "name": "fakebook",
                "uri_check": "https://fakebook.example/{account}",
                "e_code": 200,
                "e_string": "profile-exists",
                "m_string": "user not found",
                "m_code": 404,
                "cat": "social",
                "protection": [],
            },
        ]
    }
    wmn_path = tmp_path / "wmn-data.json"
    wmn_path.write_text(json.dumps(fake_wmn), encoding="utf-8")

    fake_arf = {"name": "OSINT Framework", "type": "folder", "children": []}
    arf_path = tmp_path / "arf.json"
    arf_path.write_text(json.dumps(fake_arf), encoding="utf-8")

    monkeypatch.setattr(dm, "WMN_PATH", wmn_path)
    monkeypatch.setattr(dm, "ARF_PATH", arf_path)
    monkeypatch.setattr(dm, "DATA_DIR", tmp_path)

    # Patch HTTP: github returns a hit, fakebook returns a miss
    async def _fake_fetch(session, url, timeout=8.0):
        if "github.com" in url:
            return 200, 'class="p-name">Test User</span>'  # e_string found
        return 404, "Not Found"  # fakebook miss

    import backend.services.osint.scanner as scanner_mod
    monkeypatch.setattr(scanner_mod, "_fetch_url", _fake_fetch)
    monkeypatch.setattr(scanner_mod, "_make_session", lambda: None)

    report = await scanner_mod.username_scan("testuser", mode="quick")
    assert report.scan_type == "username"
    assert report.target == "testuser"
    assert any(h.platform == "github" for h in report.hits)
    assert not any(h.platform == "fakebook" for h in report.hits)


@pytest.mark.asyncio
async def test_domain_scan_offline(tmp_path, monkeypatch):
    """domain_scan() aggregates RDAP, crt.sh, DNS, and HTTP results."""
    import backend.services.osint.data_manager as dm
    import backend.services.osint.scanner as scanner_mod

    fake_arf = {"name": "OSINT Framework", "type": "folder", "children": []}
    arf_path = tmp_path / "arf.json"
    arf_path.write_text(json.dumps(fake_arf), encoding="utf-8")
    monkeypatch.setattr(dm, "ARF_PATH", arf_path)
    monkeypatch.setattr(dm, "DATA_DIR", tmp_path)

    rdap_response = json.dumps({
        "entities": [],
        "ldhName": "example.com",
    })
    crt_response = json.dumps([
        {"name_value": "sub1.example.com"},
        {"name_value": "sub2.example.com"},
    ])

    async def _fake_fetch(session, url, timeout=8.0):
        if "rdap.org" in url:
            return 200, rdap_response
        if "crt.sh" in url:
            return 200, crt_response
        if "example.com" in url:
            return 200, "<html><title>Example Domain</title></html>"
        return 0, ""

    monkeypatch.setattr(scanner_mod, "_fetch_url", _fake_fetch)
    monkeypatch.setattr(scanner_mod, "_make_session", lambda: None)

    # Stub out subprocess DNS call
    async def _fake_subprocess(*args, **kwargs):
        proc = MagicMock()
        proc.communicate = asyncio.coroutine(lambda: (b"93.184.216.34\n", b""))  # type: ignore

        async def _comm():
            return b"93.184.216.34\n", b""

        proc.communicate = _comm
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_shell", _fake_subprocess)

    report = await scanner_mod.domain_scan("example.com")
    assert report.target == "example.com"
    assert report.scan_type == "domain"
    # Should have at least RDAP and crt.sh hits
    platform_names = [h.platform for h in report.hits]
    assert any("crt.sh" in p or "Certificate" in p for p in platform_names)


@pytest.mark.asyncio
async def test_person_search_generates_dorks():
    from backend.services.osint.scanner import person_search

    report = await person_search("Jane Doe", context="hacker")
    assert report.scan_type == "person"
    assert report.target == "Jane Doe"
    assert len(report.hits) >= 5
    # Should include Google and LinkedIn dorks
    platforms = [h.platform for h in report.hits]
    assert any("Google" in p for p in platforms)
    assert any("LinkedIn" in p for p in platforms)
    # URLs should contain encoded name
    urls = [h.url for h in report.hits]
    assert any("Jane" in u or "Jane+Doe" in u or "Jane%20Doe" in u or "Jane_Doe" in u for u in urls)


def test_osint_tools_registered_in_registry():
    from backend.services.tool_registry.registry import create_registry

    registry = create_registry()
    assert registry.tool_exists("osint_scan"), "osint_scan not registered"
    assert registry.tool_exists("osint_framework"), "osint_framework not registered"

    scan_def = registry.get_definition("osint_scan")
    assert scan_def is not None
    assert "target" in scan_def.input_schema["properties"]
    assert "scan_type" in scan_def.input_schema["properties"]
    assert "mode" in scan_def.input_schema["properties"]

    fw_def = registry.get_definition("osint_framework")
    assert fw_def is not None
    assert "query" in fw_def.input_schema["properties"]
    assert "category" in fw_def.input_schema["properties"]


@pytest.mark.asyncio
async def test_osint_scan_tool_executor_username(tmp_path, monkeypatch):
    """osint_scan tool executor auto-detects username and returns structured output."""
    import backend.services.osint.data_manager as dm
    import backend.services.osint.scanner as scanner_mod
    from backend.services.tool_registry.registry import create_registry
    from backend.models.schemas import ToolCallRequest

    fake_wmn = {
        "sites": [
            {
                "name": "github",
                "uri_check": "https://github.com/{account}",
                "e_code": 200,
                "e_string": "p-name",
                "m_string": "Not Found",
                "m_code": 404,
                "cat": "code",
                "protection": [],
            }
        ]
    }
    wmn_path = tmp_path / "wmn-data.json"
    wmn_path.write_text(json.dumps(fake_wmn), encoding="utf-8")
    fake_arf = {"name": "OSINT Framework", "type": "folder", "children": []}
    arf_path = tmp_path / "arf.json"
    arf_path.write_text(json.dumps(fake_arf), encoding="utf-8")
    monkeypatch.setattr(dm, "WMN_PATH", wmn_path)
    monkeypatch.setattr(dm, "ARF_PATH", arf_path)
    monkeypatch.setattr(dm, "DATA_DIR", tmp_path)

    async def _fake_fetch(session, url, timeout=8.0):
        return 200, 'class="p-name">Test</span>'

    monkeypatch.setattr(scanner_mod, "_fetch_url", _fake_fetch)
    monkeypatch.setattr(scanner_mod, "_make_session", lambda: None)

    registry = create_registry()
    req = ToolCallRequest(tool_id="osint_scan", arguments={"target": "testuser"}, target="testuser")
    result = await registry.execute(req, timeout=60)

    assert result.success
    assert result.output["scan_type"] == "username"
    assert result.output["target"] == "testuser"
    assert "hits" in result.output
    assert "markdown" in result.output
