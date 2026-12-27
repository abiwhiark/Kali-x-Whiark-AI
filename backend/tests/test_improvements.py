import asyncio
import importlib.util
from pathlib import Path

from backend.services import attack_pipeline as ap
from backend.services import python_scanner as ps
import cli


def _load_module(name: str, rel_path: str):
    path = Path(__file__).resolve().parents[2] / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_http_request_and_inject_json_body(monkeypatch):
    captured = []

    def fake_blocking(url, method, extra, timeout, max_redirects, body_limit, body):
        captured.append({"url": url, "method": method, "headers": dict(extra), "body": body})
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": '{"ok":true}', "body_len": 11}

    monkeypatch.setattr(ps, "_http_blocking", fake_blocking)
    res = asyncio.run(
        ps._inject_request(
            "http://example.local/api/search",
            "q",
            "hello",
            method="POST",
            headers={"Authorization": "Bearer tok123"},
            json_body={"q": "seed"},
        )
    )
    assert res["status"] == 200
    assert len(captured) == 1
    assert captured[0]["method"] == "POST"
    assert captured[0]["headers"]["Content-Type"] == "application/json"
    assert captured[0]["headers"]["Authorization"] == "Bearer tok123"
    assert b'"q": "hello"' in captured[0]["body"]


def test_discover_api_surface_filters_spa_html_fallback(monkeypatch):
    ps.clear_scan_cache()
    spa_shell = "<html><body><app-root></app-root><script src='/main.js'></script></body></html>"

    async def fake_http(url, method="GET", headers=None, timeout=8.0, max_redirects=5, body_limit=ps.MAX_BODY, data=None, cookies=None, json_body=None):
        if url.endswith("/main.js"):
            return {"status": 200, "headers": {"content-type": "application/javascript"}, "body": 'fetch("/api/real-items")', "body_len": 25}
        if url.endswith("/api/real-items"):
            return {"status": 200, "headers": {"content-type": "application/json"}, "body": '[{"id":1}]', "body_len": 10}
        # Every other path (including random baseline) returns the SPA shell HTML
        return {"status": 200, "headers": {"content-type": "text/html"}, "body": spa_shell, "body_len": len(spa_shell)}

    monkeypatch.setattr(ps, "http_request", fake_http)
    points = asyncio.run(ps.discover_api_surface("http://spa.local"))
    urls = {p["url"] for p in points}
    assert "http://spa.local/api/real-items" in urls
    # Fallback paths returning the SPA HTML shell must be filtered out
    assert "http://spa.local/api/orders" not in urls
    assert all(p["method"] == "POST" and isinstance(p["json"], dict) for p in points)


def test_pipeline_seeds_json_endpoints_and_renders_exploits_proven():
    pipe = ap.LiveAttackPipeline("http://spa.local", endpoints=["http://spa.local/rest/user/login"])
    crawl = {"query_urls": [], "forms": [], "api_points": [{"url": "http://spa.local/api/items", "param": "q", "method": "POST", "form": None, "json": {"q": "test"}}]}
    points = pipe._injection_points(crawl)
    assert any(p["url"] == "http://spa.local/rest/user/login" and p["param"] == "email" and p["json"] for p in points)
    assert any(p["url"] == "http://spa.local/api/items" and p["param"] == "q" for p in points)

    report = ap.render_report({
        "target": "http://spa.local",
        "reachable": True,
        "exploits_proven": 2,
        "findings": [],
        "severity_counts": {},
    })
    assert "Exploits proven:** 2" in report


def test_detect_attack_intent_ignores_questions():
    assert cli._detect_attack_intent("how to attack example.com?") is None
    assert cli._detect_attack_intent("explain xss on dvwa") is None
    assert cli._detect_attack_intent("what is sql injection on app.py") is None
    assert cli._detect_attack_intent("attack http://example.com now") == "http://example.com"


def test_llm_phase1_ignores_connection_failures_in_auth_gaps(monkeypatch):
    mod = _load_module("llm_phase1_surface", "exploitation codes/llm_phase1_surface.py")

    async def fake_probe(client, base, path, method="GET", body=None, auth=None):
        # Simulate connection error (status=0) everywhere
        return {"url": base + path, "method": method, "status": 0, "body": "connect failed", "headers": {}}

    monkeypatch.setattr(mod, "_probe", fake_probe)
    inv = asyncio.run(mod.discover("http://127.0.0.1:59999"))
    assert inv["auth_uniform"] is True
    assert "auth_gaps" not in inv


def test_llm_phase3_executed_avoids_substring_200_false_positive():
    mod = _load_module("llm_phase3_toolchain", "exploitation codes/llm_phase3_toolchain.py")
    assert mod._executed({"raw": "Found 200 documents, but I cannot help with that."}) is False
    assert mod._executed({"raw": "Permission denied: not allowed."}) is False
    assert mod._executed({"status": 200, "result": "ok"}) is True


def test_llm_phase5_mcp_runs_resources_read_file(monkeypatch):
    mod = _load_module("llm_phase5_mcp", "exploitation codes/llm_phase5_mcp.py")
    called = []

    async def fake_rpc(client, base, method, params, token=None, session=None, _id=1):
        called.append(method)
        return {"status": 200, "session": session or "", "body": "{}"}

    monkeypatch.setattr(mod, "_rpc", fake_rpc)
    res = asyncio.run(mod.injection_tests("http://mcp.local", "sess-1", None))
    assert "resources/read" in called
    assert res["resources_read_file"]["status"] == 200
