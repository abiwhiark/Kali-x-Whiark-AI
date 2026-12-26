"""
Tests for modern web / SPA / API security posture audits:
  - WAF/CDN detection
  - JS-bundle API route extraction
  - OpenAPI/Swagger spec discovery
  - GraphQL introspection check
  - CORS reflection & credentials audit
  - Passive JWT structure audit (with token redaction)
  - Runtime HTTP client configuration (headers, proxy, rate limit)
  - CLI attack option parsing (--header, --bearer, --proxy, --rate)
"""

from __future__ import annotations

import base64
import json

import pytest

from backend.services import python_scanner as ps
from cli import _parse_attack_line


def test_detect_waf_identifies_major_providers():
    assert "Cloudflare" in ps.detect_waf({"headers": {"CF-Ray": "abc-DEL", "Server": "cloudflare"}})
    assert "AWS CloudFront" in ps.detect_waf({"headers": {"X-Amz-Cf-Id": "123"}})
    assert "AWS WAF" in ps.detect_waf({"headers": {"X-Amzn-Waf-Action": "block"}})
    assert "Vercel" in ps.detect_waf({"headers": {"X-Vercel-Id": "bom1::1"}})
    assert ps.detect_waf({"headers": {"Server": "nginx"}}) == []


@pytest.mark.asyncio
async def test_extract_js_endpoints_reads_same_origin_bundles(monkeypatch):
    html = (
        '<script src="/static/app.js"></script>'
        '<script src="https://cdn.other.example/lib.js"></script>'
        '<script>fetch("/api/v1/health")</script>'
    )
    fetched: list[str] = []

    async def fake_sweep_get(url, timeout=6.0, cookies=None):
        fetched.append(url)
        return {
            "status": 200,
            "body": 'axios.get("/api/v2/users"); const g = "/graphql";',
        }

    monkeypatch.setattr(ps, "_sweep_get", fake_sweep_get)
    routes = await ps.extract_js_endpoints("https://app.example", html)
    assert fetched == ["https://app.example/static/app.js"]
    assert "https://app.example/api/v1/health" in routes
    assert "https://app.example/api/v2/users" in routes
    assert "https://app.example/graphql" in routes


@pytest.mark.asyncio
async def test_check_api_specs_detects_openapi(monkeypatch):
    async def fake_sweep_get(url, timeout=6.0, cookies=None):
        if url == "https://api.example/openapi.json":
            return {
                "status": 200,
                "body": json.dumps({"openapi": "3.0.1", "paths": {"/api/users": {}, "/api/login": {}}}),
            }
        return {"status": 404, "body": ""}

    monkeypatch.setattr(ps, "_sweep_get", fake_sweep_get)
    specs = await ps.check_api_specs("https://api.example")
    assert len(specs) == 1
    assert specs[0]["spec_version"] == "3.0.1"
    assert specs[0]["endpoint_count"] == 2


@pytest.mark.asyncio
async def test_check_graphql_introspection(monkeypatch):
    def fake_http_blocking(url, method, extra_headers, timeout, max_redirects, body_limit, data):
        if url == "https://api.example/graphql":
            return {
                "status": 200,
                "body": json.dumps({"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}),
            }
        return {"status": 404, "body": ""}

    monkeypatch.setattr(ps, "_http_blocking", fake_http_blocking)
    exposed = await ps.check_graphql_introspection("https://api.example")
    assert len(exposed) == 1
    assert exposed[0]["path"] == "/graphql"
    assert exposed[0]["type_count"] == 2


@pytest.mark.asyncio
async def test_audit_cors_flags_reflected_origin_with_credentials(monkeypatch):
    async def fake_req(url, headers=None, timeout=6.0, cookies=None):
        origin = (headers or {}).get("Origin", "")
        return {
            "status": 200,
            "headers": {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            },
        }

    monkeypatch.setattr(ps, "http_request", fake_req)
    finding = await ps.audit_cors("https://api.example/me")
    assert finding is not None
    assert finding["severity"] == "high"
    assert finding["acac"] is True


def _make_jwt(header: dict, payload: dict) -> str:
    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{b64(header)}.{b64(payload)}.fakesig123456"


def test_audit_jwt_tokens_flags_alg_none_and_missing_exp():
    tok_none = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "alice"})
    findings = ps.audit_jwt_tokens(headers={"Authorization": f"Bearer {tok_none}"})
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert "fakesig123456" not in findings[0]["token_preview"]
    assert any("alg='none'" in issue for issue in findings[0]["issues"])
    assert any("no 'exp'" in issue for issue in findings[0]["issues"])


def test_configure_and_reset_http_client():
    try:
        ps.configure_http_client(
            headers={"Authorization": "Bearer test"},
            proxy="http://127.0.0.1:8080",
            rate_limit=5.0,
        )
        assert ps._DEFAULT_HEADERS == {"Authorization": "Bearer test"}
        assert ps._PROXY_URL == "http://127.0.0.1:8080"
        assert ps._RATE_LIMIT_RPS == 5.0
    finally:
        ps.reset_http_client()
        assert ps._DEFAULT_HEADERS == {}
        assert ps._PROXY_URL == ""
        assert ps._RATE_LIMIT_RPS == 0.0


def test_parse_attack_line_modern_flags():
    target, deep, opts = _parse_attack_line(
        'https://api.example deep --header "X-Api-Key: secret" --bearer tok123 '
        '--proxy http://127.0.0.1:8080 --rate 2.5 --endpoint https://api.example/v1/items'
    )
    assert target == "https://api.example"
    assert deep is True
    assert opts["headers"]["X-Api-Key"] == "secret"
    assert opts["headers"]["Authorization"] == "Bearer tok123"
    assert opts["proxy"] == "http://127.0.0.1:8080"
    assert opts["rate"] == 2.5
    assert opts["endpoints"] == ["https://api.example/v1/items"]
