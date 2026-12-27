"""Tests for the dependency-free probe engine and its registry/normalizer wiring.

The probes are exercised against a real loopback HTTP server, so a pass means the
scanner genuinely observed a vulnerability rather than returning canned data.
"""

from __future__ import annotations

import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend.models.schemas import Severity
from backend.services import python_scanner as ps
from backend.services.analysis.normalizer import FindingNormalizer
from backend.services.tool_registry.registry import _classify_tool_output


@pytest.fixture(autouse=True)
def _fresh_scan_cache():
    """Every test starts with an empty probe cache, so nothing is reused."""
    ps.clear_scan_cache()
    yield
    ps.clear_scan_cache()


class _VulnerableHandler(BaseHTTPRequestHandler):
    """Tiny deliberately-vulnerable app: SQL errors, reflected XSS, exposed .git."""

    server_version = "nginx/1.18.0"
    requests = 0

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        type(self).requests += 1
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        status = 200

        if parsed.path == "/.git/HEAD":
            body = b"ref: refs/heads/main\n"
        elif parsed.path == "/search":
            value = query.get("q", [""])[0]
            if value == "'":
                body = b"<html><body>You have an error in your SQL syntax near '''</body></html>"
            else:
                body = f"<html><head><title>Search</title></head><body>{value}</body></html>".encode()
        elif parsed.path == "/":
            body = (
                b"<html><head><title>Demo Site</title>"
                b"<meta name='generator' content='WordPress 6.2.2'>"
                b"</head><body>/wp-content/themes/demo/style.css</body></html>"
            )
        else:
            status = 404
            body = b"not found"

        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep pytest output clean
        pass


@pytest.fixture(scope="module")
def live_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnerableHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()


# ── Target normalisation ────────────────────────────────────────────────────

def test_host_of_extracts_bare_host():
    assert ps.host_of("https://example.com:8443/path?x=1") == "example.com"
    assert ps.host_of("10.0.0.5:22") == "10.0.0.5"
    assert ps.host_of("") == "localhost"


def test_base_url_normalises_input():
    assert ps.base_url("example.com/login") == "http://example.com"
    assert ps.base_url("https://example.com/a/b") == "https://example.com"


# ── Fingerprinting and header analysis ──────────────────────────────────────

def test_detect_technologies_uses_headers_and_body():
    probe = {
        "headers": {"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2"},
        "server": "nginx/1.18.0",
        "x_powered_by": "PHP/8.1.2",
        "generator": "",
        "body": "<link href='/wp-content/themes/demo/style.css'>",
    }
    techs = {t["name"].lower(): t for t in ps.detect_technologies(probe)}
    assert "wordpress" in techs
    assert techs["nginx"]["version"] == "1.18.0"
    assert techs["php"]["version"] == "8.1.2"


def test_security_header_findings_reports_real_gaps():
    probe = {
        "url": "http://target.test",
        "status": 200,
        "headers": {"Server": "nginx/1.18.0", "Set-Cookie": "sid=abc; Path=/"},
        "cookies": [],
        "redirects": [],
    }
    names = [f["name"] for f in ps.security_header_findings(probe)]
    assert any("Content-Security-Policy" in n for n in names)
    assert any("X-Frame-Options" in n for n in names)
    assert any("Server banner" in n for n in names)


def test_security_header_findings_ignores_dead_targets():
    assert ps.security_header_findings({"status": 0, "headers": {}, "url": "http://x"}) == []


# ── Real probes against the live loopback app ───────────────────────────────

async def test_probe_http_returns_real_response(live_site):
    probe = await ps.probe_http(live_site)
    assert probe["status"] == 200
    assert probe["title"] == "Demo Site"
    assert probe["server"].startswith("nginx")


async def test_sqli_probe_detects_error_based_injection(live_site):
    result = await ps.sqli_probe(f"{live_site}/search?q=1")
    assert result["injectable"] is True
    assert "q" in result["confirmed_params"]
    assert result["evidence"][0]["type"] == "error-based"


async def test_sqli_probe_reports_clean_target_as_clean(live_site):
    result = await ps.sqli_probe(f"{live_site}/?q=1")
    assert result["injectable"] is False
    assert result["total_params_tested"] == 1


async def test_xss_probe_detects_reflection(live_site):
    result = await ps.xss_probe(f"{live_site}/search?q=1")
    assert result["xss_found"] is True
    assert result["reflected_payloads"][0]["parameter"] == "q"


async def test_exposed_files_finds_git_head(live_site):
    hits = await ps.exposed_files(live_site)
    git = [h for h in hits if h["path"] == "/.git/HEAD"]
    assert git and git[0]["status"] == 200 and git[0]["confirmed"] is True


async def test_repeated_sweep_reuses_observed_responses(live_site):
    """A second sensitive-file sweep must not re-request the same paths."""
    first = await ps.exposed_files(live_site)
    after_first = _VulnerableHandler.requests
    second = await ps.exposed_files(live_site)
    assert second == first
    assert _VulnerableHandler.requests == after_first


async def test_content_discovery_shares_fetches_with_sensitive_sweep(live_site):
    """Gobuster-style discovery reuses paths the nuclei/nikto sweep already read."""
    await ps.exposed_files(live_site)
    before = _VulnerableHandler.requests
    await ps.discover_content(live_site, words=["phpinfo.php", "info.php"])
    # Both words were already fetched, so only the soft-404 baseline is new.
    assert _VulnerableHandler.requests == before + 1


async def test_probe_http_is_shared_between_tools(live_site):
    """whatweb, nuclei, nikto and zap fingerprint the same target once."""
    await ps.probe_http(live_site)
    before = _VulnerableHandler.requests
    await ps.probe_http(live_site)
    assert _VulnerableHandler.requests == before


async def test_wordpress_scan_detects_version(live_site):
    result = await ps.wordpress_scan(live_site)
    assert result["is_wordpress"] is True
    assert result["version"]["number"] == "6.2.2"


# ── Failure classification ─────────────────────────────────────────────────

def test_classify_tool_output_marks_explicit_failure():
    failed, error = _classify_tool_output({"success": False, "error": "binary missing"})
    assert failed is True
    assert error == "binary missing"


def test_classify_tool_output_treats_lone_error_as_failure():
    failed, error = _classify_tool_output({"error": "DNS resolution failed"})
    assert failed is True
    assert "DNS" in error


def test_classify_tool_output_keeps_data_despite_warning():
    failed, error = _classify_tool_output({"error": "partial", "ports": [{"port": 80}]})
    assert failed is False
    assert error == ""


# ── Normalizer wiring ──────────────────────────────────────────────────────

def test_normalizer_maps_confirmed_sqli_to_critical_finding():
    output = {
        "tool": "http_sqli_test",
        "injectable": True,
        "url": "http://target.test/search?q=1",
        "confirmed_params": ["q"],
        "evidence": [{"param": "q", "payload": "'", "type": "error-based"}],
    }
    findings = FindingNormalizer.normalize("http_sqli_test", output, "target.test")
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert "q" in findings[0].description


def test_normalizer_maps_confirmed_rce():
    output = {
        "rce_confirmed": True,
        "url": "http://target.test/ping",
        "confirmed_payloads": [
            {"parameter": "cmd", "payload": ";id", "output_snippet": "uid=33(www-data) gid=33"},
        ],
    }
    findings = FindingNormalizer.normalize("rce_test", output, "target.test")
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert ";id" in findings[0].evidence[0]


def test_normalizer_ignores_unconfirmed_injection():
    assert FindingNormalizer.normalize("xss_exploit", {"xss_found": False}, "t") == []
    assert FindingNormalizer.normalize("lfi_exploit", {"lfi_confirmed": False}, "t") == []


def test_normalizer_generic_fallback_maps_unknown_tool_findings():
    output = {
        "target": "target.test",
        "findings": [{"description": "Open SMB share DATA", "severity": "medium"}],
    }
    findings = FindingNormalizer.normalize("metasploit", output, "target.test")
    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].source_tool == "metasploit"
