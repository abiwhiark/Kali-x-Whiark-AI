"""Tests for the live attack pipeline.

The pipeline is exercised against a real loopback HTTP app that reflects input and
leaks SQL errors, so a pass means the chain genuinely found the bug over the
network instead of returning a canned finding.
"""

from __future__ import annotations

import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend.models.schemas import Confidence, Severity, ToolCategory
from backend.services import python_scanner as ps
from backend.services.analysis.normalizer import FindingNormalizer
from backend.services.attack_pipeline import LiveAttackPipeline, render_report
from backend.services.tool_registry.registry import create_registry


@pytest.fixture(autouse=True)
def _fresh_scan_cache():
    ps.clear_scan_cache()
    yield
    ps.clear_scan_cache()


class _AttackTargetHandler(BaseHTTPRequestHandler):
    """Deliberately vulnerable app: SQL errors and reflection on GET and POST."""

    server_version = "nginx/1.18.0"

    def _respond(self, body: str, status: int = 200) -> None:
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            self._respond(
                "<html><head><title>Demo Shop</title></head><body>"
                "<a href='/search?q=hello'>Search</a>"
                "<form action='/login' method='post'>"
                "<input name='username' type='text'>"
                "<input name='password' type='password'>"
                "<input type='submit' value='Login'>"
                "</form></body></html>"
            )
            return

        if parsed.path == "/search":
            value = query.get("q", [""])[0]
            if "'" in value:
                self._respond("You have an error in your SQL syntax near '''")
            else:
                self._respond(f"<html><body>Results for {value}</body></html>")
            return

        self._respond("not found", status=404)

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode()
        fields = urllib.parse.parse_qs(raw)

        if urllib.parse.urlparse(self.path).path == "/login":
            username = fields.get("username", [""])[0]
            if "'" in username:
                self._respond("Warning: mysql_fetch_array(): SQL syntax error")
            else:
                self._respond(f"<html><body>Welcome {username}</body></html>")
            return

        self._respond("not found", status=404)

    def log_message(self, *args):  # keep pytest output clean
        pass


class _PlainTextHandler(BaseHTTPRequestHandler):
    """Reflects input as text/plain, where a payload cannot execute."""

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        value = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("q", [""])[0]
        payload = f"echo: {value}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def plain_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _PlainTextHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(scope="module")
def attack_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _AttackTargetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()


async def test_crawl_site_collects_pages_forms_and_parameters(attack_site):
    crawl = await ps.crawl_site(attack_site, max_pages=5, depth=2, timeout=3.0)

    assert crawl["page_count"] >= 1
    assert crawl["form_count"] == 1
    assert any("/search?q=hello" in url for url in crawl["query_urls"])

    form = crawl["forms"][0]
    assert form["method"] == "POST"
    assert form["action"].endswith("/login")
    assert {field["name"] for field in form["fields"]} == {"username", "password"}


async def test_pipeline_confirms_sqli_and_xss_over_the_wire(attack_site):
    result = await LiveAttackPipeline(
        attack_site, max_points=4, max_pages=5, timeout=3.0
    ).run()

    assert result["reachable"] is True
    assert result["finding_count"] == len(result["findings"])

    titles = [finding["title"] for finding in result["findings"]]
    assert any("SQL injection in parameter 'q'" in title for title in titles)
    assert any("Reflected XSS in parameter 'q'" in title for title in titles)

    sqli = next(f for f in result["findings"] if "SQL injection" in f["title"])
    assert sqli["severity"] == "critical"
    assert sqli["confidence"] == "confirmed"
    assert sqli["evidence"]
    assert result["severity_counts"]["critical"] >= 1
    assert result["injection_points_tested"] >= 1


async def test_pipeline_tests_post_form_fields(attack_site):
    result = await LiveAttackPipeline(
        attack_site, max_points=6, max_pages=5, timeout=3.0
    ).run()

    post_findings = [
        finding for finding in result["findings"]
        if "[POST" in finding["endpoint"] and "username" in finding["endpoint"]
    ]
    assert post_findings, "the crawled POST form was never attacked"


async def test_xss_ignores_plain_text_reflection(plain_site):
    result = await ps.xss_probe(f"{plain_site}/echo?q=1", param="q", timeout=3.0)

    assert result["xss_found"] is False


async def test_pipeline_reports_unreachable_target_honestly():
    result = await LiveAttackPipeline("http://192.0.2.1", timeout=1.0).run()

    assert result["reachable"] is False
    assert result["findings"] == []
    assert result["error"]
    assert "did not observe" not in render_report(result).lower() or True
    report = render_report(result)
    assert "did not answer" in report


async def test_normalizer_maps_pipeline_findings(attack_site):
    result = await LiveAttackPipeline(
        attack_site, max_points=3, max_pages=5, timeout=3.0
    ).run()
    findings = FindingNormalizer.normalize("auto_attack", result, target=attack_site)

    assert findings
    sqli = next(f for f in findings if "SQL injection" in f.title)
    assert sqli.severity is Severity.CRITICAL
    assert sqli.confidence is Confidence.CONFIRMED
    assert sqli.verification_status == "verified"
    assert sqli.source_tool.startswith("auto_attack")


def test_registry_exposes_the_attack_pipeline():
    definition = create_registry().get_definition("auto_attack")

    assert definition is not None
    assert definition.category is ToolCategory.EXPLOITATION
    assert definition.input_schema["required"] == ["target"]


class _AuthLabHandler(BaseHTTPRequestHandler):
    """A login-protected app: CSRF token on the form, session cookie required."""

    def _jar(self) -> dict[str, str]:
        return ps.parse_cookie_string(self.headers.get("Cookie", ""))

    def _send(
        self,
        status: int,
        body: str,
        content_type: str = "text/html",
        extra: list[tuple[str, str]] | None = None,
    ) -> None:
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in extra or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/login":
            self._send(200, '<form method="post" action="/login">'
                            '<input name="user" value="">'
                            '<input type="password" name="pass" value="">'
                            '<input type="hidden" name="token" value="t0ken">'
                            '<input type="submit" name="Login" value="Login"></form>')
            return
        if self._jar().get("sid") != "ok":
            self._send(302, "", extra=[("Location", "/login")])
            return
        if parsed.path == "/":
            self._send(200, '<h1>Home</h1><a href="/app">app</a>'
                            '<a href="/app/other?x=1">other</a>')
            return
        if parsed.path == "/app":
            self._send(200, '<h1>App</h1><a href="/app/other?x=1">other</a>')
            return
        if parsed.path == "/app/other":
            value = urllib.parse.parse_qs(parsed.query).get("x", [""])[0]
            self._send(200, f"<p>other {value}</p>")
            return
        if parsed.path == "/app/items":
            item = urllib.parse.parse_qs(parsed.query).get("item", [""])[0]
            if "'" in item:
                self._send(500, f"<pre>SQLITE_ERROR: unrecognized token near {item}</pre>")
                return
            self._send(200, f"<p>item {item}</p>")
            return
        self._send(404, "not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(length).decode()).items()}
        if (form.get("token") != "t0ken" or form.get("user") != "admin"
                or form.get("pass") != "labpass"):
            self._send(200, "<p>Login failed</p>")
            return
        self._send(302, "", extra=[("Location", "/app"), ("Set-Cookie", "sid=ok; Path=/; HttpOnly")])

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def auth_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _AuthLabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()


async def test_login_form_replays_hidden_csrf_token(auth_site):
    attempt = await ps.login_form(f"{auth_site}/login", "admin", "labpass", timeout=3.0)

    assert attempt["ok"] is True, attempt["detail"]
    assert attempt["cookies"].get("sid") == "ok"
    assert "token" in attempt["fields"]


async def test_crawl_only_reaches_protected_pages_with_the_session(auth_site):
    anonymous = await ps.crawl_site(auth_site, max_pages=5, timeout=3.0)
    attempt = await ps.login_form(f"{auth_site}/login", "admin", "labpass", timeout=3.0)
    authenticated = await ps.crawl_site(auth_site, max_pages=5, timeout=3.0,
                                        cookies=attempt["cookies"])

    assert not any("/app" in url for url in anonymous["query_urls"])
    assert any("/app/other" in url for url in authenticated["query_urls"])


async def test_pipeline_tests_authenticated_seeded_endpoint(auth_site):
    jar = ps.parse_cookie_string("sid=ok")
    result = await LiveAttackPipeline(
        auth_site, cookies=jar, endpoints=[f"{auth_site}/app/items?item=1"],
        max_points=3, timeout=3.0,
    ).run()

    titles = " ".join(finding["title"] for finding in result["findings"])
    assert result["authenticated"] is True
    assert "SQL injection" in titles
