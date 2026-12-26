"""
Tests for the OWASP ZAP scanner
===============================
ZAP itself is never started and no socket is opened: the daemon, the REST
helpers and the browser launcher are all stubbed. These tests cover binary
discovery, daemon lifecycle, the report rendering, and the spider → active
scan → alert collection flow including its failure paths.
"""

from __future__ import annotations

import asyncio
import json
import time
from types import SimpleNamespace

import pytest

from backend.services import browser_launcher as bl
from backend.services import zap_scanner as zs


# ─── Shared fakes ────────────────────────────────────────────────────

@pytest.fixture
def no_sleep(monkeypatch):
    """Replace the module's asyncio/time sleep so scan loops return instantly."""
    slept: list[float] = []

    async def _async_sleep(seconds):
        slept.append(seconds)

    def _sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr(
        zs,
        "asyncio",
        SimpleNamespace(sleep=_async_sleep, to_thread=asyncio.to_thread),
    )
    monkeypatch.setattr(
        zs, "time", SimpleNamespace(sleep=_sleep, monotonic=time.monotonic)
    )
    return slept


@pytest.fixture(autouse=True)
def reset_daemon_handle():
    zs._zap_process = None
    yield
    zs._zap_process = None


class _Socket:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


@pytest.fixture
def fake_socket(monkeypatch):
    """Control whether the ZAP port appears to accept connections."""
    state = {"open": True, "addresses": [], "sockets": []}

    def create_connection(address, timeout=None):
        state["addresses"].append(address)
        if not state["open"]:
            raise OSError("connection refused")
        sock = _Socket()
        state["sockets"].append(sock)
        return sock

    monkeypatch.setattr("socket.create_connection", create_connection)
    return state


class FakePopen:
    next_pid = 9001

    def __init__(self, cmd, **kwargs):
        self.cmd = cmd
        self.kwargs = kwargs
        self.pid = FakePopen.next_pid
        self.terminated = False

    def terminate(self):
        self.terminated = True


@pytest.fixture
def fake_popen(monkeypatch):
    spawned: list[FakePopen] = []

    def _popen(cmd, **kwargs):
        proc = FakePopen(cmd, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(zs.subprocess, "Popen", _popen)
    return spawned


def _detail(**overrides):
    alert = {
        "name": "Cross Site Scripting (Reflected)",
        "risk": "High",
        "confidence": "Medium",
        "url": "http://example.com/search",
        "description": "Reflected XSS in the search parameter.",
        "solution": "Encode output and validate input.",
        "cweid": "79",
        "wascid": "8",
    }
    alert.update(overrides)
    return alert


# ─── Findings & report ───────────────────────────────────────────────

@pytest.mark.parametrize(
    ("risk", "badge"),
    [
        ("High", "🔴 HIGH"),
        ("Medium", "🟠 MEDIUM"),
        ("Low", "🟡 LOW"),
        ("Informational", "🔵 INFO"),
        ("Unknown", "Unknown"),
    ],
)
def test_severity_badge(risk, badge):
    finding = zs.ZapFinding(
        name="n", risk=risk, confidence="High", url="u",
        description="d", solution="s", cweid="1", wascid="2",
    )

    assert finding.severity_badge() == badge


def test_report_section_reports_a_clean_scan():
    result = zs.ZapScanResult(
        target="http://example.com", success=True, spider_urls=12, duration_seconds=4.2
    )

    report = result.report_section()

    assert "OWASP ZAP Scan Report — http://example.com" in report
    assert "**URLs crawled:** 12" in report
    assert "No vulnerabilities found!" in report
    assert "Remediation Priority" not in report


def test_report_section_groups_findings_by_severity():
    result = zs.ZapScanResult(
        target="http://example.com",
        success=True,
        findings=[
            zs.ZapFinding("XSS", "High", "Medium", "u", "d", "s", "79", "8"),
            zs.ZapFinding("SQLi", "High", "High", "u", "d", "s", "89", "19"),
            zs.ZapFinding("Missing header", "Low", "Low", "u", "d", "s", "693", "15"),
        ],
        duration_seconds=9,
    )

    report = result.report_section()

    assert "🔴 HIGH (2 issues)" in report
    assert "🟡 LOW (1 issues)" in report
    assert "🔵 INFO" not in report
    # High must be reported before Low
    assert report.index("🔴 HIGH") < report.index("🟡 LOW")
    assert "### XSS" in report and "### SQLi" in report
    assert "**CWE:** 79" in report
    assert "Remediation Priority" in report


def test_report_section_truncates_long_description_and_solution():
    result = zs.ZapScanResult(
        target="t",
        success=True,
        findings=[zs.ZapFinding("n", "Medium", "Low", "u", "D" * 400, "S" * 400, "1", "2")],
    )

    report = result.report_section()

    assert "D" * 300 in report
    assert "D" * 301 not in report
    assert "S" * 200 in report
    assert "S" * 201 not in report


# ─── Binary discovery ───────────────────────────────────────────────

def test_zap_binary_prefers_binary_on_path(monkeypatch):
    monkeypatch.setattr(
        zs,
        "shutil",
        SimpleNamespace(
            which=lambda name: "/usr/bin/zaproxy" if name == "zaproxy" else None,
            os=SimpleNamespace(path=SimpleNamespace(exists=lambda p: True)),
        ),
    )

    assert zs._zap_binary() == "/usr/bin/zaproxy"


def test_zap_binary_falls_back_to_kali_install_path(monkeypatch):
    monkeypatch.setattr(
        zs,
        "shutil",
        SimpleNamespace(
            which=lambda name: None,
            os=SimpleNamespace(
                path=SimpleNamespace(exists=lambda p: p == "/usr/share/zaproxy/zap.sh")
            ),
        ),
    )

    assert zs._zap_binary() == "/usr/share/zaproxy/zap.sh"


def test_zap_binary_returns_none_when_not_installed(monkeypatch):
    monkeypatch.setattr(
        zs,
        "shutil",
        SimpleNamespace(
            which=lambda name: None,
            os=SimpleNamespace(path=SimpleNamespace(exists=lambda p: False)),
        ),
    )

    assert zs._zap_binary() is None


# ─── Daemon lifecycle ───────────────────────────────────────────────

def test_is_zap_running_checks_the_api_port(fake_socket):
    assert zs._is_zap_running() is True
    assert fake_socket["addresses"] == [(zs.ZAP_HOST, zs.ZAP_PORT)]
    assert fake_socket["sockets"][0].closed is True


def test_is_zap_running_returns_false_when_port_is_closed(fake_socket):
    fake_socket["open"] = False

    assert zs._is_zap_running() is False


def test_start_zap_daemon_is_a_noop_when_already_running(monkeypatch, fake_popen):
    monkeypatch.setattr(zs, "_is_zap_running", lambda: True)
    monkeypatch.setattr(zs, "_zap_binary", lambda: "/usr/bin/zaproxy")

    assert zs.start_zap_daemon() is True
    assert fake_popen == []


def test_start_zap_daemon_fails_without_a_binary(monkeypatch, fake_popen):
    monkeypatch.setattr(zs, "_is_zap_running", lambda: False)
    monkeypatch.setattr(zs, "_zap_binary", lambda: None)

    assert zs.start_zap_daemon() is False
    assert fake_popen == []


def test_start_zap_daemon_waits_until_the_api_answers(monkeypatch, fake_popen, no_sleep):
    probes = iter([False, False, True])
    monkeypatch.setattr(zs, "_is_zap_running", lambda: next(probes))
    monkeypatch.setattr(zs, "_zap_binary", lambda: "/usr/bin/zaproxy")

    assert zs.start_zap_daemon(headless=True) is True

    cmd = fake_popen[0].cmd
    assert cmd[0] == "/usr/bin/zaproxy"
    assert "-daemon" in cmd
    assert cmd[cmd.index("-port") + 1] == str(zs.ZAP_PORT)
    assert f"api.key={zs.ZAP_API_KEY}" in cmd
    assert "api.addrs.addr.name=^(127\\.0\\.0\\.1|localhost)$" in cmd
    assert "view.mode=attack" in cmd
    assert fake_popen[0].kwargs["start_new_session"] is True


def test_start_zap_daemon_gives_up_after_sixty_seconds(monkeypatch, fake_popen, no_sleep):
    monkeypatch.setattr(zs, "_is_zap_running", lambda: False)
    monkeypatch.setattr(zs, "_zap_binary", lambda: "/usr/bin/zaproxy")

    assert zs.start_zap_daemon() is False
    # One probe before spawning, then 60 one-second polls
    assert no_sleep.count(1) == 60


def test_start_zap_daemon_survives_a_spawn_error(monkeypatch):
    monkeypatch.setattr(zs, "_is_zap_running", lambda: False)
    monkeypatch.setattr(zs, "_zap_binary", lambda: "/usr/bin/zaproxy")
    monkeypatch.setattr(zs.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("no exec")))

    assert zs.start_zap_daemon() is False


def test_stop_zap_daemon_terminates_the_process(monkeypatch):
    proc = FakePopen([])
    zs._zap_process = proc

    zs.stop_zap_daemon()

    assert proc.terminated is True
    assert zs._zap_process is None


def test_stop_zap_daemon_without_a_process_is_a_noop():
    zs.stop_zap_daemon()

    assert zs._zap_process is None


def test_open_zap_gui_requires_the_binary(monkeypatch):
    monkeypatch.setattr(zs, "_zap_binary", lambda: None)

    assert zs.open_zap_gui() == "ZAP not found. Install: sudo apt install zaproxy"


def test_open_zap_gui_launches_the_binary(monkeypatch, fake_popen):
    monkeypatch.setattr(zs, "_zap_binary", lambda: "/usr/bin/zaproxy")

    message = zs.open_zap_gui()

    assert fake_popen[0].cmd == ["/usr/bin/zaproxy"]
    assert message.startswith("✅")


# ─── REST helper ─────────────────────────────────────────────────────

def test_zap_get_sends_the_api_key(monkeypatch):
    captured: dict = {}

    class FakeResponse:
        def read(self):
            return json.dumps({"scan": "1"}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(url, timeout=None):
        captured["url"] = url
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    payload = asyncio.run(zs._zap_get("spider/action/scan", {"url": "http://example.com"}))

    assert payload == {"scan": "1"}
    assert captured["url"].startswith(f"{zs.ZAP_API_BASE}/spider/action/scan?")
    assert f"apikey={zs.ZAP_API_KEY}" in captured["url"]
    assert "url=http%3A%2F%2Fexample.com" in captured["url"]
    assert captured["timeout"] == 10


# ─── Full scan flow ─────────────────────────────────────────────────

def _router(routes):
    calls: list[dict] = []

    async def fake(endpoint, params=None):
        calls.append({"endpoint": endpoint, "params": params or {}})
        value = routes.get(endpoint, {})
        if isinstance(value, Exception):
            raise value
        return value

    return fake, calls


@pytest.fixture
def scan_routes():
    return {
        "spider/action/scan": {"scan": "1"},
        "spider/view/status": {"status": "100"},
        "spider/view/results": {"results": ["http://example.com/", "http://example.com/a"]},
        "ascan/action/scan": {"scan": "2"},
        "ascan/view/status": {"status": "100"},
        "alert/view/alerts": {"alerts": [_detail()]},
    }


@pytest.mark.asyncio
async def test_zap_scan_runs_spider_then_active_scan(monkeypatch, no_sleep, scan_routes):
    monkeypatch.setattr(zs, "start_zap_daemon", lambda headless=True: True)
    fake_get, calls = _router(scan_routes)
    monkeypatch.setattr(zs, "_zap_get", fake_get)

    result = await zs.zap_scan("example.com", open_browser_live=False)

    assert result.success is True
    assert result.target == "http://example.com"
    assert result.spider_urls == 2
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.name == "Cross Site Scripting (Reflected)"
    assert finding.risk == "High"
    assert finding.cweid == "79"
    endpoints = [c["endpoint"] for c in calls]
    assert endpoints.index("spider/action/scan") < endpoints.index("ascan/action/scan")
    assert calls[-1]["params"]["baseurl"] == "http://example.com"


@pytest.mark.asyncio
async def test_zap_scan_fails_cleanly_when_daemon_is_unavailable(monkeypatch, scan_routes):
    monkeypatch.setattr(zs, "start_zap_daemon", lambda headless=True: False)
    fake_get, calls = _router(scan_routes)
    monkeypatch.setattr(zs, "_zap_get", fake_get)

    result = await zs.zap_scan("example.com", open_browser_live=False)

    assert result.success is False
    assert "sudo apt install zaproxy" in result.error
    assert calls == []


@pytest.mark.asyncio
async def test_zap_scan_still_succeeds_when_the_api_errors(monkeypatch, no_sleep):
    monkeypatch.setattr(zs, "start_zap_daemon", lambda headless=True: True)
    boom = {
        "spider/action/scan": OSError("connection reset"),
        "ascan/action/scan": OSError("connection reset"),
        "alert/view/alerts": OSError("connection reset"),
    }
    fake_get, _calls = _router(boom)
    monkeypatch.setattr(zs, "_zap_get", fake_get)

    result = await zs.zap_scan("example.com", open_browser_live=False)

    assert result.success is True
    assert result.findings == []
    assert result.spider_urls == 0


@pytest.mark.asyncio
async def test_zap_scan_opens_a_proxied_browser_when_asked(monkeypatch, no_sleep, scan_routes):
    monkeypatch.setattr(zs, "start_zap_daemon", lambda headless=True: True)
    fake_get, _calls = _router(scan_routes)
    monkeypatch.setattr(zs, "_zap_get", fake_get)
    opened: list[dict] = []

    def _open(url, proxy=None, **kwargs):
        opened.append({"url": url, "proxy": proxy})
        return bl.BrowserSession(session_id="b1", browser="firefox", url=url, proxy=proxy)

    monkeypatch.setattr(bl, "open_browser", _open)

    result = await zs.zap_scan("example.com", open_browser_live=True)

    assert result.success is True
    assert opened == [{"url": "http://example.com", "proxy": "http://127.0.0.1:8090"}]
    # The user gets a moment to see the window before crawling starts
    assert 3 in no_sleep


@pytest.mark.asyncio
async def test_zap_passive_scan_collects_alerts_from_the_proxy(
    monkeypatch, no_sleep, scan_routes
):
    monkeypatch.setattr(zs, "start_zap_daemon", lambda headless=False: True)
    fake_get, calls = _router({"alert/view/alerts": scan_routes["alert/view/alerts"]})
    monkeypatch.setattr(zs, "_zap_get", fake_get)
    monkeypatch.setattr(
        bl,
        "open_browser",
        lambda url, proxy=None, **kw: bl.BrowserSession(
            session_id="b1", browser="firefox", url=url, proxy=proxy
        ),
    )

    result = await zs.zap_passive_scan("example.com")

    assert result.success is True
    assert len(result.findings) == 1
    assert [c["endpoint"] for c in calls] == ["alert/view/alerts"]
    assert 15 in no_sleep  # gives the page time to load


@pytest.mark.asyncio
async def test_zap_passive_scan_reports_browser_failure(monkeypatch, no_sleep):
    monkeypatch.setattr(zs, "start_zap_daemon", lambda headless=False: True)
    monkeypatch.setattr(bl, "open_browser", lambda url, proxy=None, **kw: "No browser found.")

    result = await zs.zap_passive_scan("example.com")

    assert result.success is False
    assert result.error == "No browser found."


@pytest.mark.asyncio
async def test_zap_passive_scan_reports_missing_daemon(monkeypatch):
    monkeypatch.setattr(zs, "start_zap_daemon", lambda headless=False: False)

    result = await zs.zap_passive_scan("example.com")

    assert result.success is False
    assert "zaproxy" in result.error
