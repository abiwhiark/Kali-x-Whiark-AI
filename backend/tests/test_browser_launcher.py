"""
Tests for the browser launcher
==============================
No browser is launched: `subprocess.Popen` is replaced with a stub. These tests
cover browser detection, URL normalization, private/incognito and proxy flags
per browser family, session tracking and failure handling.
"""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from backend.services import browser_launcher as bl


class FakePopen:
    next_pid = 777

    def __init__(self, cmd, **kwargs):
        self.cmd = cmd
        self.kwargs = kwargs
        self.pid = FakePopen.next_pid


@pytest.fixture(autouse=True)
def clean_sessions():
    bl._browser_sessions.clear()
    yield
    bl._browser_sessions.clear()


@pytest.fixture
def fake_popen(monkeypatch):
    spawned: list[FakePopen] = []

    def _popen(cmd, **kwargs):
        proc = FakePopen(cmd, **kwargs)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(bl.subprocess, "Popen", _popen)
    return spawned


# ─── Browser detection ───────────────────────────────────────────────

def test_find_browser_prefers_firefox(monkeypatch):
    monkeypatch.setattr(bl, "shutil", SimpleNamespace(which=lambda name: f"/usr/bin/{name}"))

    assert bl._find_browser() == "firefox"


def test_find_browser_skips_missing_browsers(monkeypatch):
    monkeypatch.setattr(
        bl,
        "shutil",
        SimpleNamespace(which=lambda name: "/usr/bin/chromium" if name == "chromium" else None),
    )

    assert bl._find_browser() == "chromium"


def test_find_browser_returns_none_when_nothing_installed(monkeypatch):
    monkeypatch.setattr(bl, "shutil", SimpleNamespace(which=lambda name: None))

    assert bl._find_browser() is None


# ─── open_browser ────────────────────────────────────────────────────

def test_open_browser_reports_missing_browser(monkeypatch):
    monkeypatch.setattr(bl, "_find_browser", lambda: None)

    result = bl.open_browser("example.com")

    assert isinstance(result, str)
    assert "No browser found" in result
    assert "apt install firefox-esr" in result


def test_open_browser_adds_missing_scheme(fake_popen):
    bl.open_browser("example.com", browser="chromium")

    assert fake_popen[0].cmd[-1] == "http://example.com"


def test_open_browser_keeps_existing_scheme(fake_popen):
    bl.open_browser("https://example.com/login", browser="chromium")

    assert fake_popen[0].cmd[-1] == "https://example.com/login"


def test_open_browser_spawns_detached(fake_popen):
    session = bl.open_browser("https://example.com", browser="firefox")

    assert isinstance(session, bl.BrowserSession)
    assert session.browser == "firefox"
    assert session.url == "https://example.com"
    assert session.pid == 777
    assert fake_popen[0].kwargs["start_new_session"] is True
    assert [s["session_id"] for s in bl.list_browser_sessions()] == [session.session_id]


def test_private_window_flag_per_browser(fake_popen):
    bl.open_browser("example.com", private=True, browser="firefox")
    bl.open_browser("example.com", private=True, browser="chromium")
    bl.open_browser("example.com", private=True, browser="brave-browser")

    assert "--private-window" in fake_popen[0].cmd
    assert "--incognito" in fake_popen[1].cmd
    assert "--incognito" in fake_popen[2].cmd


def test_private_flag_is_dropped_for_browsers_without_support(fake_popen):
    session = bl.open_browser("example.com", private=True, browser="epiphany")

    assert session.private is True
    assert fake_popen[0].cmd == ["epiphany", "http://example.com"]


def test_proxy_is_passed_to_chromium_family(fake_popen):
    bl.open_browser("example.com", proxy="http://127.0.0.1:8090", browser="chromium")

    assert "--proxy-server=http://127.0.0.1:8090" in fake_popen[0].cmd


def test_proxy_for_firefox_uses_environment_variables(fake_popen, monkeypatch):
    # setenv records the prior state, so monkeypatch removes them again afterwards
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.setenv(name, "")

    session = bl.open_browser("example.com", proxy="http://127.0.0.1:8090", browser="firefox")

    assert session.proxy == "http://127.0.0.1:8090"
    assert "--proxy-server" not in " ".join(fake_popen[0].cmd)
    assert os.environ["http_proxy"] == "http://127.0.0.1:8090"
    assert os.environ["HTTPS_PROXY"] == "http://127.0.0.1:8090"


def test_open_browser_reports_spawn_failure(monkeypatch):
    def _boom(cmd, **kwargs):
        raise OSError("cannot connect to X server")

    monkeypatch.setattr(bl.subprocess, "Popen", _boom)

    result = bl.open_browser("example.com", browser="firefox")

    assert isinstance(result, str)
    assert result == "Failed to open browser: cannot connect to X server"
    assert bl.list_browser_sessions() == []


# ─── Proxy helpers ───────────────────────────────────────────────────

@pytest.fixture
def captured_open(monkeypatch):
    calls: list[dict] = []

    def _open(url, proxy=None, private=False, browser=None):
        calls.append({"url": url, "proxy": proxy, "private": private, "browser": browser})
        return bl.BrowserSession(
            session_id="browser_fake", browser="firefox", url=url, proxy=proxy
        )

    monkeypatch.setattr(bl, "open_browser", _open)
    return calls


def test_zap_proxy_helper_targets_zap_port(captured_open):
    bl.open_browser_with_zap_proxy("http://example.com")

    assert captured_open[0]["url"] == "http://example.com"
    assert captured_open[0]["proxy"] == "http://127.0.0.1:8080"


def test_burp_proxy_helper_targets_burp_port(captured_open):
    bl.open_browser_with_burp_proxy("http://example.com")

    assert captured_open[0]["proxy"] == "http://127.0.0.1:8080"


def test_browser_session_to_dict_exposes_metadata(fake_popen):
    session = bl.open_browser(
        "example.com", proxy="http://127.0.0.1:8090", private=True, browser="chromium"
    )
    data = session.to_dict()

    assert set(data) == {
        "session_id", "browser", "url", "proxy", "private", "opened_at", "pid",
    }
    assert data["proxy"] == "http://127.0.0.1:8090"
    assert data["private"] is True
    assert data["pid"] == 777
