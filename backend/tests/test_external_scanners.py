"""Tests for the external scanner bridge (HexStrike-style tool orchestration).

Every test is PATH-independent: the resolver and the subprocess executor are
injected, so nothing here depends on nmap/nuclei/nikto being installed and
nothing touches the developer's environment.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from backend.services import attack_pipeline as pipeline_module
from backend.services import external_scanners as ext
from backend.services.attack_pipeline import LiveAttackPipeline

# ---------------------------------------------------------------------------
# Sample tool output
# ---------------------------------------------------------------------------

NMAP_OUT = """\
Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for example.com (93.184.216.34)
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)
80/tcp   open  http    Apache httpd 2.4.49 ((Unix))
443/tcp  closed https
"""

NIKTO_OUT = """\
- Nikto v2.5.0
+ Target IP:          93.184.216.34
+ Target Hostname:    example.com
+ Target Port:        80
+ Server: Apache/2.4.49
+ /admin/: Admin login page/section found.
+ /backup.zip: Backup file found.
+ OSVDB-3233: /icons/README: Apache default file found.
+ The anti-clickjacking X-Frame-Options header is not present.
+ 1 host(s) tested
"""

NUCLEI_OUT = "\n".join([
    json.dumps({
        "template-id": "CVE-2021-41773",
        "info": {
            "name": "Apache 2.4.49 Path Traversal",
            "severity": "critical",
            "description": "A path traversal and file disclosure flaw exists in Apache 2.4.49.",
            "remediation": "Upgrade Apache to 2.4.51 or later.",
            "tags": ["cve", "apache", "lfi"],
        },
        "matched-at": "http://example.com/icons/.%2e/",
        "matcher-name": "word",
        "extracted-results": ["root:x:0:0:root:/root:/bin/bash"],
        "curl-command": "curl -s http://example.com/icons/.%2e/etc/passwd",
    }),
    json.dumps({
        "template-id": "exposed-git-config",
        "info": {"name": "Exposed Git Config", "severity": "medium", "tags": ["exposure"]},
        "matched-at": "http://example.com/.git/config",
    }),
    "not json at all",
])

SQLMAP_OUT = """\
[12:00:00] [INFO] testing connection to the target URL
sqlmap identified the following injection point(s) with a total of 43 HTTP(s) requests:
---
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=apple' AND 1234=1234 AND 'abcd'='abcd
---
back-end DBMS: SQLite
"""

GOBUSTER_OUT = """\
admin                (Status: 200) [Size: 1234]
backup.zip           (Status: 200) [Size: 999]
.htaccess            (Status: 403) [Size: 200]
random               (Status: 404) [Size: 10]
"""

WHATWEB_OUT = (
    "http://example.com/ [200 OK] Apache[2.4.49], "
    "Country[UNITED STATES][US], HTTPServer[Ubuntu Linux][Apache/2.4.49], "
    "PHP[7.4.3], Title[Home]\n"
)

WPSCAN_OUT = """\
[+] URL: https://blog.example.com/
[+] WordPress version 5.8.1 identified (Insecure, released on 2021-09-09).
[!] Title: WordPress 5.8.1 - SQL Injection
    Fixed in: 5.8.2
    Reference: https://wpscan.com/vulnerability/12345
"""

COMMIX_OUT = """\
[+] The (GET) parameter 'ip' is vulnerable to a command injection.
"""


def _resolver_for(*names: str):
    def _resolve(binary: str):
        return f"/fake/bin/{binary}" if binary in names else None
    return _resolve


def _exec_returning(stdout: str, exit_code: int = 0):
    async def _run(command, timeout):
        return exit_code, stdout, ""
    return _run


def test_parse_nmap_reports_open_services_only():
    parsed = ext._parse_nmap(NMAP_OUT, {})
    ports = parsed["observations"]["ports"]
    assert [p["port"] for p in ports] == [22, 80]
    assert ports[1]["service"] == "http"
    assert "Apache" in ports[1]["version"]
    assert parsed["findings"] == []


def test_parse_nikto_turns_paths_into_findings_and_skips_noise():
    parsed = ext._parse_nikto(NIKTO_OUT, {"root": "http://example.com"})
    titles = [f["title"] for f in parsed["findings"]]
    assert len(parsed["findings"]) == 3
    assert any("/admin/" in t for t in titles)
    assert any("Backup file" in t for t in titles)
    # Header advice is covered by the pipeline's own header checks, so it is skipped.
    assert not any("X-Frame-Options" in t for t in titles)
    backup = next(f for f in parsed["findings"] if "Backup" in f["title"])
    assert backup["severity"] == "high"
    assert backup["source_tool"] == "nikto"


def test_parse_nuclei_maps_jsonl_to_confirmed_findings():
    parsed = ext._parse_nuclei(NUCLEI_OUT, {"url": "http://example.com"})
    assert len(parsed["findings"]) == 2
    critical = parsed["findings"][0]
    assert critical["severity"] == "critical"
    assert critical["endpoint"] == "http://example.com/icons/.%2e/"
    assert any("root:x:0:0" in item for item in critical["evidence"])
    assert critical["source_tool"] == "nuclei"


def test_parse_sqlmap_extracts_parameter_and_dbms():
    parsed = ext._parse_sqlmap(SQLMAP_OUT, {"url": "http://example.com/search?q=apple"})
    assert parsed["observations"]["dbms"] == "SQLite"
    assert len(parsed["findings"]) == 1
    finding = parsed["findings"][0]
    assert "q" in finding["title"]
    assert finding["severity"] == "critical"
    assert any("boolean-based" in item for item in finding["evidence"])


def test_parse_gobuster_keeps_reachable_paths():
    parsed = ext._parse_gobuster(GOBUSTER_OUT, {"root": "http://example.com"})
    endpoints = [f["endpoint"] for f in parsed["findings"]]
    assert "http://example.com/admin" in endpoints
    assert all("404" not in f["title"] for f in parsed["findings"])


def test_parse_whatweb_collects_technologies():
    parsed = ext._parse_whatweb(WHATWEB_OUT, {})
    names = {t["name"] for t in parsed["observations"]["technologies"]}
    assert {"Apache", "PHP"} <= names
    assert "Country" not in names and "Title" not in names


def test_parse_wpscan_and_commix():
    wp = ext._parse_wpscan(WPSCAN_OUT, {"url": "https://blog.example.com"})
    assert wp["findings"] and "SQL Injection" in wp["findings"][0]["title"]
    commix = ext._parse_commix(COMMIX_OUT, {"url": "http://x/ping?ip=1"})
    assert commix["findings"][0]["severity"] == "critical"
    assert ext._parse_commix("nothing here", {})["findings"] == []


def test_plan_selects_web_tools_for_a_live_http_target():
    resolver = _resolver_for("nmap", "whatweb", "nikto", "nuclei", "sqlmap")
    plan = ext.plan_scanners(
        {"http": True, "technologies": [], "endpoints": []},
        deep=False, resolver=resolver, wordlist="",
    )
    assert plan == ["nmap", "whatweb", "nikto", "nuclei"]
    # sqlmap only runs when there is something to inject or the operator asks for deep.
    deep_plan = ext.plan_scanners({"http": True, "endpoints": []}, deep=True,
                                  resolver=resolver, wordlist="")
    assert "sqlmap" in deep_plan


def test_plan_skips_wordpress_and_content_tools_without_the_need():
    resolver = _resolver_for("whatweb", "wpscan", "gobuster")
    plain = ext.plan_scanners({"http": True, "technologies": ["nginx"]}, deep=True,
                              resolver=resolver, wordlist="/tmp/words.txt")
    assert "wpscan" not in plain and "gobuster" in plain
    wordpress = ext.plan_scanners({"http": True, "technologies": ["WordPress 6.1"]},
                                  deep=False, resolver=resolver, wordlist="")
    assert "wpscan" in wordpress


def test_plan_is_empty_when_nothing_is_installed():
    plan = ext.plan_scanners({"http": True}, deep=True, resolver=lambda _b: None)
    assert plan == []
    message = ext.summarise_plan([], resolver=lambda _b: None)
    assert "no external scanners installed" in message


@pytest.mark.asyncio
async def test_run_scanner_reports_missing_binary_instead_of_pretending():
    result = await ext.run_scanner("nuclei", {"url": "http://x"}, resolver=lambda _b: None)
    assert result["status"] == "missing"
    assert result["findings"] == []
    assert "not installed" in result["error"]


@pytest.mark.asyncio
async def test_run_scanner_marks_a_failed_launch_as_failed():
    async def _exec(command, timeout):
        return -1, "", "binary not found: nikto"

    result = await ext.run_scanner(
        "nikto", {"url": "http://example.com"},
        resolver=_resolver_for("nikto"), exec_fn=_exec,
    )
    assert result["status"] == "failed"
    assert result["findings"] == []


@pytest.mark.asyncio
async def test_run_scanner_parses_real_output():
    result = await ext.run_scanner(
        "nikto",
        {"url": "http://example.com", "root": "http://example.com"},
        resolver=_resolver_for("nikto"),
        exec_fn=_exec_returning(NIKTO_OUT),
    )
    assert result["status"] == "done"
    assert len(result["findings"]) == 3
    assert result["command"][:2] == ["nikto", "-h"]


@pytest.mark.asyncio
async def test_run_scanner_retries_a_timeout_with_lighter_flags():
    calls: list[list[str]] = []

    async def _exec(command, timeout):
        calls.append(command)
        if len(calls) == 1:
            return -9, "", "timed out after 180s"
        return 0, NMAP_OUT, ""

    result = await ext.run_scanner(
        "nmap", {"host": "example.com"}, resolver=_resolver_for("nmap"), exec_fn=_exec,
    )
    assert len(calls) == 2
    assert result["status"].startswith("done")
    assert "--top-ports" in " ".join(calls[1])
    assert result["observations"]["ports"]


@pytest.mark.asyncio
async def test_run_scanner_survives_a_broken_parser(monkeypatch):
    def _boom(stdout, ctx):
        raise ValueError("bad output")

    broken = ext.Scanner(id="broken", binary="broken", purpose="test",
                         build=lambda ctx: ["broken"], parse=_boom, timeout=5)
    monkeypatch.setitem(ext.SCANNERS, "broken", broken)
    result = await ext.run_scanner("broken", {"host": "x"},
                                   resolver=_resolver_for("broken"),
                                   exec_fn=_exec_returning("garbage"))
    assert "parse error" in result["error"]
    assert result["findings"] == []


@pytest.mark.asyncio
async def test_run_scan_plan_merges_findings_from_every_tool():
    resolver = _resolver_for("nmap", "nuclei")
    outputs = {"nmap": NMAP_OUT, "nuclei": NUCLEI_OUT}

    async def _exec(command, timeout):
        return 0, outputs[command[0]], ""

    outcome = await ext.run_scan_plan(
        ["nmap", "nuclei"], {"host": "example.com", "url": "http://example.com",
                             "root": "http://example.com"},
        resolver=resolver, exec_fn=_exec,
    )
    assert len(outcome["runs"]) == 2
    assert len(outcome["findings"]) == 2
    assert outcome["observations"]["ports"]


@pytest.mark.asyncio
async def test_pipeline_adds_external_findings_and_keeps_ethics(monkeypatch):
    """The pipeline merges scanner findings and never invents one."""
    external = {
        "title": "nuclei: Apache 2.4.49 Path Traversal (CVE-2021-41773)",
        "severity": "critical",
        "confidence": "confirmed",
        "category": "Known vulnerability",
        "endpoint": "http://example.com/icons/.%2e/",
        "description": "Path traversal.",
        "evidence": ["template: CVE-2021-41773"],
        "remediation": "Upgrade.",
        "source_tool": "nuclei",
    }

    monkeypatch.setattr(ext, "plan_scanners", lambda profile, deep=False: ["nuclei"])

    async def _fake_plan(ids, context):
        return {"runs": [{"id": "nuclei", "status": "done", "command": ["nuclei", "-u", "x"],
                          "duration": 1.2, "findings": [external], "error": ""}],
                "findings": [external], "observations": {}, "status": "done"}

    monkeypatch.setattr(ext, "run_scan_plan", _fake_plan)

    pipeline = LiveAttackPipeline("example.com")
    stage = await pipeline._external({"url": "http://example.com", "root": "http://example.com",
                                      "technologies": []})
    assert stage["status"] == "done"
    assert pipeline.findings == [external]


@pytest.mark.asyncio
async def test_pipeline_can_disable_external_tools(monkeypatch):
    async def _explode(*_args, **_kwargs):
        raise AssertionError("external scanners must not run when disabled")

    monkeypatch.setattr(ext, "run_scan_plan", _explode)
    pipeline = LiveAttackPipeline("example.com", use_external_tools=False)
    stage = await pipeline._external({"url": "http://example.com", "root": "http://example.com"})
    assert stage["status"] == "disabled"
    assert pipeline.findings == []
