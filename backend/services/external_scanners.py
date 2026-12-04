"""
Kali AI - External Scanner Orchestration
========================================
The part of HexStrike AI that is actually worth having: instead of shipping its
own HTTP checks, hand the target to the real Kali/ProjectDiscovery scanners,
in parallel, with per-tool timeouts, one lighter retry when a tool runs long,
and each tool's own output parsed into the same finding shape the rest of the
pipeline already uses.

Design choices lifted from HexStrike (github.com/0x4m4/hexstrike-ai):
  * a tool table (binary, argument builder, parser) instead of ad-hoc calls;
  * selection driven by what the target actually is (IP only, HTTP, WordPress,
    parameterised API routes, deep mode);
  * execution with timeout + recovery, because nmap/nikto/nuclei routinely
    exit non-zero or overrun while still printing real results;
  * graceful degradation: a tool that is not installed is reported as missing,
    never simulated.

What is deliberately *not* copied: HexStrike's always-on HTTP server, its MCP
bridge, its process dashboard and its payload generators. This project is a
CLI, so the scanners are called directly as subprocesses.

Nothing here invents a result. Every finding is produced by parsing the bytes a
real scanner wrote to stdout, and the raw command line is kept with it.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

Resolver = Callable[[str], str | None]
ExecFn = Callable[[list[str], int], Awaitable[tuple[int, str, str]]]


# ---------------------------------------------------------------------------
# Findings — same shape as attack_pipeline._finding so both merge cleanly
# ---------------------------------------------------------------------------

def _finding(
    title: str,
    severity: str,
    category: str,
    endpoint: str,
    description: str,
    evidence: list[str],
    remediation: str,
    source_tool: str,
    confidence: str = "confirmed",
) -> dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "endpoint": endpoint,
        "description": description,
        "evidence": [item for item in evidence if item],
        "remediation": remediation,
        "source_tool": source_tool,
    }


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

def _close_transports(proc: Any) -> None:
    """Release asyncio pipe transports after a kill.

    We never ``await proc.wait()`` here: on Windows the Proactor loop can refuse
    to reap a killed child and the await hangs the whole scan.
    """
    for stream in (getattr(proc, "stdin", None), getattr(proc, "stdout", None),
                   getattr(proc, "stderr", None)):
        transport = getattr(stream, "transport", None) or getattr(stream, "_transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
    parent = getattr(proc, "_transport", None)
    if parent is not None:
        try:
            parent.close()
        except Exception:
            pass


def _absolute_binary(command: list[str]) -> list[str]:
    """Replace argv[0] with its resolved path.

    Windows' CreateProcess does not apply PATHEXT, so a tool installed as
    ``nuclei.exe`` or a ``nikto.cmd`` wrapper is found by ``shutil.which`` but
    still fails to launch from the bare name. Resolving first makes the same
    call work on Linux, macOS and Windows.
    """
    executable = command[0]
    if not executable or os.sep in executable or (os.altsep and os.altsep in executable):
        return command
    found = shutil.which(executable)
    return [found, *command[1:]] if found else command


async def _default_exec(command: list[str], timeout: int) -> tuple[int, str, str]:
    """Run a scanner as a real subprocess and return (exit code, stdout, stderr)."""
    command = _absolute_binary(command)
    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
    except FileNotFoundError:
        return -1, "", f"binary not found: {command[0]}"
    except Exception as exc:  # pragma: no cover - platform specific
        return -1, "", f"{type(exc).__name__}: {exc}"

    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        _close_transports(proc)
        return -9, "", f"timed out after {timeout}s"
    except Exception as exc:  # pragma: no cover - platform specific
        return -1, "", f"{type(exc).__name__}: {exc}"

    return (
        proc.returncode if proc.returncode is not None else -1,
        out.decode("utf-8", errors="replace"),
        err.decode("utf-8", errors="replace"),
    )


# ---------------------------------------------------------------------------
# Parsers — each one turns one tool's stdout into findings/observations
# ---------------------------------------------------------------------------

_NMAP_PORT_RE = re.compile(
    r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", re.MULTILINE
)


def _parse_nmap(stdout: str, ctx: dict[str, Any]) -> dict[str, Any]:
    ports = []
    for match in _NMAP_PORT_RE.finditer(stdout):
        ports.append({
            "port": int(match.group(1)),
            "proto": match.group(2),
            "service": match.group(3),
            "version": match.group(4).strip(),
        })
    return {"findings": [], "observations": {"ports": ports}}


_WHATWEB_TOKEN_RE = re.compile(r"([A-Z][A-Za-z0-9._+-]*)(?:\[([^\]\[]*)\])?")
_WHATWEB_SKIP = {"country", "ip", "title", "uncommonheaders", "email",
                 "redirectlocation", "cookies", "account"}


def _parse_whatweb(stdout: str, ctx: dict[str, Any]) -> dict[str, Any]:
    technologies: list[dict[str, str]] = []
    seen: set[str] = set()
    for name, version in _WHATWEB_TOKEN_RE.findall(stdout):
        if name.lower() in _WHATWEB_SKIP or name.lower() in seen:
            continue
        seen.add(name.lower())
        technologies.append({"name": name, "version": (version or "").strip()})
    return {"findings": [], "observations": {"technologies": technologies}}


_NIKTO_SKIP = re.compile(
    r"anti-clickjacking|x-frame-options|x-content-type-options|"
    r"strict-transport-security|content-security-policy|referrer-policy|"
    r"permissions-policy",
    re.IGNORECASE,
)
_NIKTO_NOISE = re.compile(
    r"^(target ip|target hostname|target port|start time|end time|server:|"
    r"no cgi|root page|retrieved|ssl info|platform:|scan terminated)",
    re.IGNORECASE,
)


def _nikto_severity(description: str) -> tuple[str, str]:
    text = description.lower()
    if any(word in text for word in ("backup", "database", "password", "config",
                                     "phpinfo", "private key", "dump", ".env")):
        return "high", "confirmed"
    if any(word in text for word in ("admin", "login", "upload", "install",
                                     "test page", "debug", "listing")):
        return "medium", "confirmed"
    return "low", "potential"


def _parse_nikto(stdout: str, ctx: dict[str, Any]) -> dict[str, Any]:
    root = (ctx.get("root") or "").rstrip("/")
    findings: list[dict[str, Any]] = []
    for raw in stdout.splitlines():
        line = raw.strip().lstrip("+").strip()
        if not line or line.startswith("-") or ":" not in line:
            continue
        if _NIKTO_NOISE.match(line) or _NIKTO_SKIP.search(line):
            continue
        # "/admin/: Admin login page/section found." or "OSVDB-1234: ..."
        path, _, description = line.partition(":")
        path, description = path.strip(), description.strip()
        if not description:
            continue
        endpoint = f"{root}{path}" if path.startswith("/") else root
        severity, confidence = _nikto_severity(description)
        findings.append(_finding(
            title=f"nikto: {path or '/'} - {description[:100]}",
            severity=severity,
            category="Web server",
            endpoint=endpoint,
            description=(f"nikto reported {description.rstrip('.')} at {path or '/'}. "
                         "nikto reports what the server actually returned, so this is an "
                         "observation, not a guess."),
            evidence=[line[:300]],
            remediation="Remove the exposed file or feature, or require authentication for it.",
            source_tool="nikto",
            confidence=confidence,
        ))
    return {"findings": findings, "observations": {"count": len(findings)}}


def _parse_nuclei(stdout: str, ctx: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for raw in stdout.splitlines():
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        info = item.get("info") or {}
        template = item.get("template-id") or item.get("templateID") or "unknown"
        name = info.get("name") or template
        severity = str(info.get("severity") or "informational").lower()
        if severity not in ("critical", "high", "medium", "low", "informational"):
            severity = "informational"
        evidence = [
            f"template: {template}",
            f"matcher: {item.get('matcher-name', '')}",
            f"matched-at: {item.get('matched-at') or item.get('host', '')}",
        ]
        extracted = item.get("extracted-results") or []
        if extracted:
            evidence.append("extracted: " + ", ".join(str(e) for e in extracted[:5]))
        if item.get("curl-command"):
            evidence.append("reproduce: " + str(item["curl-command"])[:300])
        findings.append(_finding(
            title=f"nuclei: {name} ({template})",
            severity=severity,
            category="Known vulnerability" if "cve" in str(info.get("tags", "")).lower()
            else "Exposure",
            endpoint=item.get("matched-at") or item.get("host") or ctx.get("url", ""),
            description=(info.get("description") or
                         f"The nuclei template '{template}' matched this target.").strip(),
            evidence=evidence,
            remediation=(info.get("remediation") or
                         "Apply the vendor fix for this template and re-run the scan.").strip(),
            source_tool="nuclei",
            confidence="confirmed",
        ))
    return {"findings": findings, "observations": {"count": len(findings)}}


_SQLMAP_PARAM_RE = re.compile(r"^Parameter:\s*(.+?)\s*\((GET|POST|COOKIE|URI|HEADER)\)",
                              re.MULTILINE)
_SQLMAP_TYPE_RE = re.compile(r"^\s+Type:\s*(.+)$", re.MULTILINE)
_SQLMAP_PAYLOAD_RE = re.compile(r"^\s+Payload:\s*(.+)$", re.MULTILINE)
_SQLMAP_DBMS_RE = re.compile(r"back-end DBMS:\s*(.+)")


def _parse_sqlmap(stdout: str, ctx: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    dbms_match = _SQLMAP_DBMS_RE.search(stdout)
    parameters = _SQLMAP_PARAM_RE.findall(stdout)
    for parameter, method in parameters:
        findings.append(_finding(
            title=f"sqlmap: SQL injection in {method} parameter '{parameter}'",
            severity="critical",
            category="Injection",
            endpoint=ctx.get("sqlmap_url") or ctx.get("url", ""),
            description=("sqlmap confirmed that this parameter reaches a SQL query unsafely "
                         "(it identified an injection technique and payload). An attacker can "
                         "read, modify or delete the database with it."),
            evidence=[
                f"parameter: {parameter} ({method})",
                *[f"type: {t.strip()}" for t in _SQLMAP_TYPE_RE.findall(stdout)[:4]],
                *[f"payload: {p.strip()}" for p in _SQLMAP_PAYLOAD_RE.findall(stdout)[:3]],
                f"back-end DBMS: {dbms_match.group(1).strip()}" if dbms_match else "",
            ],
            remediation="Use parameterised queries/prepared statements; never concatenate input into SQL.",
            source_tool="sqlmap",
            confidence="confirmed",
        ))
    return {"findings": findings,
            "observations": {"dbms": dbms_match.group(1).strip() if dbms_match else "",
                             "parameters": [p for p, _ in parameters]}}


_GOBUSTER_RE = re.compile(r"^(\S+)\s+\(Status:\s*(\d+)\)\s*(?:\[Size:\s*(\d+)\])?", re.MULTILINE)


def _parse_gobuster(stdout: str, ctx: dict[str, Any]) -> dict[str, Any]:
    root = (ctx.get("root") or "").rstrip("/")
    findings: list[dict[str, Any]] = []
    for path, status, size in _GOBUSTER_RE.findall(stdout):
        code = int(status)
        if code not in (200, 204, 301, 302, 401, 403):
            continue
        interesting = path.strip("/").lower() in {
            "admin", "administrator", "backup", "backups", "db", "database", "sql",
            "config", "config.php", "logs", "debug", "console", "api", "swagger",
            "graphql", "install", "setup", "test", "dev", "staging", "phpmyadmin",
            "server-status", "wp-admin", ".git", ".env",
        }
        severity = "high" if interesting and code in (200, 204) else (
            "medium" if code in (200, 204) else "low")
        findings.append(_finding(
            title=f"gobuster: {path} is reachable (HTTP {code})",
            severity=severity,
            category="Exposure",
            endpoint=f"{root}/{path.lstrip('/')}",
            description=("The path exists and answers without authentication being proven; "
                         "wordlist discovery only reports what the server returned."),
            evidence=[f"HTTP {code}" + (f", {size} bytes" if size else "")],
            remediation="Require authentication and remove development or backup paths from the web root.",
            source_tool="gobuster",
            confidence="confirmed",
        ))
    return {"findings": findings, "observations": {"count": len(findings)}}


_WPSCAN_TITLE_RE = re.compile(r"\[!\]\s*Title:\s*(.+)")
_WPSCAN_REF_RE = re.compile(r"Reference:\s*(\S+)")


def _parse_wpscan(stdout: str, ctx: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for match in _WPSCAN_TITLE_RE.finditer(stdout):
        title = match.group(1).strip()
        tail = stdout[match.end(): match.end() + 600]
        reference = _WPSCAN_REF_RE.search(tail)
        findings.append(_finding(
            title=f"wpscan: {title[:110]}",
            severity="medium",
            category="Known vulnerability",
            endpoint=ctx.get("url", ""),
            description="wpscan matched a known WordPress plugin, theme or version issue on this site.",
            evidence=[f"title: {title}",
                      f"reference: {reference.group(1)}" if reference else ""],
            remediation="Update the affected WordPress component, or remove it if it is unused.",
            source_tool="wpscan",
            confidence="potential",
        ))
    return {"findings": findings, "observations": {"count": len(findings)}}


def _parse_commix(stdout: str, ctx: dict[str, Any]) -> dict[str, Any]:
    if "is vulnerable" not in stdout.lower():
        return {"findings": [], "observations": {}}
    return {"findings": [_finding(
        title="commix: OS command injection confirmed",
        severity="critical",
        category="Injection",
        endpoint=ctx.get("commix_url") or ctx.get("url", ""),
        description=("commix reported the parameter as injectable, meaning the application passes "
                     "input to a shell. This is remote command execution as the web server user."),
        evidence=[line.strip() for line in stdout.splitlines()
                  if "vulnerable" in line.lower() or "payload" in line.lower()][:6],
        remediation="Avoid shell invocation; validate against an allowlist and pass arguments as arrays.",
        source_tool="commix",
    )], "observations": {}}


# ---------------------------------------------------------------------------
# Tool table
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Scanner:
    id: str
    binary: str
    purpose: str
    build: Callable[[dict[str, Any]], list[str]]
    parse: Callable[[str, dict[str, Any]], dict[str, Any]]
    timeout: int = 180
    lighter: Callable[[dict[str, Any]], list[str]] | None = None
    needs_wordlist: bool = False


def _nmap_cmd(ctx: dict[str, Any]) -> list[str]:
    return ["nmap", "-Pn", "-sV", "--version-light", "--open", "-T4",
            "--top-ports", "1000" if ctx.get("deep") else "200", ctx["host"]]


def _nmap_lighter(ctx: dict[str, Any]) -> list[str]:
    return ["nmap", "-Pn", "-T4", "--top-ports", "50", ctx["host"]]


def _whatweb_cmd(ctx: dict[str, Any]) -> list[str]:
    return ["whatweb", "--color=never", "-a", "3", ctx.get("url") or ctx["root"]]


def _nikto_cmd(ctx: dict[str, Any]) -> list[str]:
    return ["nikto", "-h", ctx.get("url") or ctx["root"], "-nointeractive",
            "-ask", "no", "-Tuning", "123b", "-maxtime", "120s" if ctx.get("deep") else "60s"]


def _nikto_lighter(ctx: dict[str, Any]) -> list[str]:
    return ["nikto", "-h", ctx.get("url") or ctx["root"], "-nointeractive",
            "-ask", "no", "-Tuning", "1", "-maxtime", "30s"]


def _nuclei_cmd(ctx: dict[str, Any]) -> list[str]:
    command = ["nuclei", "-u", ctx.get("url") or ctx["root"], "-silent", "-jsonl",
               "-nc", "-duc", "-timeout", "10", "-retries", "1",
               "-severity", "critical,high,medium,low"]
    if not ctx.get("deep"):
        command += ["-tags", "cve,exposure,misconfig,default-login,takeover"]
    return command


def _nuclei_lighter(ctx: dict[str, Any]) -> list[str]:
    return ["nuclei", "-u", ctx.get("url") or ctx["root"], "-silent", "-jsonl",
            "-nc", "-duc", "-timeout", "5", "-severity", "critical,high"]


def _sqlmap_cmd(ctx: dict[str, Any]) -> list[str]:
    return ["sqlmap", "-u", ctx["sqlmap_url"], "--batch", "--smart", "--level", "2",
            "--risk", "1", "--threads", "1", "--retries", "1", "--timeout", "10",
            "--flush-session", "--output-dir", tempfile.mkdtemp(prefix="kali_ai_sqlmap_")]


def _gobuster_cmd(ctx: dict[str, Any]) -> list[str]:
    command = ["gobuster", "dir", "-u", ctx.get("root") or ctx["url"],
               "-w", ctx["wordlist"], "-q", "--no-error", "-t", "10",
               "--timeout", "10s"]
    if str(ctx.get("root", "")).startswith("https://"):
        command.append("-k")
    return command


def _wpscan_cmd(ctx: dict[str, Any]) -> list[str]:
    return ["wpscan", "--url", ctx.get("url") or ctx["root"], "--no-banner",
            "--random-user-agent", "--disable-tls-checks", "--enumerate", "vp,vt",
            "--format", "cli-no-colour"]


def _wpscan_lighter(ctx: dict[str, Any]) -> list[str]:
    return ["wpscan", "--url", ctx.get("url") or ctx["root"], "--no-banner",
            "--random-user-agent", "--disable-tls-checks", "--format", "cli-no-colour"]


def _commix_cmd(ctx: dict[str, Any]) -> list[str]:
    return ["commix", "--url", ctx["commix_url"], "--batch", "--level", "1",
            "--timeout", "10"]


SCANNERS: dict[str, Scanner] = {
    "nmap": Scanner(
        id="nmap", binary="nmap",
        purpose="Service and version discovery on the open TCP ports",
        build=_nmap_cmd, parse=_parse_nmap, timeout=150, lighter=_nmap_lighter,
    ),
    "whatweb": Scanner(
        id="whatweb", binary="whatweb",
        purpose="Technology fingerprint (server, CMS, frameworks, versions)",
        build=_whatweb_cmd, parse=_parse_whatweb, timeout=60,
    ),
    "nikto": Scanner(
        id="nikto", binary="nikto",
        purpose="Web server misconfigurations, dangerous files, outdated software",
        build=_nikto_cmd, parse=_parse_nikto, timeout=180, lighter=_nikto_lighter,
    ),
    "nuclei": Scanner(
        id="nuclei", binary="nuclei",
        purpose="Template-based CVE, exposure and misconfiguration detection",
        build=_nuclei_cmd, parse=_parse_nuclei, timeout=300, lighter=_nuclei_lighter,
    ),
    "sqlmap": Scanner(
        id="sqlmap", binary="sqlmap",
        purpose="SQL injection confirmation on parameterised routes",
        build=_sqlmap_cmd, parse=_parse_sqlmap, timeout=180,
    ),
    "gobuster": Scanner(
        id="gobuster", binary="gobuster",
        purpose="Content discovery with a wordlist",
        build=_gobuster_cmd, parse=_parse_gobuster, timeout=150, needs_wordlist=True,
    ),
    "wpscan": Scanner(
        id="wpscan", binary="wpscan",
        purpose="WordPress core, plugin and theme vulnerabilities",
        build=_wpscan_cmd, parse=_parse_wpscan, timeout=300, lighter=_wpscan_lighter,
    ),
    "commix": Scanner(
        id="commix", binary="commix",
        purpose="OS command injection confirmation",
        build=_commix_cmd, parse=_parse_commix, timeout=150,
    ),
}

# Where Kali normally keeps a directory wordlist, in preference order.
WORDLISTS = (
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt",
)


def find_wordlist(resolver: Resolver | None = None) -> str:
    for path in WORDLISTS:
        if os.path.isfile(path):
            return path
    return ""


def installed_scanners(resolver: Resolver | None = None) -> dict[str, str]:
    """Map scanner id -> resolved binary path for every tool present on PATH."""
    resolve = resolver or shutil.which
    found: dict[str, str] = {}
    for scanner_id, scanner in SCANNERS.items():
        path = resolve(scanner.binary)
        if path:
            found[scanner_id] = path
    return found


# ---------------------------------------------------------------------------
# Tool selection
# ---------------------------------------------------------------------------

def plan_scanners(
    profile: dict[str, Any],
    deep: bool = False,
    resolver: Resolver | None = None,
    wordlist: str | None = None,
) -> list[str]:
    """Pick the scanners worth running for this target, in execution order.

    ``profile`` keys: ``http`` (bool), ``https`` (bool), ``endpoints`` (list of
    parameterised URLs), ``technologies`` (list of names), ``ip_only`` (bool).
    """
    resolve = resolver or shutil.which
    available = installed_scanners(resolve)
    technologies = {str(t).lower() for t in (profile.get("technologies") or [])}
    endpoints = [e for e in (profile.get("endpoints") or []) if "?" in str(e)]
    has_wordlist = bool(wordlist if wordlist is not None else _wordlist_available())

    plan: list[str] = []
    if "nmap" in available:
        plan.append("nmap")

    if profile.get("http"):
        for tool in ("whatweb", "nikto", "nuclei"):
            if tool in available:
                plan.append(tool)
        if "sqlmap" in available and (deep or endpoints):
            plan.append("sqlmap")
        if "wpscan" in available and any("wordpress" in tech or "wp" == tech
                                         for tech in technologies):
            plan.append("wpscan")
        if deep and "gobuster" in available and has_wordlist:
            plan.append("gobuster")
        if deep and "commix" in available and any("=" in e for e in endpoints):
            plan.append("commix")
    return plan


def _wordlist_available() -> bool:
    return bool(find_wordlist())


def build_context(
    host: str,
    url: str,
    root: str,
    technologies: list[str] | None = None,
    endpoints: list[str] | None = None,
    deep: bool = False,
    wordlist: str = "",
) -> dict[str, Any]:
    """Prepare the per-target values the command builders and parsers need."""
    endpoints = [str(e) for e in (endpoints or [])]
    parameterised = [e for e in endpoints if "?" in e]
    context: dict[str, Any] = {
        "host": host,
        "url": url,
        "root": root,
        "https": str(url).startswith("https://"),
        "deep": deep,
        "technologies": technologies or [],
        "endpoints": endpoints,
        "wordlist": wordlist or find_wordlist(),
    }
    if parameterised:
        context["sqlmap_url"] = parameterised[0]
        context["commix_url"] = parameterised[-1]
    return context


# ---------------------------------------------------------------------------
# Execution of a planned scan set
# ---------------------------------------------------------------------------

async def run_scanner(
    scanner_id: str,
    context: dict[str, Any],
    resolver: Resolver | None = None,
    exec_fn: ExecFn | None = None,
) -> dict[str, Any]:
    """Run one scanner and parse its output. Never raises."""
    scanner = SCANNERS.get(scanner_id)
    if scanner is None:
        return {"id": scanner_id, "status": "unknown", "findings": [],
                "observations": {}, "error": f"no scanner named {scanner_id!r}"}

    resolve = resolver or shutil.which
    execute = exec_fn or _default_exec

    if not resolve(scanner.binary):
        return {"id": scanner_id, "status": "missing", "findings": [], "observations": {},
                "command": [], "duration": 0.0,
                "error": f"{scanner.binary} is not installed on PATH"}

    try:
        command = scanner.build(context)
    except KeyError as exc:
        return {"id": scanner_id, "status": "skipped", "findings": [], "observations": {},
                "command": [], "duration": 0.0,
                "error": f"not applicable to this target (missing {exc})"}

    started = time.monotonic()
    exit_code, stdout, stderr = await execute(command, scanner.timeout)
    duration = round(time.monotonic() - started, 2)

    status = "done"
    if exit_code == -1 and not stdout.strip():
        status = "failed"
    if exit_code == -9 and scanner.lighter is not None:
        # Same recovery idea as HexStrike: a slow tool gets one cheaper retry
        # instead of losing the whole stage.
        retry_started = time.monotonic()
        exit_code, stdout, stderr = await execute(scanner.lighter(context), max(scanner.timeout // 3, 30))
        duration = round(time.monotonic() - retry_started + duration, 2)
        status = "done (retried with lighter flags)" if exit_code != -9 else "timeout"

    if exit_code == -9:
        status = "timeout"

    parsed = {"findings": [], "observations": {}}
    if stdout.strip():
        try:
            parsed = scanner.parse(stdout, context)
        except Exception as exc:  # a parser bug must not kill the scan
            parsed = {"findings": [], "observations": {},
                      "error": f"parse error: {type(exc).__name__}: {exc}"}

    return {
        "id": scanner_id,
        "status": status,
        "exit_code": exit_code,
        "command": command,
        "duration": duration,
        "findings": parsed.get("findings", []),
        "observations": parsed.get("observations", {}),
        "error": (parsed.get("error") or ("" if exit_code in (0, 1) else stderr.strip()[:300])),
        "stdout_tail": stdout.strip()[-600:],
    }


async def run_scan_plan(
    scanner_ids: list[str],
    context: dict[str, Any],
    resolver: Resolver | None = None,
    exec_fn: ExecFn | None = None,
    concurrency: int = 3,
) -> dict[str, Any]:
    """Run every selected scanner concurrently and merge the findings."""
    if not scanner_ids:
        return {"runs": [], "findings": [], "observations": {}, "status": "skipped"}

    sem = asyncio.Semaphore(max(concurrency, 1))

    async def _one(scanner_id: str) -> dict[str, Any]:
        async with sem:
            return await run_scanner(scanner_id, context, resolver=resolver, exec_fn=exec_fn)

    runs = await asyncio.gather(*[_one(scanner_id) for scanner_id in scanner_ids])

    findings: list[dict[str, Any]] = []
    observations: dict[str, Any] = {}
    for run in runs:
        findings.extend(run.get("findings", []))
        for key, value in (run.get("observations") or {}).items():
            if value:
                observations[run["id"] if key in ("count", "dbms", "parameters") else key] = value
    return {"runs": runs, "findings": findings, "observations": observations, "status": "done"}


def summarise_plan(scanner_ids: list[str], resolver: Resolver | None = None) -> str:
    """One-line description of what will run, or why nothing can."""
    if scanner_ids:
        return ", ".join(scanner_ids)
    resolve = resolver or shutil.which
    missing = [scanner.binary for scanner in SCANNERS.values() if not resolve(scanner.binary)]
    return ("no external scanners installed (missing: " + ", ".join(missing) +
            "). Install them with: sudo apt install nmap nikto whatweb sqlmap gobuster wpscan "
            "&& sudo apt install nuclei")
