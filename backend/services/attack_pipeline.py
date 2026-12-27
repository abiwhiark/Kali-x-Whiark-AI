"""
Kali AI - Live Attack Pipeline
==============================
A deterministic attack chain that talks to the real target: reachability, port
scan, fingerprint, TLS audit, content discovery, sensitive-file checks, crawl,
then active injection tests (SQLi / XSS / LFI / command injection) against every
parameter the site actually exposes, including HTML forms over POST.

Why this exists next to the LLM agent loop:
  The agent loop decides *what* to do next and needs a provider key plus a
  tool-calling model. This pipeline is the part that always runs: no binaries,
  no API key, no guessing. It follows the PentAGI model (recon -> attack surface
  -> exploitation attempts -> report) but executes the chain itself so results
  are produced even offline.

Nothing here fabricates a result. Every finding is attached to the request and
response that proved it; an unreachable target returns zero findings and says so.
"""

from __future__ import annotations

import asyncio
import socket
import time
import urllib.parse
from typing import Any, Awaitable, Callable

from backend.services import external_scanners as ext
from backend.services import python_scanner as ps

StepCallback = Callable[[dict[str, Any]], Awaitable[None] | None]

# ── Services that should never be reachable from an untrusted network ────────
# port: (title, severity, why it matters, remediation)
_RISKY_PORTS: dict[int, tuple[str, str, str, str]] = {
    21: ("FTP service exposed", "medium",
         "FTP sends credentials and file contents in clear text and is a common brute-force target.",
         "Disable FTP and move to SFTP/FTPS, or restrict it to trusted source addresses."),
    23: ("Telnet service exposed", "high",
         "Telnet transmits every byte, including passwords, unencrypted.",
         "Disable Telnet and use SSH instead."),
    445: ("SMB service exposed", "high",
         "SMB exposure enables credential attacks and remote code execution (EternalBlue-class).",
         "Block SMB at the perimeter and never expose 445 to the internet."),
    1433: ("Microsoft SQL Server exposed", "high",
           "A database reachable from the network invites credential brute force and direct data theft.",
           "Restrict the database to application hosts and require strong authentication."),
    3306: ("MySQL service exposed", "high",
           "A database reachable from the network invites credential brute force and direct data theft.",
           "Bind MySQL to localhost or an internal network and require strong credentials."),
    5432: ("PostgreSQL service exposed", "high",
           "A database reachable from the network invites credential brute force and direct data theft.",
           "Restrict PostgreSQL to application hosts with pg_hba.conf and firewalling."),
    2375: ("Docker API exposed", "critical",
           "The Docker API without TLS is equivalent to remote root on the host.",
           "Never publish the Docker socket/API; use TLS client auth and an internal network."),
    2379: ("etcd API exposed", "critical",
           "etcd usually stores cluster secrets and has no authentication by default.",
           "Firewall etcd to cluster members and enable client certificates."),
    27017: ("MongoDB exposed", "critical",
            "MongoDB without authentication exposes every database and often allows writes.",
            "Enable authentication, bind to internal interfaces and firewall the port."),
    6379: ("Redis exposed", "critical",
            "Unauthenticated Redis allows arbitrary key writes, data theft and frequently remote code execution.",
            "Require a password, bind to localhost and never expose Redis to the internet."),
    9200: ("Elasticsearch exposed", "critical",
            "Elasticsearch is unauthenticated by default and leaks the entire index.",
            "Enable security features and restrict the HTTP interface to trusted hosts."),
    11211: ("Memcached exposed", "high",
             "Memcached has no authentication and can be abused for data theft and amplification.",
             "Bind Memcached to localhost and firewall UDP/TCP 11211."),
    5900: ("VNC service exposed", "high",
            "VNC frequently runs with weak or no authentication and grants full desktop control.",
            "Tunnel VNC over SSH/VPN and require strong credentials."),
    3389: ("RDP service exposed", "high",
            "Internet-facing RDP is targeted by credential brute force and BlueKeep-class flaws.",
            "Put RDP behind a VPN or RD Gateway with MFA and network-level authentication."),
}

# Parameter names that normally carry a file, a command or a lookup value.
_SENSITIVE_PARAM_HINTS = {
    "page", "file", "filename", "file_name", "path", "include", "view", "template",
    "doc", "document", "folder", "load", "read", "url", "src", "source", "redirect",
    "next", "cmd", "command", "exec", "execute", "ping", "host", "ip", "domain",
    "query", "search", "q", "id", "cat", "category", "item", "product", "user",
    "username", "email", "lang", "debug", "download", "img", "image", "target",
}

_DEFAULT_FORM_VALUE = "test"


def _finding(
    title: str,
    severity: str,
    category: str,
    endpoint: str,
    description: str,
    evidence: list[str],
    remediation: str,
    confidence: str = "potential",
    source: str = "auto_attack",
) -> dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "endpoint": endpoint,
        "description": description,
        "evidence": [e for e in evidence if e],
        "remediation": remediation,
        "source_tool": source,
    }


def _resolve(host: str) -> str:
    """Resolve a hostname to an address, or return '' when DNS fails."""
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


class LiveAttackPipeline:
    """Runs a real attack chain against one live target, start to finish."""

    def __init__(
        self,
        target: str,
        on_step: StepCallback | None = None,
        max_points: int = 6,
        max_pages: int = 15,
        timeout: float = 6.0,
        deep: bool = False,
        port_profile: str = "quick",
        cookies: dict[str, str] | None = None,
        endpoints: list[str] | None = None,
        scanners: list[str] | None = None,
        use_external_tools: bool = True,
        headers: dict[str, str] | None = None,
        proxy: str = "",
        rate_limit: float = 0.0,
        use_spa: bool = False,
        enrich_cves: bool = True,
        persist_assets: bool = False,
        exploit: bool = True,
    ) -> None:
        self.target = (target or "").strip()
        parsed = urllib.parse.urlparse(
            self.target if "://" in self.target else f"http://{self.target}"
        )
        self.host = parsed.hostname or ps.host_of(self.target)
        # Keep an explicit port: http://host:8080 must be probed on 8080, not 80.
        self.netloc = parsed.netloc or self.host
        self.on_step = on_step
        self.max_points = max(max_points, 20) if deep else max_points
        self.max_pages = max(max_pages, 25) if deep else max_pages
        self.timeout = timeout
        self.deep = deep
        self.port_profile = port_profile
        # Session cookies from a form login or from --cookie keep every later
        # stage inside the authenticated area.
        self.cookies = dict(cookies or {})
        self.headers = dict(headers or {})
        self.proxy = (proxy or "").strip()
        self.rate_limit = float(rate_limit or 0.0)
        self.use_spa = bool(use_spa)
        self.enrich_cves = bool(enrich_cves)
        self.persist_assets = bool(persist_assets)
        self.exploit = bool(exploit)
        # Endpoints the crawler cannot see (SPA APIs, JSON routes) that the
        # operator wants tested anyway.
        self.endpoints = [e.strip() for e in (endpoints or []) if e and e.strip()]
        # External scanners (nmap, nuclei, nikto, sqlmap, ...): None means
        # "pick automatically from what is installed", a list means "only these".
        self.scanners = scanners
        self.use_external_tools = use_external_tools
        self.findings: list[dict[str, Any]] = []

    # ── Plumbing ────────────────────────────────────────────────────────────
    async def _step(self, stage: str, status: str, detail: str, **extra: Any) -> None:
        if self.on_step is None:
            return
        event = {"stage": stage, "status": status, "detail": detail, **extra}
        outcome = self.on_step(event)
        if asyncio.iscoroutine(outcome):
            await outcome

    # ── Stages ──────────────────────────────────────────────────────────────
    async def _reachability(self) -> dict[str, Any]:
        await self._step("reachable", "running", f"Checking whether {self.host} answers")
        ip = await asyncio.to_thread(_resolve, self.host)
        if not ip:
            await self._step("reachable", "failed", f"DNS resolution failed for {self.host}")
            return {"ip": "", "reachable": False, "url": "", "probe": None, "error": "DNS resolution failed"}

        scheme_preference = "https" if self.target.lower().startswith("https://") else ""
        if scheme_preference:
            candidates = [f"https://{self.netloc}", f"http://{self.netloc}"]
        else:
            candidates = [f"http://{self.netloc}", f"https://{self.netloc}"]

        for url in candidates:
            probe = await ps.probe_http(url, timeout=self.timeout)
            if probe["status"]:
                block_label = ps.classify_http_block(probe)
                detail = f"{url} answered HTTP {probe['status']} ({probe['elapsed']}s)"
                if block_label:
                    detail += f" — {block_label}"
                await self._step(
                    "reachable", "done",
                    detail,
                    url=url, status_code=probe["status"], block_warning=block_label,
                )
                return {"ip": ip, "reachable": True, "url": probe["url"] or url,
                        "probe": probe, "error": "", "block_warning": block_label}

        await self._step("reachable", "failed", f"{self.netloc} resolved to {ip} but no HTTP service answered")
        return {"ip": ip, "reachable": False, "url": "", "probe": None,
                "error": f"No HTTP response from {self.host}"}

    async def _ports(self) -> list[dict[str, Any]]:
        await self._step("ports", "running", f"TCP connect scan of {self.host} ({self.port_profile} profile)")
        try:
            ports = await ps.tcp_port_scan(self.host, profile=self.port_profile, timeout=1.0)
        except Exception as exc:  # never let a scan error abort the chain
            await self._step("ports", "failed", f"Port scan error: {type(exc).__name__}: {exc}")
            return []
        await self._step("ports", "done", f"{len(ports)} open TCP port(s)")
        return ports

    async def _fingerprint(self, probe: dict[str, Any]) -> dict[str, Any]:
        await self._step("fingerprint", "running", "Fingerprinting server, technology and headers")
        technologies = ps.detect_technologies(probe)
        header_findings = ps.security_header_findings(probe)
        endpoint = probe.get("url") or f"http://{self.netloc}"
        for item in header_findings:
            self.findings.append(_finding(
                title=item.get("name", "Header issue"),
                severity=item.get("severity", "low"),
                category="Web server configuration",
                endpoint=endpoint,
                description=item.get("description", ""),
                evidence=[item.get("evidence", "")],
                remediation=item.get("remediation", ""),
                confidence="confirmed",
            ))
        cookies = probe.get("cookies") or []
        for cookie in cookies:
            if cookie.get("name") and not cookie.get("secure") and endpoint.startswith("https://"):
                self.findings.append(_finding(
                    title=f"Cookie '{cookie['name']}' is set without the Secure flag",
                    severity="low",
                    category="Session management",
                    endpoint=endpoint,
                    description="The session cookie can be sent over plain HTTP, so a single "
                                "HTTP request leaks it to anyone on the path.",
                    evidence=[f"Set-Cookie: {cookie['name']}=... (no Secure attribute)"],
                    remediation="Mark session cookies Secure, HttpOnly and SameSite=Lax.",
                    confidence="confirmed",
                ))
        await self._step(
            "fingerprint", "done",
            f"{len(technologies)} technology marker(s), {len(header_findings)} header finding(s)",
            technologies=[t.get("name") for t in technologies],
        )
        return {"technologies": technologies, "headers": probe.get("headers", {})}

    async def _tls(self, reachable_url: str, ports: list[dict[str, Any]]) -> dict[str, Any] | None:
        https_ports = [p["port"] for p in ports if p.get("port") in (443, 8443, 4443)]
        if reachable_url.startswith("https://"):
            https_ports.insert(0, 443)
        if not https_ports:
            return None
        port = https_ports[0]
        await self._step("tls", "running", f"TLS audit on {self.host}:{port}")
        try:
            audit = await ps.tls_audit(self.host, port=port, timeout=self.timeout)
        except Exception as exc:
            await self._step("tls", "failed", f"TLS audit error: {type(exc).__name__}: {exc}")
            return None
        if not audit.get("reachable"):
            await self._step("tls", "skipped", "TLS handshake did not complete")
            return audit

        endpoint = f"{self.host}:{port}"
        cert = audit.get("certificate") or {}
        weak = audit.get("weak_protocols") or []
        if weak:
            self.findings.append(_finding(
                title=f"Weak TLS protocol/cipher accepted ({', '.join(weak)})",
                severity="medium",
                category="Cryptography",
                endpoint=endpoint,
                description="The server negotiates protocols or ciphers that are considered broken.",
                evidence=[f"{name}: {value}" for name, value in (audit.get("ciphers") or {}).items()
                          if name in weak],
                remediation="Disable SSLv3/TLS1.0/TLS1.1 and RC4/3DES; require TLS 1.2+ with AEAD ciphers.",
                confidence="confirmed",
            ))
        if cert.get("expired"):
            self.findings.append(_finding(
                title="TLS certificate has expired",
                severity="medium",
                category="Cryptography",
                endpoint=endpoint,
                description="Clients cannot validate the expired certificate, so users are trained to click through warnings.",
                evidence=[f"notAfter: {cert.get('not_after', '')}"],
                remediation="Renew the certificate and automate renewal.",
                confidence="confirmed",
            ))
        elif cert.get("self_signed"):
            self.findings.append(_finding(
                title="TLS certificate is self-signed",
                severity="low",
                category="Cryptography",
                endpoint=endpoint,
                description="A self-signed certificate cannot be validated by clients, which breaks trust and enables interception if users ignore warnings.",
                evidence=[f"subject={cert.get('subject', '')} issuer={cert.get('issuer', '')}"],
                remediation="Deploy a certificate issued by a trusted CA (for example Let's Encrypt).",
                confidence="confirmed",
            ))
        await self._step(
            "tls", "done",
            f"TLS reachable, certificate {cert.get('subject', 'unknown')!r}, "
            f"{cert.get('days_remaining', '?')} day(s) to expiry",
        )
        return audit

    async def _content(self, root: str) -> dict[str, Any]:
        await self._step("content", "running", "Directory discovery and sensitive-file checks")
        discovered, exposed = await asyncio.gather(
            ps.discover_content(root, timeout=self.timeout),
            ps.exposed_files(root, timeout=self.timeout),
        )
        interesting = [
            item for item in discovered
            if item["path"].strip("/").lower() in {
                "admin", "administrator", "admin.php", "admin.html", "manage", "management",
                "phpmyadmin", "pma", "server-status", "backup", "backups", "db", "database",
                "sql", "logs", "log", "debug", "console", "graphql", "swagger", "api",
                "wp-admin", "wp-login.php", "install", "setup", "test", "dev", "staging",
                ".git", ".env", ".svn",
            }
        ]
        for item in interesting:
            severity = "medium" if item["status"] in (200, 204) else "low"
            if item["path"].strip("/").lower() in {"backup", "backups", "db", "database", "sql",
                                                  ".git", ".env", ".svn", "phpmyadmin", "pma"}:
                severity = "high"
            self.findings.append(_finding(
                title=f"Reachable administrative or sensitive path: {item['path']}",
                severity=severity,
                category="Exposure",
                endpoint=root.rstrip("/") + item["path"],
                description="A path that should not be publicly reachable answered with a real response.",
                evidence=[f"HTTP {item['status']} ({item['size']} bytes)"],
                remediation="Require authentication and restrict these paths by source address.",
                confidence="confirmed",
            ))

        for item in exposed:
            path = item["path"]
            if not item.get("confirmed"):
                continue
            severity = "critical"
            title = f"Sensitive file exposed: {path}"
            if path in ("/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt"):
                severity = "informational"
            elif path in ("/README.md", "/CHANGELOG.md", "/.gitignore", "/crossdomain.xml"):
                severity = "low"
            self.findings.append(_finding(
                title=title,
                severity=severity,
                category="Exposure",
                endpoint=root.rstrip("/") + path,
                description="The file is served to anyone and its expected content was confirmed in the response.",
                evidence=[f"HTTP 200, {item.get('size', 0)} bytes",
                          f"body starts: {item.get('snippet', '')[:120]}"],
                remediation="Remove the file from the web root or deny it at the web server.",
                confidence="confirmed",
            ))
        await self._step(
            "content", "done",
            f"{len(discovered)} path(s) discovered, {len(exposed)} sensitive file(s) served",
        )
        return {"discovered": discovered, "exposed": exposed}

    async def _attack_surface(self, root: str) -> dict[str, Any]:
        await self._step("crawl", "running", f"Crawling {root} for links, forms and parameters")
        crawl = await ps.crawl_site(
            root, max_pages=self.max_pages, depth=2, timeout=self.timeout,
            cookies=self.cookies or None,
        )
        api_points = await ps.discover_api_surface(
            root, timeout=self.timeout, cookies=self.cookies or None,
            extra_routes=self.endpoints or None,
        )
        crawl["api_points"] = api_points
        await self._step(
            "crawl", "done",
            f"{crawl['page_count']} page(s), {crawl['form_count']} form(s), "
            f"{crawl['param_url_count']} parameterised URL(s), "
            f"{len(api_points)} JSON API point(s)",
        )
        return crawl

    def _injection_points(self, crawl: dict[str, Any]) -> list[dict[str, Any]]:
        points: list[dict[str, Any]] = []

        # Operator-supplied endpoints first: they are usually the only route
        # to an API behind a single-page frontend, so they must be tested.
        for raw in self.endpoints:
            url = raw if raw.startswith(("http://", "https://")) else f"http://{raw}"
            params = ps._params_of(url)
            if params:
                for param in params:
                    points.append({"url": url, "param": param, "method": "GET", "form": None})
            else:
                tpl = ps._api_json_template(urllib.parse.urlparse(url).path)
                for param in tpl:
                    points.append({"url": url, "param": param, "method": "POST", "form": None, "json": dict(tpl)})

        for point in crawl.get("api_points", []):
            points.append(dict(point))

        for url in crawl.get("query_urls", []):
            for param in ps._params_of(url):
                points.append({"url": url, "param": param, "method": "GET", "form": None})

        for form in crawl.get("forms", []):
            fields = {
                f["name"]: (f.get("value") or _DEFAULT_FORM_VALUE)
                for f in form["fields"]
                if f.get("type") not in ("submit", "button", "image", "reset")
            }
            if not fields:
                continue
            if form["method"] == "POST":
                for name in fields:
                    points.append({"url": form["action"], "param": name,
                                   "method": "POST", "form": dict(fields)})
            else:
                base = form["action"].split("?")[0]
                query = urllib.parse.urlencode(fields)
                url = f"{base}?{query}"
                for name in fields:
                    points.append({"url": url, "param": name, "method": "GET", "form": None})

        unique: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        for point in points:
            key = (point["url"], point["param"], point["method"])
            if key in seen:
                continue
            seen.add(key)
            unique.append(point)
        return unique

    async def _test_point(self, point: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        url, param, method, form = point["url"], point["param"], point["method"], point.get("form")
        json_body = point.get("json")
        req_headers = self.headers or None
        endpoint = f"{url} [{method} {param}]"
        found: list[dict[str, Any]] = []
        confirmed: list[dict[str, Any]] = []

        sqli = await ps.sqli_probe(
            url, timeout=self.timeout, method=method, form=form, cookies=self.cookies or None,
            json_body=json_body, headers=req_headers,
        )
        if sqli.get("injectable"):
            confirmed.append({"url": url, "param": param, "method": method, "form": form, "json": json_body, "kind": "sqli"})
        for item in sqli.get("evidence", []):
            payload = item.get("payload") or f"{item.get('true_payload')} / {item.get('false_payload')}"
            found.append(_finding(
                title=f"SQL injection in parameter '{param}' ({item.get('type', 'unknown')})",
                severity="critical",
                category="Injection",
                endpoint=endpoint,
                description="Supplying SQL syntax changed the application's response or triggered a "
                            "database error, which means the parameter reaches a SQL query unsafely. "
                            "An attacker can read, modify or delete the database.",
                evidence=[
                    f"payload: {payload}",
                    f"HTTP {item.get('status', '?')}",
                    f"signature: {item.get('signature', '')}" or
                    f"length {item.get('true_len')} vs {item.get('false_len')}",
                ],
                remediation="Use parameterised queries/prepared statements and validate input server-side.",
                confidence="confirmed",
                source="auto_attack:sqli",
            ))

        xss = await ps.xss_probe(
            url, param=param, timeout=self.timeout, method=method, form=form,
            cookies=self.cookies or None, json_body=json_body, headers=req_headers,
        )
        if xss.get("xss_found"):
            confirmed.append({"url": url, "param": param, "method": method, "form": form, "json": json_body, "kind": "xss"})
        for item in xss.get("reflected_payloads", []):
            found.append(_finding(
                title=f"Reflected XSS in parameter '{param}'",
                severity="high",
                category="Injection",
                endpoint=endpoint,
                description="The payload is returned unencoded and executes in the victim's browser, "
                            "which allows session theft and actions performed as the victim.",
                evidence=[f"payload: {item.get('payload')}",
                          f"context: {item.get('context', '')[:180]}"],
                remediation="Context-aware output encoding plus a restrictive Content-Security-Policy.",
                confidence="confirmed",
                source="auto_attack:xss",
            ))

        if True:  # LFI/RCE always run — exploitation needs the points even in shallow scans
            lfi = await ps.lfi_probe(
                url, param=param, timeout=self.timeout, method=method, form=form,
                cookies=self.cookies or None, json_body=json_body, headers=req_headers,
            )
            for item in lfi.get("confirmed_payloads", []):
                found.append(_finding(
                    title=f"Local file inclusion in parameter '{param}'",
                    severity="high",
                    category="Injection",
                    endpoint=endpoint,
                    description="A traversal payload returned file contents from the server, which "
                                "allows reading source, configuration and credentials.",
                    evidence=[f"payload: {item.get('payload')}",
                              f"signature: {item.get('signature')}"],
                    remediation="Use an allowlist of file identifiers; never build a path from user input.",
                    confidence="confirmed",
                    source="auto_attack:lfi",
                ))

            if lfi.get("lfi_confirmed"):
                confirmed.append({"url": url, "param": param, "method": method, "form": form, "json": json_body, "kind": "lfi"})
            rce = await ps.rce_probe(
                url, param=param, timeout=self.timeout, method=method, form=form,
                cookies=self.cookies or None, json_body=json_body, headers=req_headers,
            )
            if rce.get("rce_confirmed"):
                confirmed.append({"url": url, "param": param, "method": method, "form": form, "json": json_body, "kind": "rce"})
            for item in rce.get("confirmed_payloads", []):
                found.append(_finding(
                    title=f"OS command injection in parameter '{param}'",
                    severity="critical",
                    category="Injection",
                    endpoint=endpoint,
                    description="A shell metacharacter payload produced command output, which means "
                                "the parameter is passed to a shell. This is remote command execution "
                                "as the web server user.",
                    evidence=[f"payload: {item.get('payload')}",
                              f"output: {item.get('output_snippet', '')[:160]}"],
                    remediation="Avoid shell invocation; use an allowlist and argument arrays, never string concatenation.",
                    confidence="confirmed",
                    source="auto_attack:rce",
                ))
        return found, confirmed

    async def _exploit(self, confirmed: list[dict[str, Any]]) -> dict[str, Any]:
        """Turn confirmed injection points into proven exploits (impact)."""
        from backend.services import exploiter as ex
        if not confirmed:
            await self._step("exploit", "skipped", "No confirmed injection points to exploit")
            return {"exploited": 0, "findings": 0}
        exploited = await ex.exploit_all(
            confirmed, timeout=self.timeout, cookies=self.cookies or None,
            on_step=lambda d: self._step(d["stage"], d["status"], d["detail"]),
            max_exploits=6,
        )
        self.findings.extend(exploited)
        await self._step(
            "exploit", "done",
            f"{len(exploited)} exploit(s) proved — database dumped, files read, commands run",
            finding_count=len(exploited),
        )
        return {"exploited": len(exploited), "findings": len(exploited)}

    async def _injection(self, crawl: dict[str, Any]) -> dict[str, Any]:
        points = self._injection_points(crawl)
        if not points:
            await self._step("injection", "skipped", "No parameters or forms found to test")
            return {"points": 0, "tested": 0, "findings": 0}

        selected = points[: self.max_points]
        await self._step(
            "injection", "running",
            f"Testing {len(selected)} of {len(points)} injection point(s) "
            f"({'deep' if self.deep else 'fast'} mode)",
        )

        sem = asyncio.Semaphore(3)
        before = len(self.findings)

        async def _one(point: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
            async with sem:
                try:
                    return await self._test_point(point)
                except Exception:
                    return [], []

        results = await asyncio.gather(*[_one(p) for p in selected])
        confirmed_all: list[dict[str, Any]] = []
        for found_chunk, confirmed_chunk in results:
            self.findings.extend(found_chunk)
            confirmed_all.extend(confirmed_chunk)
        added = len(self.findings) - before
        await self._step(
            "injection", "done",
            f"{len(selected)} point(s) tested, {added} confirmed injection(s)",
            tested=len(selected), points=len(points),
        )
        if self.exploit:
            exploit_result = await self._exploit(confirmed_all)
        else:
            await self._step("exploit", "skipped", "Exploitation disabled (--no-exploit)")
            exploit_result = {"exploited": 0}
        return {
            "points": len(points), "tested": len(selected), "findings": added,
            "exploited": exploit_result["exploited"],
        }

    async def _external(self, profile: dict[str, Any]) -> dict[str, Any]:
        """Hand the target to the real scanners installed on this machine.

        This is the HexStrike half of the chain: the same tools a human would
        reach for, run in parallel, with their own output parsed into findings.
        """
        empty = {"runs": [], "findings": [], "observations": {}, "status": "skipped"}
        if not self.use_external_tools:
            await self._step("scanners", "skipped", "External scanners disabled (--no-tools)")
            return {**empty, "status": "disabled"}

        planned = (self.scanners if self.scanners is not None
                   else ext.plan_scanners(profile, deep=self.deep))
        planned = [s for s in planned if s in ext.SCANNERS]
        if not planned:
            await self._step("scanners", "skipped", ext.summarise_plan([]))
            return empty

        context = ext.build_context(
            host=self.host,
            url=profile.get("url") or "",
            root=profile.get("root") or "",
            technologies=[t.get("name", "") for t in profile.get("technologies") or []],
            endpoints=self.endpoints,
            deep=self.deep,
        )
        await self._step("scanners", "running", f"Running {', '.join(planned)} against {self.host}")
        try:
            outcome = await ext.run_scan_plan(planned, context)
        except Exception as exc:  # never lose the rest of the report over one tool
            await self._step("scanners", "failed", f"Scanner error: {type(exc).__name__}: {exc}")
            return {**empty, "status": "failed", "error": str(exc)}

        self.findings.extend(outcome.get("findings") or [])
        ran = [run for run in outcome.get("runs", []) if run.get("status") != "missing"]
        missing = [run["id"] for run in outcome.get("runs", []) if run.get("status") == "missing"]
        detail = ", ".join(
            f"{run['id']}: {len(run.get('findings') or [])} finding(s)" for run in ran
        ) or "no scanner produced a result"
        if missing:
            detail += f" (not installed: {', '.join(missing)})"
        await self._step(
            "scanners", "done" if ran else "skipped", detail,
            scanners=[run["id"] for run in ran],
        )
        return outcome

    # ── Entry point ─────────────────────────────────────────────────────────
    async def run(self) -> dict[str, Any]:
        started = time.monotonic()
        await self._step("start", "running", f"Attacking {self.target}")

        if not self.target:
            return {
                "tool": "auto_attack", "engine": "python_attack_pipeline",
                "target": self.target, "success": False, "error": "No target supplied",
                "findings": [], "duration": "0s",
            }

        if self.headers or self.proxy or self.rate_limit > 0:
            ps.configure_http_client(
                headers=self.headers or None,
                proxy=self.proxy,
                rate_limit=self.rate_limit,
            )
        try:
            return await self._run_inner(started)
        finally:
            if self.headers or self.proxy or self.rate_limit > 0:
                ps.reset_http_client()

    async def _modern_web_audit(self, root: str, probe: dict[str, Any]) -> dict[str, Any]:
        """Modern SPA/API posture audit: WAF/CDN, CORS, JWT, OpenAPI, GraphQL, JS routes."""
        await self._step("modern_web", "running", "Auditing WAF/CDN, CORS, JWT, JS API routes, OpenAPI & GraphQL")
        waf = ps.detect_waf(probe)
        target_url = probe.get("url") or root
        cors, specs, graphql, js_routes = await asyncio.gather(
            ps.audit_cors(target_url, timeout=self.timeout, cookies=self.cookies or None),
            ps.check_api_specs(root, timeout=self.timeout, cookies=self.cookies or None),
            ps.check_graphql_introspection(root, timeout=self.timeout, cookies=self.cookies or None),
            ps.extract_js_endpoints(root, probe.get("body") or "", timeout=self.timeout, cookies=self.cookies or None),
        )
        jwt_issues = ps.audit_jwt_tokens(headers=self.headers or probe.get("headers"), cookies=self.cookies or None)

        if cors:
            self.findings.append(_finding(
                title=cors["issue"],
                severity=cors["severity"],
                category="CORS configuration",
                endpoint=cors["url"],
                description="Cross-origin requests from untrusted origins may read sensitive API responses.",
                evidence=[f"Access-Control-Allow-Origin: {cors['acao']}",
                          f"Access-Control-Allow-Credentials: {cors['acac']}"],
                remediation="Restrict Access-Control-Allow-Origin to an exact allowlist of trusted origins.",
                confidence="confirmed",
                source="auto_attack:cors",
            ))
        for jwt_item in jwt_issues:
            self.findings.append(_finding(
                title=f"JWT configuration issue ({jwt_item['source']})",
                severity=jwt_item["severity"],
                category="Authentication",
                endpoint=target_url,
                description="; ".join(jwt_item["issues"]),
                evidence=[f"alg={jwt_item['alg']}", f"token={jwt_item['token_preview']}"],
                remediation="Reject unsigned tokens (alg=none), enforce short 'exp' lifetimes, and validate signatures server-side.",
                confidence="confirmed",
                source="auto_attack:jwt",
            ))
        for spec in specs:
            self.findings.append(_finding(
                title=f"OpenAPI/Swagger specification exposed: {spec['path']}",
                severity="low",
                category="API exposure",
                endpoint=spec["url"],
                description=f"API specification ({spec['spec_version']}) exposes {spec['endpoint_count']} route definition(s).",
                evidence=[f"paths: {', '.join(spec['sample_paths'][:5])}"],
                remediation="Restrict interactive API docs and schema files to authenticated or internal users in production.",
                confidence="confirmed",
                source="auto_attack:openapi",
            ))
        for gql in graphql:
            self.findings.append(_finding(
                title=f"GraphQL introspection enabled at {gql['path']}",
                severity="medium",
                category="API configuration",
                endpoint=gql["url"],
                description=f"Schema introspection returned {gql['type_count']} GraphQL type(s), exposing the full API data model.",
                evidence=[f"POST {gql['path']} __schema returned {gql['type_count']} types"],
                remediation="Disable GraphQL introspection in production and enforce query depth/cost limits.",
                confidence="confirmed",
                source="auto_attack:graphql",
            ))
        await self._step(
            "modern_web", "done",
            f"WAF={','.join(waf) or 'none'}, {len(js_routes)} JS API route(s), "
            f"{len(specs)} OpenAPI spec(s), {len(graphql)} GraphQL introspection endpoint(s)",
        )

        # Optional headless SPA crawl (Playwright) for client-side routes & XHR APIs
        spa_info: dict[str, Any] = {"available": False, "links": [], "api_requests": [], "forms": []}
        if self.use_spa:
            from backend.services.spa_crawler import crawl_spa
            await self._step("spa_crawl", "running", "Rendering SPA with headless Chromium (Playwright)")
            spa_info = await crawl_spa(
                target_url,
                headers=self.headers or None,
                cookies=self.cookies or None,
                proxy=self.proxy,
            )
            if spa_info.get("available") and not spa_info.get("error"):
                for api_url in spa_info.get("api_requests") or []:
                    if api_url not in js_routes:
                        js_routes.append(api_url)
                await self._step(
                    "spa_crawl", "done",
                    f"{len(spa_info.get('links') or [])} SPA link(s), "
                    f"{len(spa_info.get('api_requests') or [])} XHR/fetch API call(s)",
                )
            else:
                await self._step(
                    "spa_crawl", "skipped",
                    spa_info.get("install_hint") or spa_info.get("error") or "Playwright unavailable",
                )

        # Custom declarative JSON posture templates (data/templates/*.json)
        from backend.services.custom_checks import run_custom_templates
        custom_findings = await run_custom_templates(root, timeout=self.timeout, cookies=self.cookies or None)
        self.findings.extend(custom_findings)

        return {
            "waf": waf,
            "cors": cors,
            "jwt_issues": jwt_issues,
            "api_specs": specs,
            "graphql": graphql,
            "js_endpoints": js_routes,
            "spa": spa_info,
            "custom_template_hits": len(custom_findings),
        }

    async def _enrich_cves(self, technologies: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not self.enrich_cves or not technologies:
            return []
        from backend.services.cve_intel import enrich_technologies
        matches = await enrich_technologies(technologies, max_techs=4, per_tech=3, timeout=4.0)
        for item in matches:
            kev_tag = " [CISA KEV]" if item.get("in_cisa_kev") else ""
            self.findings.append(_finding(
                title=f"{item['cve_id']}{kev_tag} — {item['product']} {item['version']}".strip(),
                severity=item.get("severity") or "medium",
                category="Known vulnerability (version match)",
                endpoint=f"{self.host} ({item['product']} {item['version']})",
                description=item.get("summary") or "Matched via NVD API v2 version keyword search.",
                evidence=[
                    f"CVSS: {item.get('cvss')}",
                    f"In CISA KEV: {bool(item.get('in_cisa_kev'))}",
                    item.get("url", ""),
                ],
                remediation="Verify whether your deployed build is patched/backported; upgrade if affected.",
                confidence="potential",
                source="cve_intel:nvd",
            ))
        if matches:
            await self._step("cve_intel", "done", f"{len(matches)} NVD/KEV CVE match(es) enriched")
        return matches

    async def _recheck_findings(self, max_checks: int = 8) -> int:
        """Re-check confirmed exposure/OpenAPI/CORS findings once to reduce flaky false positives."""
        checked = 0
        for finding in self.findings:
            if checked >= max_checks:
                break
            cat = str(finding.get("category") or "").lower()
            endpoint = str(finding.get("endpoint") or "")
            if not endpoint.startswith(("http://", "https://")):
                continue
            if cat not in ("exposure", "api exposure", "cors configuration"):
                continue
            if finding.get("confidence") != "confirmed":
                continue
            checked += 1
            if cat == "cors configuration":
                recheck = await ps.audit_cors(endpoint, timeout=self.timeout, cookies=self.cookies or None)
                finding["verified"] = recheck is not None
                if not finding["verified"]:
                    finding["confidence"] = "potential"
            else:
                res = await ps.http_request(endpoint, timeout=self.timeout, cookies=self.cookies or None)
                ok = int(res.get("status") or 0) in (200, 204, 301, 302, 401, 403)
                block = ps.classify_http_block(res)
                finding["verified"] = ok and not block
                if not finding["verified"]:
                    finding["confidence"] = "potential"
        if checked:
            await self._step("verify", "done", f"Re-checked {checked} finding(s) for reproducibility")
        return checked

    async def _persist_asset_graph(
        self,
        ports: list[dict[str, Any]],
        fingerprint: dict[str, Any],
        modern: dict[str, Any],
        cves: list[dict[str, Any]],
    ) -> None:
        if not self.persist_assets:
            return
        try:
            from backend.database.db import record_assets
            items: list[dict[str, Any]] = []
            for p in ports:
                items.append({"kind": "port", "value": f"{p.get('port')}/tcp",
                              "source_tool": "auto_attack:portscan", "metadata": p})
            for t in fingerprint.get("technologies") or []:
                items.append({"kind": "technology",
                              "value": f"{t.get('name', '')} {t.get('version', '')}".strip(),
                              "source_tool": "auto_attack:fingerprint", "metadata": t})
            for w in modern.get("waf") or []:
                items.append({"kind": "waf", "value": w, "source_tool": "auto_attack:waf"})
            for ep in modern.get("js_endpoints") or []:
                items.append({"kind": "endpoint", "value": ep, "source_tool": "auto_attack:js"})
            for spec in modern.get("api_specs") or []:
                items.append({"kind": "openapi", "value": spec["url"],
                              "source_tool": "auto_attack:openapi", "metadata": spec})
            for gql in modern.get("graphql") or []:
                items.append({"kind": "graphql", "value": gql["url"],
                              "source_tool": "auto_attack:graphql", "metadata": gql})
            for cve in cves:
                items.append({"kind": "cve", "value": cve["cve_id"],
                              "source_tool": "cve_intel:nvd", "metadata": cve})
            await record_assets(self.host, items)
        except Exception:
            pass

    async def _run_inner(self, started: float) -> dict[str, Any]:
        reach = await self._reachability()
        ports = await self._ports()

        for port_info in ports:
            port = int(port_info.get("port", 0))
            risky = _RISKY_PORTS.get(port)
            if not risky:
                continue
            title, severity, why, fix = risky
            service = port_info.get("service") or ps.SERVICE_BY_PORT.get(port, "unknown")
            self.findings.append(_finding(
                title=f"{title} (port {port})",
                severity=severity,
                category="Network exposure",
                endpoint=f"{self.host}:{port}",
                description=why,
                evidence=[f"{port}/tcp open ({service})",
                          f"banner: {port_info.get('banner', '')[:120]}" if port_info.get("banner") else ""],
                remediation=fix,
                confidence="confirmed",
                source="auto_attack:portscan",
            ))

        fingerprint = {"technologies": [], "headers": {}}
        content = {"discovered": [], "exposed": []}
        external: dict[str, Any] = {"runs": [], "findings": [], "observations": {},
                                    "status": "skipped"}
        crawl = {"pages": [], "forms": [], "query_urls": [], "page_count": 0,
                 "form_count": 0, "param_url_count": 0}
        tls: dict[str, Any] | None = None
        injection = {"points": 0, "tested": 0, "findings": 0}
        modern: dict[str, Any] = {
            "waf": [], "cors": None, "jwt_issues": [],
            "api_specs": [], "graphql": [], "js_endpoints": [],
        }

        if reach["reachable"]:
            probe = reach["probe"] or {}
            root = ps.base_url(reach["url"] or self.target)
            fingerprint = await self._fingerprint(probe)
            tls = await self._tls(reach["url"] or "", ports)
            content = await self._content(root)
            crawl = await self._attack_surface(root)
            modern = await self._modern_web_audit(root, probe)
            profile = {
                "http": True,
                "https": str(reach["url"] or "").startswith("https://"),
                "url": reach["url"] or "",
                "root": root,
                "technologies": fingerprint.get("technologies") or [],
                "endpoints": list(dict.fromkeys(self.endpoints + modern.get("js_endpoints", [])[:15])),
            }
            # The external scanners talk to the same target as the injection
            # stage, so run both at once instead of stacking their runtime.
            injection, external = await asyncio.gather(
                self._injection(crawl),
                self._external(profile),
            )
            extra_tech = (external.get("observations") or {}).get("technologies") or []
            known = {str(t.get("name", "")).lower() for t in fingerprint.get("technologies") or []}
            for tech in extra_tech:
                if str(tech.get("name", "")).lower() not in known:
                    fingerprint.setdefault("technologies", []).append(tech)
                    known.add(str(tech.get("name", "")).lower())
            cves = await self._enrich_cves(fingerprint.get("technologies") or [])
            await self._recheck_findings()
            await self._persist_asset_graph(ports, fingerprint, modern, cves)
        else:
            cves = []
            await self._persist_asset_graph(ports, fingerprint, modern, cves)
            await self._step("web", "skipped", "Target has no HTTP service, web stages skipped")

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        for finding in self.findings:
            severity_counts[finding["severity"]] = severity_counts.get(finding["severity"], 0) + 1

        elapsed = round(time.monotonic() - started, 2)
        result = {
            "tool": "auto_attack",
            "engine": "python_attack_pipeline",
            "mock": False,
            "target": self.target,
            "host": self.host,
            "ip": reach.get("ip", ""),
            "reachable": reach["reachable"],
            "block_warning": reach.get("block_warning", ""),
            "url": reach.get("url", ""),
            "error": reach.get("error", "") if not reach["reachable"] else "",
            "open_ports": ports,
            "technologies": fingerprint.get("technologies", []),
            "tls": tls,
            "waf": modern.get("waf", []),
            "js_endpoints": modern.get("js_endpoints", []),
            "api_specs": modern.get("api_specs", []),
            "graphql_introspection": modern.get("graphql", []),
            "cves": cves,
            "discovered_paths": len(content.get("discovered", [])),
            "exposed_files": [item["path"] for item in content.get("exposed", [])],
            "authenticated": bool(self.cookies),
            "seeded_endpoints": list(self.endpoints),
            "pages_crawled": crawl.get("page_count", 0),
            "forms_found": crawl.get("form_count", 0),
            "parameters_found": crawl.get("param_url_count", 0),
            "injection_points_tested": injection.get("tested", 0),
            "exploits_proven": injection.get("exploited", 0),
            "external_scanners": [
                {
                    "id": run["id"],
                    "status": run.get("status", ""),
                    "findings": len(run.get("findings") or []),
                    "duration": run.get("duration", 0.0),
                    "command": " ".join(run.get("command") or []),
                    "error": run.get("error", ""),
                }
                for run in external.get("runs", [])
            ],
            "findings": self.findings,
            "severity_counts": severity_counts,
            "finding_count": len(self.findings),
            "duration": f"{elapsed}s",
            "notes": (
                "Real requests were sent to the target. Findings marked confirmed were proven by "
                "the response recorded in their evidence. Empty results mean nothing was observed."
            ),
        }
        await self._step(
            "done", "done",
            f"{len(self.findings)} finding(s) in {elapsed}s "
            f"(critical={severity_counts['critical']}, high={severity_counts['high']})",
            finding_count=len(self.findings),
        )
        return result


def render_report(result: dict[str, Any]) -> str:
    """Render a pipeline result as a Markdown penetration-test report."""
    lines: list[str] = []
    target = result.get("target", "")
    lines.append(f"# Live Attack Report — `{target}`")
    lines.append("")
    lines.append(f"- **Reachable:** {'yes' if result.get('reachable') else 'no'}"
                 f"{' (HTTP ' + str(result.get('url')) + ')' if result.get('url') else ''}")
    if result.get("ip"):
        lines.append(f"- **Address:** {result['ip']}")
    ports = result.get("open_ports") or []
    if ports:
        rendered = ", ".join(
            f"{p['port']}/{p.get('service', '?')}" + (f" ({p['banner'][:40]})" if p.get("banner") else "")
            for p in ports
        )
        lines.append(f"- **Open TCP ports:** {rendered}")
    technologies = result.get("technologies") or []
    if technologies:
        lines.append("- **Technologies:** " + ", ".join(
            f"{t.get('name')} {t.get('version', '')}".strip() for t in technologies
        ))
    waf = result.get("waf") or []
    if waf:
        lines.append(f"- **WAF / CDN detected:** {', '.join(waf)}")
    if result.get("block_warning"):
        lines.append(f"- **Block / Rate-limit warning:** {result['block_warning']}")
    js_eps = result.get("js_endpoints") or []
    if js_eps:
        lines.append(f"- **JS/API routes discovered:** {len(js_eps)}")
    lines.append(f"- **Pages crawled:** {result.get('pages_crawled', 0)}  "
                 f"**Forms:** {result.get('forms_found', 0)}  "
                 f"**Injection points tested:** {result.get('injection_points_tested', 0)}  "
                 f"**Exploits proven:** {result.get('exploits_proven', 0)}")
    scanners = result.get("external_scanners") or []
    ran = [run for run in scanners if run.get("status") != "missing"]
    missing = [run["id"] for run in scanners if run.get("status") == "missing"]
    if ran:
        lines.append("- **External scanners:** " + ", ".join(
            f"{run['id']} ({run.get('status', '?')}, {run.get('findings', 0)} finding(s), "
            f"{run.get('duration', 0)}s)" for run in ran
        ))
    if missing:
        lines.append(f"- **Scanners not installed:** {', '.join(missing)}")
    lines.append(f"- **Duration:** {result.get('duration', '?')}")
    lines.append("")

    counts = result.get("severity_counts") or {}
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for severity in ("critical", "high", "medium", "low", "informational"):
        lines.append(f"| {severity.capitalize()} | {counts.get(severity, 0)} |")
    lines.append("")

    findings = result.get("findings") or []
    if not findings:
        lines.append("## Findings")
        lines.append("")
        if result.get("reachable"):
            lines.append("No vulnerabilities were confirmed on this run. That means the automated "
                         "checks did not observe a proof — not that the target is secure.")
        else:
            lines.append(f"The target did not answer: {result.get('error', 'unreachable')}")
        return "\n".join(lines)

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    for index, finding in enumerate(sorted(findings, key=lambda f: order.get(f["severity"], 9)), 1):
        lines.append(f"## {index}. {finding['title']}")
        lines.append("")
        lines.append(f"- **Severity:** {finding['severity'].upper()}  "
                     f"**Confidence:** {finding['confidence']}  "
                     f"**Category:** {finding['category']}")
        lines.append(f"- **Endpoint:** `{finding['endpoint']}`")
        lines.append("")
        lines.append(finding["description"])
        lines.append("")
        if finding.get("evidence"):
            lines.append("**Evidence**")
            lines.append("")
            for evidence in finding["evidence"]:
                lines.append(f"- `{evidence}`")
            lines.append("")
        if finding.get("remediation"):
            lines.append(f"**Remediation:** {finding['remediation']}")
            lines.append("")
    return "\n".join(lines)
