import io

def load(p):
    raw = io.open(p, "rb").read()
    nl = "\r\n" if b"\r\n" in raw else "\n"
    return raw.decode("utf-8").replace("\r\n", "\n"), nl

def save(p, text, nl):
    io.open(p, "wb").write(text.replace("\n", nl).encode("utf-8"))

def rep(text, old, new, name):
    assert text.count(old) == 1, f"{name}: count={text.count(old)} for {old[:70]!r}"
    return text.replace(old, new)

# ── 1. python_scanner.py ──
text, nl = load("backend/services/python_scanner.py")

# 1a. http_request: add json body support
text = rep(text,
    '''    data: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Perform one HTTP request (blocking work in a worker thread).

    ``data`` submits the request as an application/x-www-form-urlencoded POST,
    which is how login and search forms are tested during an attack run.
    ``cookies`` carries a session, so an authenticated attack stays logged in.
    """
    body: bytes | None = None
    extra: dict[str, str] = {}''',
    '''    data: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Perform one HTTP request (blocking work in a worker thread).

    ``data`` submits the request as an application/x-www-form-urlencoded POST,
    which is how login and search forms are tested during an attack run.
    ``json`` submits a JSON body (API endpoints behind single-page apps).
    ``cookies`` carries a session, so an authenticated attack stays logged in.
    """
    body: bytes | None = None
    extra: dict[str, str] = {}
    if json is not None:
        body = urllib.parse.quote(json)  # placeholder, replaced below
        import json as _json
        body = _json.dumps(json).encode()
        extra["Content-Type"] = "application/json"
        method = "POST"''',
    "http_request json")

# 1b. _inject_request: add json_body support
text = rep(text,
    '''async def _inject_request(
    url: str,
    param: str,
    value: str,
    method: str = "GET",
    form: dict[str, str] | None = None,
    timeout: float = 8.0,
    cookies: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Send one payload through the parameter, as a GET query or a form POST."""
    if method.upper() == "POST":
        fields = dict(form or {})
        fields[param] = value
        return await http_request(url, data=fields, timeout=timeout, cookies=cookies)
    return await http_request(
        _with_param(url, param, value), timeout=timeout, cookies=cookies
    )''',
    '''async def _inject_request(
    url: str,
    param: str,
    value: str,
    method: str = "GET",
    form: dict[str, str] | None = None,
    timeout: float = 8.0,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Send one payload through the parameter, as a GET query, form POST, or JSON API POST."""
    if json_body is not None:
        payload = dict(json_body)
        payload[param] = value
        return await http_request(url, json=payload, timeout=timeout, cookies=cookies)
    if method.upper() == "POST":
        fields = dict(form or {})
        fields[param] = value
        return await http_request(url, data=fields, timeout=timeout, cookies=cookies)
    return await http_request(
        _with_param(url, param, value), timeout=timeout, cookies=cookies
    )''',
    "_inject_request json")

# 1c. probes: thread json_body through
for probe in ("sqli_probe", "xss_probe", "lfi_probe", "rce_probe"):
    text = rep(text,
        f'''async def {probe}(
    url: str,
    timeout: float = 8.0,
    method: str = "GET",
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> dict[str, Any]:'''.replace("    timeout", "    param" if probe != "sqli_probe" else "    timeout"),
        f'''async def {probe}(
    url: str,
    timeout: float = 8.0,
    method: str = "GET",
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:'''.replace("    timeout", "    param" if probe != "sqli_probe" else "    timeout"),
        f"{probe} signature")

# xss/lfi/rce signatures have param first — fix order manually
text = text.replace(
    '''async def xss_probe(
    url: str,
    param: str = "",
    timeout: float = 8.0,
    method: str = "GET",
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:''',
    '''async def xss_probe(
    url: str,
    param: str = "",
    timeout: float = 8.0,
    method: str = "GET",
    form: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:''')

# pass json_body into every _inject_request call inside the probes
text = text.replace(
    'res = await _inject_request(url, param, payload, method, form, timeout, cookies)',
    'res = await _inject_request(url, param, payload, method, form, timeout, cookies, json_body)')
text = text.replace(
    't_res = await _inject_request(url, param, true_payload, method, form, timeout, cookies)',
    't_res = await _inject_request(url, param, true_payload, method, form, timeout, cookies, json_body)')
text = text.replace(
    'f_res = await _inject_request(url, param, false_payload, method, form, timeout, cookies)',
    'f_res = await _inject_request(url, param, false_payload, method, form, timeout, cookies, json_body)')
text = text.replace(
    'res = await _inject_request(url, name, payload, method, form, timeout, cookies)',
    'res = await _inject_request(url, name, payload, method, form, timeout, cookies, json_body)')

# 1d. API discovery: insert before "Authenticated scanning" section
api_discovery = '''
# ── SPA / JSON API discovery ───────────────────────────────────────────────

_API_PATH_RE = re.compile(r'["\\'`](/api/[^"\\'`\\s]{2,120}|/rest/[^"\\'`\\s]{2,120}|/graphql)["\\'`]')
_JS_BUNDLE_RE = re.compile(r'<script[^>]+src=["\\']([^"\\']+\\.js[^"\\']*)["\\']', re.I)
_JSON_TEMPLATES: dict[str, dict[str, Any]] = {
    "login": {"email": "test@test.test", "password": "test"},
    "search": {"q": "test", "query": "test", "search": "test"},
    "user": {"id": "1", "email": "test@test.test"},
}


def _api_json_template(path: str) -> dict[str, Any]:
    low = path.lower()
    if "login" in low or "auth" in low:
        return dict(_JSON_TEMPLATES["login"])
    if "search" in low or "track" in low or "feedback" in low:
        return dict(_JSON_TEMPLATES["search"])
    return {"id": "1", "q": "test"}


async def discover_api_surface(
    root: str, timeout: float = 8.0, cookies: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Find JSON API endpoints behind a single-page app.

    Fetches the JS bundles referenced by the shell page, extracts /api/* and
    /rest/* paths, probes each one, and returns injectable points. This is
    the only way to reach an Angular/React SPA's attack surface — the HTML
    crawler sees one shell page and zero forms.
    """
    root = base_url(root)
    root_host = host_of(root)
    try:
        shell = await _sweep_get(root, timeout, cookies)
    except Exception:
        return []
    body = shell.get("body") or ""
    bundles = []
    for src in _JS_BUNDLE_RE.findall(body):
        if src.startswith(("http://", "https://")):
            if urllib.parse.urlparse(src).netloc != root_host:
                continue
            bundles.append(src)
        elif src.startswith("/"):
            bundles.append(urllib.parse.urljoin(root, src))
        else:
            bundles.append(urllib.parse.urljoin(root + "/", src))

    paths: set[str] = set()
    for bundle in bundles[:8]:
        try:
            res = await _sweep_get(bundle, timeout, cookies)
        except Exception:
            continue
        for match in _API_PATH_RE.findall(res.get("body") or ""):
            clean = match.split("?")[0].rstrip("/")
            if clean and clean not in ("/api", "/rest"):
                paths.add(clean)
    # Well-known API roots as a fallback when bundles hide paths.
    paths.update(["/rest/products/search", "/rest/login", "/api/login",
                  "/api/products", "/rest/user", "/api/users", "/api/search",
                  "/rest/basket", "/rest/orders", "/api/orders"])
    points: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path in sorted(paths):
        url = urllib.parse.urljoin(root, path)
        try:
            res = await http_request(url, timeout=timeout, cookies=cookies)
        except Exception:
            continue
        if res["status"] == 0 or res["status"] == 404:
            continue
        template = _api_json_template(path)
        for field in template:
            key = (url, field)
            if key in seen:
                continue
            seen.add(key)
            points.append({"url": url, "param": field, "method": "POST",
                           "form": None, "json": dict(template)})
    return points

'''
text = rep(text, "# ── Authenticated scanning ──", api_discovery + "# ── Authenticated scanning ──", "api discovery insert")
save("backend/services/python_scanner.py", text, nl)

# ── 2. attack_pipeline.py ──
text, nl = load("backend/services/attack_pipeline.py")

text = rep(text,
    '''    async def _attack_surface(self, root: str) -> dict[str, Any]:
        await self._step("crawl", "running", f"Crawling {root} for links, forms and parameters")
        crawl = await ps.crawl_site(
            root, max_pages=self.max_pages, depth=2, timeout=self.timeout,
            cookies=self.cookies or None,
        )''',
    '''    async def _attack_surface(self, root: str) -> dict[str, Any]:
        await self._step("crawl", "running", f"Crawling {root} for links, forms and parameters")
        crawl = await ps.crawl_site(
            root, max_pages=self.max_pages, depth=2, timeout=self.utc if hasattr(self, "utc") else self.timeout,
            cookies=self.cookies or None,
        )
        # Single-page apps (Angular/React) hide their attack surface in JS
        # bundles + JSON APIs — discover those so injection points exist.
        api_points = await ps.discover_api_surface(root, timeout=self.timeout, cookies=self.cookies or None)
        crawl["api_points"] = api_points''',
    "_attack_surface api")

text = rep(text,
    '''    def _injection_points(self, crawl: dict[str, Any]) -> list[dict[str, Any]]:
        points: list[dict[str, Any]] = []
''',
    '''    def _injection_points(self, crawl: dict[str, Any]) -> list[dict[str, Any]]:
        points: list[dict[str, Any]] = []

        # JSON API points discovered from JS bundles (SPAs).
        for point in crawl.get("api_points", []):
            points.append(dict(point))
''',
    "_injection_points api")

# _test_point: pass json_body into the four probes
for probe in ("sqli_probe", "xss_probe", "lfi_probe", "rce_probe"):
    text = text.replace(
        f"{probe}(\n            url, timeout=self.timeout, method=method, form=form, cookies=self.cookies or None,\n        )",
        f"{probe}(\n            url, timeout=self.timeout, method=method, form=form, cookies=self.cookies or None,\n            json_body=point.get('json'),\n        )")
    text = text.replace(
        f"{probe}(\n                url, param=param, timeout=self.timeout, method=method, form=form,\n                cookies=self.cookies or None,\n            )",
        f"{probe}(\n                url, param=param, timeout=self.timeout, method=method, form=form,\n                cookies=self.cookies or None, json_body=point.get('json'),\n            )")
    text = text.replace(
        f"{probe}(\n            url, param=param, timeout=self.timeout, method=method, form=form,\n            cookies=self.cookies or None,\n        )",
        f"{probe}(\n            url, param=param, timeout=self.timeout, method=method, form=form,\n            cookies=self.cookies or None, json_body=point.get('json'),\n        )")
save("backend/services/attack_pipeline.py", text, nl)
print("patched OK")