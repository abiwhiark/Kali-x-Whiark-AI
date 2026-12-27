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

text, nl = load("backend/services/python_scanner.py")

# 1) http_request: json body support
text = rep(text,
    '    data: dict[str, str] | None = None,\n    cookies: dict[str, str] | None = None,\n) -> dict[str, Any]:',
    '    data: dict[str, str] | None = None,\n    cookies: dict[str, str] | None = None,\n    json: dict[str, Any] | None = None,\n) -> dict[str, Any]:',
    "http_request sig")
text = rep(text,
    '    body: bytes | None = None\n    extra: dict[str, str] = {}',
    '    body: bytes | None = None\n    extra: dict[str, str] = {}\n'
    '    if json is not None:\n'
    '        import json as _json\n'
    '        body = _json.dumps(json).encode()\n'
    '        extra["Content-Type"] = "application/json"\n'
    '        method = "POST"',
    "http_request body")

# 2) _inject_request: json_body support
text = rep(text,
    '    cookies: dict[str, str] | None = None,\n) -> dict[str, Any]:\n    """Send one payload through the parameter, as a GET query or a form POST."""\n    if method.upper() == "POST":',
    '    cookies: dict[str, str] | None = None,\n    json_body: dict[str, Any] | None = None,\n) -> dict[str, Any]:\n    """Send one payload through the parameter, as a GET query, form POST, or JSON API POST."""\n    if json_body is not None:\n        payload = dict(json_body)\n        payload[param] = value\n        return await http_request(url, json=payload, timeout=timeout, cookies=cookies)\n    if method.upper() == "POST":',
    "_inject_request")

# 3) probe signatures: add json_body after cookies
for probe in ("sqli_probe", "xss_probe", "lfi_probe", "rce_probe"):
    text = rep(text,
        f'async def {probe}(\n    url: str,\n',
        f'async def {probe}(\n    url: str,\n',
        f"{probe} sig guard")  # no-op guard: keeps count assertion style
    # insert json_body after the cookies line that follows this def
    idx = text.index(f"async def {probe}(")
    cookies_idx = text.index("    cookies: dict[str, str] | None = None,", idx)
    line_end = text.index("\n", cookies_idx)
    text = text[:line_end] + ",\n    json_body: dict[str, Any] | None = None," + text[line_end:]

# 4) pass json_body into every _inject_request call
for old in (
    "res = await _inject_request(url, param, payload, method, form, timeout, cookies)",
    "t_res = await _inject_request(url, param, true_payload, method, form, timeout, cookies)",
    "f_res = await _inject_request(url, param, false_payload, method, form, timeout, cookies)",
    "res = await _inject_request(url, name, payload, method, form, timeout, cookies)",
):
    assert old in text, old
    text = text.replace(old, old[:-1] + ", json_body)")

# 5) API discovery
api_discovery = '''
# ── SPA / JSON API discovery ───────────────────────────────────────────────

_API_PATH_RE = re.compile(r'["\\'`](/api/[^"\\'`\\s]{2,120}|/rest/[^"\\'`\\s]{2,120}|/graphql)["\\'`]')
_JS_BUNDLE_RE = re.compile(r'<script[^>]+src=["\\']([^"\\']+\\.js[^"\\']*)["\\']', re.I)


def _api_json_template(path: str) -> dict[str, Any]:
    low = path.lower()
    if "login" in low or "auth" in low:
        return {"email": "test@test.test", "password": "test"}
    if "search" in low or "track" in low or "feedback" in low:
        return {"q": "test", "query": "test", "search": "test"}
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
    bundles = []
    for src in _JS_BUNDLE_RE.findall(shell.get("body") or ""):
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
text = rep(text, "# ── Authenticated scanning ──", api_discovery + "# ── Authenticated scanning ──", "api discovery")
save("backend/services/python_scanner.py", text, nl)

# ── attack_pipeline.py ──
text, nl = load("backend/services/attack_pipeline.py")
text = rep(text,
    '        crawl = await ps.crawl_site(\n            root, max_pages=self.max_pages, depth=2, timeout=self.timeout,\n            cookies=self.cookies or None,\n        )',
    '        crawl = await ps.crawl_site(\n            root, max_pages=self.max_pages, depth=2, timeout=self.timeout,\n            cookies=self.cookies or None,\n        )\n        # Single-page apps (Angular/React) hide their attack surface in JS\n        # bundles + JSON APIs — discover those so injection points exist.\n        crawl["api_points"] = await ps.discover_api_surface(\n            root, timeout=self.timeout, cookies=self.cookies or None\n        )',
    "_attack_surface api")
text = rep(text,
    '    def _injection_points(self, crawl: dict[str, Any]) -> list[dict[str, Any]]:\n        points: list[dict[str, Any]] = []\n',
    '    def _injection_points(self, crawl: dict[str, Any]) -> list[dict[str, Any]]:\n        points: list[dict[str, Any]] = []\n\n        # JSON API points discovered from JS bundles (SPAs).\n        for point in crawl.get("api_points", []):\n            points.append(dict(point))\n',
    "_injection_points api")
# _test_point: pass json_body into the four probes
for old, new in (
    ('            cookies=self.cookies or None,\n        )\n        if sqli.get("injectable"):',
     '            cookies=self.cookies or None, json_body=point.get("json"),\n        )\n        if sqli.get("injectable"):'),
    ('            cookies=self.cookies or None,\n        )\n        if xss.get("xss_found"):',
     '            cookies=self.cookies or None, json_body=point.get("json"),\n        )\n        if xss.get("xss_found"):'),
):
    assert text.count(old) == 1, (old, text.count(old))
    text = text.replace(old, new)
# lfi / rce calls use different indentation (inside `if True:` block)
for old, new in (
    ('                cookies=self.cookies or None,\n            )\n            if lfi.get("lfi_confirmed"):',
     '                cookies=self.cookies or None, json_body=point.get("json"),\n            )\n            if lfi.get("lfi_confirmed"):'),
    ('                cookies=self.cookies or None,\n            )\n            if rce.get("rce_confirmed"):',
     '                cookies=self.cookies or None, json_body=point.get("json"),\n            )\n            if rce.get("rce_confirmed"):'),
):
    assert text.count(old) == 1, (old, text.count(old))
    text = text.replace(old, new)
save("backend/services/attack_pipeline.py", text, nl)
print("patched OK")