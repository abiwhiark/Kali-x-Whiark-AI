"""
Kali AI - Optional Headless Browser SPA Crawler (Playwright)
============================================================
Captures client-side rendered links, forms, and same-origin XHR/fetch API
routes on authorized modern single-page applications (React, Next.js, Vue, etc.).

Playwright is strictly optional: when not installed, ``crawl_spa()`` returns
``{"available": False, "install_hint": ...}`` without raising or breaking
clean installs.
"""

from __future__ import annotations

import urllib.parse
from typing import Any


def playwright_available() -> bool:
    try:
        import playwright.async_api  # noqa: F401
        return True
    except ImportError:
        return False


async def crawl_spa(
    url: str,
    *,
    timeout_ms: int = 15000,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    proxy: str = "",
) -> dict[str, Any]:
    """Render *url* in headless Chromium and collect same-origin routes, forms & XHR APIs."""
    if not playwright_available():
        return {
            "available": False,
            "url": url,
            "links": [],
            "api_requests": [],
            "forms": [],
            "install_hint": "pip install playwright && playwright install chromium",
        }

    from playwright.async_api import async_playwright

    target = url if url.startswith(("http://", "https://")) else f"http://{url}"
    origin = urllib.parse.urlparse(target)
    links: list[str] = []
    api_requests: list[str] = []
    forms: list[dict[str, Any]] = []
    seen_links: set[str] = set()
    seen_apis: set[str] = set()

    launch_kwargs: dict[str, Any] = {"headless": True}
    if proxy:
        launch_kwargs["proxy"] = {"server": proxy}

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kwargs)
            try:
                ctx_kwargs: dict[str, Any] = {"ignore_https_errors": True}
                if headers:
                    ctx_kwargs["extra_http_headers"] = dict(headers)
                context = await browser.new_context(**ctx_kwargs)
                if cookies and origin.hostname:
                    await context.add_cookies([
                        {"name": k, "value": v, "domain": origin.hostname, "path": "/"}
                        for k, v in cookies.items()
                    ])
                page = await context.new_page()

                def _on_request(req: Any) -> None:
                    try:
                        req_url = str(req.url)
                        parsed = urllib.parse.urlparse(req_url)
                        if parsed.netloc == origin.netloc and req.resource_type in ("xhr", "fetch"):
                            if req_url not in seen_apis:
                                seen_apis.add(req_url)
                                api_requests.append(req_url)
                    except Exception:
                        pass

                page.on("request", _on_request)
                await page.goto(target, wait_until="networkidle", timeout=timeout_ms)

                raw_links = await page.evaluate(
                    "() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href)"
                )
                for href in raw_links or []:
                    lp = urllib.parse.urlparse(str(href))
                    if lp.netloc == origin.netloc and lp.scheme in ("http", "https"):
                        clean = f"{lp.scheme}://{lp.netloc}{lp.path or '/'}" + (
                            f"?{lp.query}" if lp.query else ""
                        )
                        if clean not in seen_links:
                            seen_links.add(clean)
                            links.append(clean)

                raw_forms = await page.evaluate(
                    """() => Array.from(document.querySelectorAll('form')).map(f => ({
                        action: f.action || window.location.href,
                        method: (f.method || 'GET').toUpperCase(),
                        fields: Array.from(f.querySelectorAll('input[name],select[name],textarea[name]'))
                            .map(el => ({name: el.name, type: el.type || 'text', value: el.value || ''}))
                    }))"""
                )
                forms = list(raw_forms or [])
            finally:
                await browser.close()
    except Exception as exc:
        return {
            "available": True,
            "url": target,
            "error": f"{type(exc).__name__}: {exc}",
            "links": links,
            "api_requests": api_requests,
            "forms": forms,
        }

    return {
        "available": True,
        "url": target,
        "links": links[:100],
        "api_requests": api_requests[:100],
        "forms": forms[:30],
    }
