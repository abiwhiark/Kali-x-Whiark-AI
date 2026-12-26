"""
Kali AI - Website Content & Purpose Extractor
=============================================
Fetches a web page and extracts clean, structured text (title, meta
description, headings, navigation/key links, emails, phones, readable body
excerpt) using only Python's standard library + the shared HTTP client.

Why this exists:
  `curl -sIL` only returns HTTP headers, so the AI previously had zero access
  to what a website actually contains or offers.
"""

from __future__ import annotations

import html as _html
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

from backend.services.python_scanner import classify_http_block, http_request

_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_PHONE_RE = re.compile(r"(?:\+?\d[\d\s\-()]{7,18}\d)")
_SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "iframe", "template"})
_BLOCK_TAGS = frozenset({
    "p", "div", "br", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6",
    "section", "article", "header", "footer", "main", "nav",
})


class _PageTextParser(HTMLParser):
    """Minimal stdlib HTML parser for title, meta description, headings, links, and body text."""

    def __init__(self, base_url: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self._heading_tag: str | None = None
        self._heading_buf: list[str] = []
        self._in_link_href: str | None = None
        self._link_buf: list[str] = []

        self.title_parts: list[str] = []
        self.meta_description = ""
        self.meta_keywords = ""
        self.headings: list[str] = []
        self.links: list[dict[str, str]] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "title":
            self._in_title = True
        elif t == "meta":
            name = (attr_map.get("name") or attr_map.get("property") or "").lower()
            content = attr_map.get("content", "").strip()
            if content and name in ("description", "og:description", "twitter:description") and not self.meta_description:
                self.meta_description = content
            elif content and name == "keywords" and not self.meta_keywords:
                self.meta_keywords = content
        elif t in ("h1", "h2", "h3"):
            self._heading_tag = t
            self._heading_buf = []
        elif t == "a" and attr_map.get("href"):
            self._in_link_href = attr_map["href"].strip()
            self._link_buf = []
        if t in _BLOCK_TAGS:
            self.text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t == "title":
            self._in_title = False
        elif t == self._heading_tag:
            heading = _collapse_ws(" ".join(self._heading_buf))
            if heading:
                self.headings.append(heading)
            self._heading_tag = None
            self._heading_buf = []
        elif t == "a" and self._in_link_href is not None:
            label = _collapse_ws(" ".join(self._link_buf))
            href = self._in_link_href
            if href and not href.startswith(("javascript:", "#", "data:")):
                full_url = urljoin(self.base_url, href) if self.base_url else href
                if label or href.startswith(("mailto:", "tel:")):
                    self.links.append({"text": label[:80], "href": full_url[:200]})
            self._in_link_href = None
            self._link_buf = []
        if t in _BLOCK_TAGS:
            self.text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._heading_tag is not None:
            self._heading_buf.append(data)
        if self._in_link_href is not None:
            self._link_buf.append(data)
        self.text_parts.append(data)


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _dedupe(items: list[str], limit: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        clean = item.strip()
        key = clean.lower()
        if clean and key not in seen:
            seen.add(key)
            out.append(clean)
            if len(out) >= limit:
                break
    return out


def extract_page_summary(
    html_body: str,
    url: str = "",
    max_text_chars: int = 4000,
) -> dict[str, Any]:
    """Parse raw HTML into a structured, LLM-ready summary dict."""
    parser = _PageTextParser(base_url=url)
    try:
        parser.feed(html_body or "")
        parser.close()
    except Exception:
        pass

    title = _collapse_ws(" ".join(parser.title_parts))
    raw_lines = [_collapse_ws(line) for line in "".join(parser.text_parts).splitlines()]
    clean_lines = [line for line in raw_lines if line]
    full_text = "\n".join(clean_lines)
    text_excerpt = full_text[:max_text_chars]

    headings = _dedupe(parser.headings, 20)
    unique_links: list[dict[str, str]] = []
    seen_links: set[tuple[str, str]] = set()
    for link in parser.links:
        k = (link["text"].lower(), link["href"].lower())
        if k not in seen_links:
            seen_links.add(k)
            unique_links.append(link)
            if len(unique_links) >= 25:
                break

    # Extract contact info from text and mailto/tel links
    emails = _EMAIL_RE.findall(full_text)
    phones = [p.strip() for p in _PHONE_RE.findall(full_text) if len(re.sub(r"\D", "", p)) >= 8]
    for link in unique_links:
        href = link["href"]
        if href.lower().startswith("mailto:"):
            emails.append(href[7:].split("?")[0])
        elif href.lower().startswith("tel:"):
            phones.append(href[4:].strip())

    # Deduplicate emails ignoring image-like false positives
    clean_emails = _dedupe(
        [e for e in emails if not e.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"))],
        10,
    )
    clean_phones = _dedupe(phones, 10)

    return {
        "url": url,
        "title": _html.unescape(title),
        "meta_description": _html.unescape(parser.meta_description),
        "meta_keywords": _html.unescape(parser.meta_keywords),
        "headings": headings,
        "key_links": unique_links,
        "emails": clean_emails,
        "phones": clean_phones,
        "text_excerpt": text_excerpt,
        "text_length": len(full_text),
    }


def _normalize_target_urls(target: str) -> list[str]:
    raw = (target or "").strip()
    if not raw:
        return []
    if raw.startswith(("http://", "https://")):
        return [raw]
    # Prefer HTTPS first, then fall back to HTTP
    host = raw.strip("/")
    return [f"https://{host}", f"http://{host}"]


async def fetch_webpage(
    target: str,
    timeout: float = 12.0,
    max_text_chars: int = 4000,
) -> dict[str, Any]:
    """Fetch a webpage and return its readable content and metadata."""
    candidates = _normalize_target_urls(target)
    if not candidates:
        return {"tool": "fetch_webpage", "success": False, "error": "Empty target URL."}

    last_resp: dict[str, Any] = {}
    chosen_url = candidates[0]
    for url in candidates:
        chosen_url = url
        resp = await http_request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (compatible; KaliAI/3.0)"},
            timeout=timeout,
            max_redirects=5,
        )
        last_resp = resp
        if resp.get("status", 0) and not resp.get("error"):
            break

    status = int(last_resp.get("status") or 0)
    headers = dict(last_resp.get("headers") or {})
    final_url = str(last_resp.get("url") or chosen_url)
    body = str(last_resp.get("body") or "")
    error = last_resp.get("error")

    if not status and error:
        return {
            "tool": "fetch_webpage",
            "success": False,
            "target": target,
            "url": final_url,
            "error": str(error),
        }

    block_reason = classify_http_block(last_resp)
    content_type = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            content_type = str(v)
            break

    parsed = extract_page_summary(body, url=final_url, max_text_chars=max_text_chars)
    server_header = next((str(v) for k, v in headers.items() if k.lower() == "server"), "")

    return {
        "tool": "fetch_webpage",
        "mock": False,
        "success": True,
        "target": target,
        "url": final_url,
        "domain": urlparse(final_url).netloc or target,
        "status_code": status,
        "content_type": content_type,
        "server": server_header,
        "blocked": bool(block_reason),
        "block_reason": block_reason,
        **parsed,
    }


def format_page_summary_markdown(data: dict[str, Any]) -> str:
    """Render a deterministic Markdown summary directly from fetch_webpage output."""
    if not data or not data.get("success"):
        err = (data or {}).get("error") or "Unknown fetch error"
        return f"Could not fetch webpage content: {err}"

    lines: list[str] = []
    title = data.get("title") or data.get("url") or data.get("target") or "Website"
    lines.append(f"### {title}")
    lines.append(f"- **URL:** {data.get('url', '')} (HTTP {data.get('status_code', '?')})")
    if data.get("blocked"):
        lines.append(
            f"- **Note:** Response appears blocked/challenged (`{data.get('block_reason')}`), "
            "so the page text may be incomplete."
        )
    if data.get("meta_description"):
        lines.append(f"- **Description:** {data['meta_description']}")
    headings = data.get("headings") or []
    if headings:
        lines.append("- **Key Sections / Headings:** " + " | ".join(headings[:10]))
    if data.get("emails"):
        lines.append("- **Emails:** " + ", ".join(data["emails"][:5]))
    if data.get("phones"):
        lines.append("- **Phones:** " + ", ".join(data["phones"][:5]))
    excerpt = (data.get("text_excerpt") or "").strip()
    if excerpt:
        snippet = excerpt[:1200] + ("..." if len(excerpt) > 1200 else "")
        lines.append("")
        lines.append("**Visible Page Content (excerpt):**")
        lines.append(snippet)
    return "\n".join(lines)
