"""
OSINT Scanner Engine
=====================
Async parallel scanner for:
  - username_scan   : Check 690+ platforms via WhatsMyName exact-match logic
  - email_scan      : Holehe-style registration checks + public metadata
  - domain_scan     : WHOIS/RDAP, certificate transparency (crt.sh), DNS
  - phone_scan      : Public dork/metadata lookups for phone numbers
  - person_search   : Google/DuckDuckGo dork builder for people research
  - pivot           : Extract new leads (emails, handles, domains) from results

Design principles:
  - Pure Python stdlib + httpx (already in requirements.txt)
  - Bounded concurrency (asyncio.Semaphore, 30 workers)
  - WhatsMyName exact e_string / m_string validation — no blind HTTP 200 hits
  - Works 100% offline for already-cached data; scans only need internet for
    the target platforms, NOT for a paid API
  - Graceful fallback if httpx missing (urllib only)
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from backend.services.osint.data_manager import load_wmn_sites, search_arf

logger = logging.getLogger(__name__)

# ── Concurrency limits ─────────────────────────────────────────────────────────
_QUICK_CONCURRENCY = 30   # workers for quick (~150 top sites)
_DEEP_CONCURRENCY  = 25   # workers for deep (all 690+ sites)
_HTTP_TIMEOUT      = 8.0  # seconds per request


# ── Result types ───────────────────────────────────────────────────────────────

@dataclass
class OSINTHit:
    """A confirmed match on a platform."""
    platform: str
    url: str
    category: str = ""
    confidence: str = "high"   # high | medium
    note: str = ""


@dataclass
class OSINTReport:
    """Full report returned to the caller / AI."""
    target: str
    scan_type: str                        # username | email | domain | phone | person
    hits: list[OSINTHit] = field(default_factory=list)
    pivots: list[str] = field(default_factory=list)   # new leads extracted
    errors: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    framework_tools: list[dict] = field(default_factory=list)  # ARF recommendations
    elapsed: float = 0.0

    def to_markdown(self) -> str:
        lines = [
            f"## 🔍 OSINT Report — `{self.target}`",
            f"**Scan type:** {self.scan_type}  |  "
            f"**Found:** {len(self.hits)} profiles  |  "
            f"**Checked:** {self.stats.get('checked', '?')}  |  "
            f"**Time:** {self.elapsed:.1f}s",
            "",
        ]
        if self.hits:
            lines.append("### ✅ Confirmed Profiles")
            for h in self.hits:
                cat = f" `[{h.category}]`" if h.category else ""
                note = f" — {h.note}" if h.note else ""
                lines.append(f"- **{h.platform}**{cat}: {h.url}{note}")
        else:
            lines.append("*No confirmed profiles found.*")

        if self.pivots:
            lines.append("\n### 🔗 Pivot Leads (investigate further)")
            for p in self.pivots[:20]:
                lines.append(f"- `{p}`")

        if self.framework_tools:
            lines.append("\n### 🛠 Recommended OSINT Tools (from OSINT Framework)")
            for t in self.framework_tools[:8]:
                lines.append(
                    f"- **{t['name']}** [{t.get('pricing','?')}] — {t.get('description','')[:120]}  \n"
                    f"  🔗 {t.get('url','')}"
                )

        if self.errors:
            lines.append(f"\n*{len(self.errors)} site(s) errored/timed out (normal).*")

        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "scan_type": self.scan_type,
            "hits": [
                {"platform": h.platform, "url": h.url, "category": h.category, "note": h.note}
                for h in self.hits
            ],
            "pivots": self.pivots,
            "stats": self.stats,
            "elapsed": self.elapsed,
        }


# ── HTTP helper ────────────────────────────────────────────────────────────────

_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


async def _fetch_url(
    session: Any,
    url: str,
    timeout: float = _HTTP_TIMEOUT,
) -> tuple[int, str]:
    """
    Async fetch using httpx if available, else fallback to asyncio+urllib.
    Returns (status_code, body_text).
    """
    try:
        import httpx  # type: ignore
        if isinstance(session, httpx.AsyncClient):
            resp = await session.get(url, timeout=timeout, follow_redirects=True)
            return resp.status_code, resp.text
    except ImportError:
        pass

    # Fallback: run urllib in thread to avoid blocking event loop
    def _sync_fetch() -> tuple[int, str]:
        try:
            req = urllib.request.Request(url, headers=_HEADERS)
            with urllib.request.urlopen(req, timeout=int(timeout)) as resp:
                raw = resp.read(32768)
                text = raw.decode("utf-8", errors="replace")
                return resp.status, text
        except urllib.error.HTTPError as he:
            raw = he.read(4096) if he.fp else b""
            return he.code, raw.decode("utf-8", errors="replace")
        except Exception:
            return 0, ""

    return await asyncio.to_thread(_sync_fetch)


def _make_session() -> Any:
    """Create an httpx.AsyncClient if available, otherwise return None (fallback mode)."""
    import os
    try:
        import httpx
        insecure = os.environ.get("OSINT_INSECURE_TLS", "").strip().lower() in ("1", "true", "yes")
        return httpx.AsyncClient(
            headers=_HEADERS,
            timeout=_HTTP_TIMEOUT,
            follow_redirects=True,
            verify=not insecure,
        )
    except ImportError:
        return None


# ── Username scanner ───────────────────────────────────────────────────────────

_TOP_PLATFORMS: set[str] = {
    # High-value platforms checked in quick mode
    "github", "twitter", "instagram", "reddit", "youtube", "tiktok",
    "linkedin", "facebook", "pinterest", "snapchat", "twitch", "discord",
    "telegram", "keybase", "pastebin", "gitlab", "bitbucket", "medium",
    "dev.to", "stackoverflow", "hackernews", "producthunt", "dribbble",
    "behance", "spotify", "soundcloud", "bandcamp", "mixcloud",
    "steam", "psn", "xbox", "roblox", "chess.com", "lichess",
    "hackerrank", "leetcode", "codeforces", "replit", "codepen",
    "npm", "pypi", "rubygems",
    "tumblr", "flickr", "vimeo", "dailymotion",
    "quora", "academia", "researchgate",
    "etsy", "ebay", "fiverr", "upwork",
    "last.fm", "goodreads",
    "myspace", "livejournal", "wordpress",
    "protonmail",  # username check
    "about.me", "linktree",
}


async def _check_username_site(
    session: Any,
    site: dict[str, Any],
    username: str,
    sem: asyncio.Semaphore,
    on_hit: Callable[[OSINTHit], None] | None = None,
) -> OSINTHit | None:
    """Check one WhatsMyName site entry for a given username."""
    url = site["uri_check"].replace("{account}", username)
    e_code = site.get("e_code", 200)
    e_string = site.get("e_string", "")
    m_string = site.get("m_string", "")
    m_code = site.get("m_code", 404)

    async with sem:
        try:
            status, body = await _fetch_url(session, url)
        except Exception:
            return None

    # Match logic (WhatsMyName spec):
    # EXISTS if:   status == e_code  AND  e_string found in body
    # NOT EXISTS:  status == m_code  OR   m_string found in body
    exists = (status == e_code) and (not e_string or e_string in body)
    not_exists = (m_code and status == m_code) or (m_string and m_string in body)

    if exists and not not_exists:
        hit = OSINTHit(
            platform=site["name"],
            url=url,
            category=site.get("cat", ""),
        )
        if on_hit:
            on_hit(hit)
        return hit
    return None


async def username_scan(
    username: str,
    mode: str = "quick",   # "quick" | "deep"
    on_progress: Callable[[int, int, int], None] | None = None,
) -> OSINTReport:
    """
    Scan username across WhatsMyName platforms.

    Args:
        username:    The handle to investigate.
        mode:        'quick' checks ~150 top-tier platforms; 'deep' checks all 690+.
        on_progress: Callback(checked, total, found_count) for live progress updates.
    """
    start = time.monotonic()
    all_sites = load_wmn_sites()
    if not all_sites:
        return OSINTReport(
            target=username,
            scan_type="username",
            errors=["WhatsMyName data unavailable. Run: osint --refresh"],
        )

    # Filter for quick mode
    if mode == "quick":
        sites = [
            s for s in all_sites
            if s["name"].lower() in _TOP_PLATFORMS
            or any(p in s["name"].lower() for p in list(_TOP_PLATFORMS)[:30])
        ]
        # Ensure at least 100 sites
        if len(sites) < 100:
            sites = all_sites[:200]
    else:
        sites = all_sites

    concurrency = _QUICK_CONCURRENCY if mode == "quick" else _DEEP_CONCURRENCY
    sem = asyncio.Semaphore(concurrency)
    hits: list[OSINTHit] = []
    checked = 0
    total = len(sites)

    def _on_hit(h: OSINTHit) -> None:
        hits.append(h)

    session = _make_session()
    try:
        tasks = [
            _check_username_site(session, site, username, sem, _on_hit)
            for site in sites
        ]
        for coro in asyncio.as_completed(tasks):
            await coro
            checked += 1
            if on_progress and checked % 10 == 0:
                on_progress(checked, total, len(hits))
    finally:
        if hasattr(session, "aclose"):
            try:
                await session.aclose()
            except Exception:
                pass

    # Pivot: extract emails or other handles from profile URLs or usernames
    pivots = _extract_pivots_from_hits(hits, username)

    # Recommend OSINT Framework tools for next steps
    framework_tools = search_arf(
        f"username {username}", category_filter="Username", max_results=6
    )

    elapsed = time.monotonic() - start
    return OSINTReport(
        target=username,
        scan_type="username",
        hits=sorted(hits, key=lambda h: h.platform.lower()),
        pivots=pivots,
        stats={"checked": checked, "total": total, "mode": mode},
        framework_tools=framework_tools,
        elapsed=elapsed,
    )


# ── Email scanner ──────────────────────────────────────────────────────────────

_EMAIL_CHECKS: list[tuple[str, str, str, str]] = [
    # (platform, url_template, found_string, category)
    ("GitHub",        "https://api.github.com/search/users?q={email}+in:email",
     '"total_count"', "code"),
    ("Gravatar",      "https://www.gravatar.com/{hash}",
     "avatarimg", "social"),
    ("ProtonMail",    "https://api.proton.me/pks/lookup?op=get&search={email}",
     "BEGIN PGP", "email"),
    ("Keybase",       "https://keybase.io/_/api/1.0/user/lookup.json?email={email}",
     '"status":{"code":0}', "identity"),
    ("HaveIBeenPwned", "https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false",
     '"Name"', "breach"),
    ("Hunter.io-verify", "https://api.hunter.io/v2/email-verifier?email={email}&api_key=demo",
     '"status":"valid"', "email"),
]


async def email_scan(
    email: str,
    on_progress: Callable[[int, int, int], None] | None = None,
) -> OSINTReport:
    """
    Check email across public OSINT sources:
      - GitHub user search (commit email exposure)
      - Gravatar (profile image → persona)
      - PGP keyserver (ProtonMail / OpenPGP public key listing)
      - Keybase identity
      - HaveIBeenPwned breach check (public endpoint)
      - MX/SPF DNS records for the domain
      - Certificate transparency for the email's domain
    """
    import hashlib
    start = time.monotonic()
    hits: list[OSINTHit] = []
    errors: list[str] = []
    checked = 0

    # Derive email parts
    parts = email.split("@", 1)
    local_part = parts[0]
    domain = parts[1] if len(parts) == 2 else ""
    gravatar_hash = hashlib.md5(email.strip().lower().encode()).hexdigest()

    sem = asyncio.Semaphore(10)
    session = _make_session()

    async def _check(platform: str, url: str, found_str: str, category: str) -> None:
        nonlocal checked
        url = url.replace("{email}", email).replace("{hash}", gravatar_hash)
        async with sem:
            try:
                status, body = await _fetch_url(session, url)
                checked += 1
                if status < 400 and found_str.lower() in body.lower():
                    hits.append(OSINTHit(platform=platform, url=url, category=category))
            except Exception as exc:
                errors.append(f"{platform}: {exc}")
                checked += 1
        if on_progress:
            on_progress(checked, len(_EMAIL_CHECKS) + 3, len(hits))

    tasks = [_check(p, u, fs, c) for p, u, fs, c in _EMAIL_CHECKS]

    # DNS MX / SPF check for email domain (always useful)
    async def _dns_check() -> None:
        nonlocal checked
        cmd = f"dig +short MX {domain} 2>/dev/null; dig +short TXT {domain} 2>/dev/null | grep -i spf"
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=8)
            text = out.decode("utf-8", errors="replace").strip()
            if text:
                hits.append(OSINTHit(
                    platform="DNS/MX Records",
                    url=f"domain:{domain}",
                    category="infrastructure",
                    note=text[:200],
                ))
        except Exception:
            pass
        checked += 1

    # crt.sh certificate transparency for domain
    async def _crt_check() -> None:
        nonlocal checked
        url = f"https://crt.sh/?q={domain}&output=json"
        async with sem:
            try:
                status, body = await _fetch_url(session, url)
                if status == 200:
                    certs = json.loads(body)[:5]
                    names = {c.get("name_value", "") for c in certs if c.get("name_value")}
                    if names:
                        hits.append(OSINTHit(
                            platform="Certificate Transparency (crt.sh)",
                            url=f"https://crt.sh/?q={domain}",
                            category="infrastructure",
                            note=", ".join(list(names)[:6]),
                        ))
            except Exception:
                pass
        checked += 1

    tasks.append(_dns_check())
    tasks.append(_crt_check())

    try:
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        if hasattr(session, "aclose"):
            try:
                await session.aclose()
            except Exception:
                pass

    pivots: list[str] = [domain] if domain else []
    if any(h.platform == "GitHub" for h in hits):
        pivots.append(f"github.com/search?q={email}+in:email")

    framework_tools = search_arf(
        f"email lookup {domain}", category_filter="Email", max_results=6
    )

    elapsed = time.monotonic() - start
    return OSINTReport(
        target=email,
        scan_type="email",
        hits=hits,
        pivots=pivots,
        errors=errors,
        stats={"checked": checked},
        framework_tools=framework_tools,
        elapsed=elapsed,
    )


# ── Domain scanner ─────────────────────────────────────────────────────────────

async def domain_scan(domain: str) -> OSINTReport:
    """
    Public OSINT on a domain / IP:
      - WHOIS/RDAP  (via rdap.org)
      - Certificate transparency (crt.sh) → subdomains, registrant email
      - DNS records  (A, MX, NS, TXT via dig)
      - HTTP headers & title (via curl_probe logic)
      - Shodan stub (hints Shodan dork if no API key)
    """
    start = time.monotonic()
    hits: list[OSINTHit] = []
    errors: list[str] = []
    pivots: list[str] = []

    sem = asyncio.Semaphore(8)
    session = _make_session()

    # 1. RDAP
    async def _rdap() -> None:
        url = f"https://rdap.org/domain/{domain}"
        async with sem:
            try:
                status, body = await _fetch_url(session, url)
                if status == 200:
                    data = json.loads(body)
                    org = ""
                    for entity in data.get("entities", []):
                        for vcard in entity.get("vcardArray", [[]])[1:]:
                            for field_ in vcard:
                                if isinstance(field_, list) and field_[0] == "fn":
                                    org = field_[3]
                    emails_found = re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}", body)
                    note = f"Registrar org: {org}" if org else ""
                    if emails_found:
                        note += f"  Registrant emails: {', '.join(set(emails_found[:4]))}"
                        pivots.extend(emails_found[:4])
                    hits.append(OSINTHit(
                        platform="WHOIS/RDAP",
                        url=f"https://rdap.org/domain/{domain}",
                        category="infrastructure",
                        note=note,
                    ))
            except Exception as exc:
                errors.append(f"RDAP: {exc}")

    # 2. crt.sh subdomains
    async def _crtsh() -> None:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        async with sem:
            try:
                status, body = await _fetch_url(session, url)
                if status == 200:
                    certs = json.loads(body)
                    names: set[str] = set()
                    for c in certs:
                        for n in c.get("name_value", "").split("\n"):
                            n = n.strip().lstrip("*.")
                            if n and "." in n:
                                names.add(n)
                    names.discard(domain)
                    if names:
                        note = f"{len(names)} subdomains found: " + ", ".join(sorted(names)[:10])
                        hits.append(OSINTHit(
                            platform="Certificate Transparency (crt.sh)",
                            url=f"https://crt.sh/?q=%.{domain}",
                            category="infrastructure",
                            note=note,
                        ))
                        pivots.extend(sorted(names)[:10])
            except Exception as exc:
                errors.append(f"crt.sh: {exc}")

    # 3. DNS records
    async def _dns() -> None:
        types = "ANY"
        cmd = f"dig +short {domain} A; dig +short {domain} MX; dig +short {domain} NS; dig +short {domain} TXT"
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            text = out.decode("utf-8", errors="replace").strip()
            if text:
                ips = re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)
                pivots.extend(ips[:4])
                hits.append(OSINTHit(
                    platform="DNS Records",
                    url=f"dns:{domain}",
                    category="infrastructure",
                    note=text[:300],
                ))
        except Exception:
            pass

    # 4. HTTP title/server grab
    async def _http_probe() -> None:
        for scheme in ("https", "http"):
            url = f"{scheme}://{domain}"
            async with sem:
                try:
                    status, body = await _fetch_url(session, url)
                    if status and body:
                        title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                        server = re.search(r'server:\s*([^\r\n]+)', body, re.I)
                        note = ""
                        if title_match:
                            note = f"Title: {title_match.group(1).strip()[:100]}"
                        if server:
                            note += f"  Server: {server.group(1).strip()[:60]}"
                        hits.append(OSINTHit(
                            platform=f"HTTP Probe ({scheme.upper()})",
                            url=url,
                            category="web",
                            note=note,
                        ))
                        break
                except Exception:
                    continue

    try:
        await asyncio.gather(_rdap(), _crtsh(), _dns(), _http_probe(), return_exceptions=True)
    finally:
        if hasattr(session, "aclose"):
            try:
                await session.aclose()
            except Exception:
                pass

    # Shodan dork hint (no API key needed to generate the dork)
    pivots.append(f"https://www.shodan.io/search?query=hostname:{domain}")
    pivots.append(f"https://search.censys.io/search?q={domain}")

    framework_tools = search_arf(
        f"domain {domain} WHOIS subdomain", category_filter="Domain", max_results=6
    )

    elapsed = time.monotonic() - start
    return OSINTReport(
        target=domain,
        scan_type="domain",
        hits=hits,
        pivots=list(dict.fromkeys(pivots)),
        errors=errors,
        stats={"checks": 4},
        framework_tools=framework_tools,
        elapsed=elapsed,
    )


# ── Phone scanner ──────────────────────────────────────────────────────────────

async def phone_scan(phone: str) -> OSINTReport:
    """
    Public OSINT on a phone number via NumVerify-style public data + dorks.
    Does NOT call any premium API — builds dorks and checks public sources.
    """
    start = time.monotonic()
    hits: list[OSINTHit] = []
    pivots: list[str] = []

    # Clean phone
    clean_phone = re.sub(r"[^\d+]", "", phone)

    # Public dorks — open in browser for manual review
    dorks = [
        f"https://www.google.com/search?q=%22{clean_phone}%22",
        f"https://duckduckgo.com/?q=%22{clean_phone}%22",
        f"https://www.truecaller.com/search/in/{clean_phone}",
        f"https://www.numverify.com/validate?number={clean_phone}",
        f"https://www.validnumber.com/validate-number/{clean_phone}",
    ]
    for dork in dorks:
        hits.append(OSINTHit(
            platform="Public Dork",
            url=dork,
            category="phone",
            confidence="medium",
            note="Open in browser for manual review",
        ))
        pivots.append(dork)

    framework_tools = search_arf("phone number lookup", category_filter="Phone", max_results=6)

    elapsed = time.monotonic() - start
    return OSINTReport(
        target=phone,
        scan_type="phone",
        hits=hits,
        pivots=pivots,
        stats={"dorks": len(dorks)},
        framework_tools=framework_tools,
        elapsed=elapsed,
    )


# ── Person / name search ───────────────────────────────────────────────────────

async def person_search(name: str, context: str = "") -> OSINTReport:
    """
    Generate OSINT investigation dorks and resource links for a real person.
    Uses Google/DuckDuckGo dorks + OSINT Framework people-search tools.

    Args:
        name:    Full name or partial name.
        context: Optional context (e.g. city, company, username hint) to refine dorks.
    """
    start = time.monotonic()
    hits: list[OSINTHit] = []
    pivots: list[str] = []

    encoded = urllib.parse.quote_plus(f'"{name}"' + (f" {context}" if context else ""))
    encoded_name = urllib.parse.quote_plus(f'"{name}"')

    dork_definitions: list[tuple[str, str, str]] = [
        ("Google Search",        f"https://www.google.com/search?q={encoded}", "search"),
        ("DuckDuckGo",           f"https://duckduckgo.com/?q={encoded}", "search"),
        ("LinkedIn",             f"https://www.linkedin.com/search/results/people/?keywords={encoded_name}", "professional"),
        ("GitHub",               f"https://github.com/search?q={encoded_name}&type=users", "code"),
        ("Twitter/X",            f"https://x.com/search?q={encoded_name}&f=user", "social"),
        ("Instagram",            f"https://www.instagram.com/explore/search/keyword/?q={name}", "social"),
        ("Facebook",             f"https://www.facebook.com/search/people/?q={name}", "social"),
        ("Pipl Dork",            f"https://pipl.com/search/?q={encoded_name}", "people"),
        ("Spokeo",               f"https://www.spokeo.com/search?q={name}", "people"),
        ("Google Dork — Email",  f"https://www.google.com/search?q={encoded_name}+%22%40gmail.com%22+OR+%22%40yahoo.com%22+OR+%22%40hotmail.com%22", "email"),
        ("Google Dork — Social", f"https://www.google.com/search?q={encoded_name}+site:twitter.com+OR+site:linkedin.com+OR+site:github.com", "social"),
        ("Pastebin",             f"https://pastebin.com/search?q={encoded_name}", "leaks"),
        ("Archives (Wayback)",   f"https://web.archive.org/web/*/{name}", "archives"),
    ]

    for platform, url, category in dork_definitions:
        hits.append(OSINTHit(
            platform=platform,
            url=url,
            category=category,
            confidence="medium",
            note="Open in browser — manual review required",
        ))
        pivots.append(url)

    framework_tools = search_arf(
        f"person {name} people search", category_filter="People", max_results=8
    )
    if not framework_tools:
        framework_tools = search_arf("people search real name", max_results=8)

    elapsed = time.monotonic() - start
    return OSINTReport(
        target=name,
        scan_type="person",
        hits=hits,
        pivots=pivots,
        stats={"dorks": len(dork_definitions)},
        framework_tools=framework_tools,
        elapsed=elapsed,
    )


# ── Pivot extractor ────────────────────────────────────────────────────────────

def _extract_pivots_from_hits(hits: list[OSINTHit], original_query: str) -> list[str]:
    """
    After finding confirmed username profiles, extract additional leads:
      - Email patterns (GitHub exposes commits)
      - Domain names from profile URLs
      - Other usernames/handles mentioned in notes
    """
    pivots: list[str] = []

    email_re = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}")
    for h in hits:
        for email in email_re.findall(h.note):
            pivots.append(email)

    # GitHub-specific pivot: commits may reveal real email
    if any("github" in h.platform.lower() for h in hits):
        pivots.append(
            f"https://github.com/search?q={original_query}&type=commits"
        )
        pivots.append(
            f"https://api.github.com/users/{original_query}/events/public"
        )

    # Keybase connects usernames across platforms
    if any("keybase" in h.platform.lower() for h in hits):
        pivots.append(f"https://keybase.io/{original_query}")

    return list(dict.fromkeys(pivots))  # deduplicate, preserve order


# ── Auto-detect target type ────────────────────────────────────────────────────

def detect_osint_target_type(target: str) -> str:
    """
    Heuristically classify a target as: username | email | domain | phone | person
    """
    if re.match(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}$", target):
        return "email"
    if re.match(r"^(\+?[0-9][\d\s\-().]{7,})$", target):
        return "phone"
    if re.match(r"^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$", target):
        # contains a TLD and no spaces → domain
        return "domain"
    if " " in target.strip():
        return "person"
    return "username"


# Need urllib.parse for percent-encoding in person_search
import urllib.parse  # noqa: E402  (imported after function defs — fine)
