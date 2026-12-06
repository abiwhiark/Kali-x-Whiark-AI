"""
Kali AI - CTF Flag Hunter
=========================
Finds CTF flags in local files, directories and web responses.

Everything here is real: it reads the paths you point it at, makes the HTTP
requests you ask for, and reports only what actually matched. No flag is ever
invented, and a "not found" result says so plainly.

Supported shapes
----------------
  * Named platforms — ``flag{}``, ``CTF{}``, ``picoCTF{}``, ``HTB{}``, ``THM{}``,
    ``root{}``, ``key{}``, ``secret{}``, ``answer{}``
  * Generic ``PREFIX{body}`` used by most custom CTF infra
  * Light obfuscation — base64, hex and ROT13 payloads are decoded and re-scanned
  * Web artefacts — HTML comments, response headers, robots.txt, ``.git``,
    ``.env``, backup files and the usual flag drop points
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import codecs
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

MAX_SCAN_BYTES = 4 * 1024 * 1024   # per-file ceiling
MAX_FILES = 400                    # per-directory-scan ceiling
MAX_RESULTS = 50                   # reported flags ceiling
MAX_B64_CANDIDATES = 200

# Prefixes that are unambiguously a CTF flag, regardless of body shape.
NAMED_PREFIXES = (
    "flag", "ctf", "picoctf", "htb", "thm", "root", "key", "secret", "answer",
)

# prefix{body} — body may not contain braces, whitespace or code punctuation.
_FLAG_RE = re.compile(
    r"\b(?P<prefix>[A-Za-z][A-Za-z0-9_]{1,23})\{(?P<body>[^{}\r\n]{1,256})\}"
)

# Characters that mark a brace group as source code rather than a flag.
_CODE_CHARS = set("(){}[];=\"'\\/*<>|&%$`")

_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

# Endpoints worth probing on a web CTF challenge.
WEB_PATHS: tuple[str, ...] = (
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/.git/HEAD",
    "/.env",
    "/flag",
    "/flag.txt",
    "/flag.php",
    "/flag.html",
    "/api/flag",
    "/admin/",
    "/debug",
    "/backup.zip",
    "/www.zip",
    "/source.zip",
    "/index.php.bak",
)

_PLATFORM_BY_PREFIX = {
    "flag": "generic",
    "ctf": "generic",
    "picoctf": "picoCTF",
    "htb": "Hack The Box",
    "thm": "TryHackMe",
    "root": "generic",
    "key": "generic",
    "secret": "generic",
    "answer": "generic",
}


# ---------------------------------------------------------------------------
# Core matching
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FlagHit:
    """One matched flag with enough provenance to verify it by hand."""

    flag: str
    prefix: str
    platform: str
    source: str
    via: str = "plain"
    offset: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "flag": self.flag,
            "prefix": self.prefix,
            "platform": self.platform,
            "source": self.source,
            "via": self.via,
            "offset": self.offset,
        }


def _looks_like_flag(prefix: str, body: str) -> bool:
    """Reject brace groups that are really source code."""
    if not body:
        return False
    if body[0].isspace() or body[-1].isspace():
        return False
    if any(ch in _CODE_CHARS for ch in body):
        return False
    if any(ch.isspace() for ch in body) and prefix.lower() not in NAMED_PREFIXES:
        return False
    return True


def find_flags(text: str, source: str = "<text>", *, decode: bool = False) -> list[FlagHit]:
    """Return every flag-shaped string in *text*, in order of appearance."""
    if not text:
        return []

    hits: list[FlagHit] = []
    seen: set[str] = set()

    def _collect(blob: str, via: str, require_named: bool = False) -> None:
        for match in _FLAG_RE.finditer(blob):
            prefix = match.group("prefix")
            body = match.group("body")
            if not _looks_like_flag(prefix, body):
                continue
            # ROT13 turns ordinary words into other ordinary words, so a decoded
            # ``synt{...}`` is indistinguishable from a random ``PREFIX{...}``.
            # Only accept ROT13 output when it decodes to a known flag prefix.
            if require_named and prefix.lower() not in NAMED_PREFIXES:
                continue
            value = match.group(0)
            if value in seen:
                continue
            seen.add(value)
            hits.append(
                FlagHit(
                    flag=value,
                    prefix=prefix,
                    platform=_PLATFORM_BY_PREFIX.get(prefix.lower(), "generic"),
                    source=source,
                    via=via,
                    offset=match.start(),
                )
            )
            if len(hits) >= MAX_RESULTS:
                return

    _collect(text, "plain")
    if decode and len(hits) < MAX_RESULTS:
        for decoded, via in _decode_variants(text):
            _collect(decoded, via, require_named=(via == "rot13"))
            if len(hits) >= MAX_RESULTS:
                break
    return hits


def _decode_variants(text: str) -> Iterable[tuple[str, str]]:
    """Yield cheaply-decoded views of *text* that may hide a flag."""
    # base64
    for idx, candidate in enumerate(_B64_RE.finditer(text)):
        if idx >= MAX_B64_CANDIDATES:
            break
        blob = candidate.group(0)
        padded = blob + "=" * (-len(blob) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        decoded = raw.decode("utf-8", errors="ignore")
        if "{" in decoded:
            yield decoded, "base64"

    # hex
    for idx, candidate in enumerate(_HEX_RE.finditer(text)):
        if idx >= MAX_B64_CANDIDATES:
            break
        blob = candidate.group(0)
        if len(blob) % 2:
            continue
        try:
            decoded = bytes.fromhex(blob).decode("utf-8", errors="ignore")
        except ValueError:
            continue
        if "{" in decoded:
            yield decoded, "hex"

    # ROT13
    yield codecs.encode(text, "rot13"), "rot13"


# ---------------------------------------------------------------------------
# Local file scanning
# ---------------------------------------------------------------------------

@dataclass
class ScanReport:
    """Aggregate result of a file or directory scan."""

    path: str
    flags: list[FlagHit] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)
    error: str = ""

    def _skip(self, reason: str) -> None:
        self.files_skipped += 1
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + 1

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "path": self.path,
            "flags": [hit.to_dict() for hit in self.flags],
            "flag_count": len(self.flags),
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "skipped_reasons": self.skipped_reasons,
        }
        if self.flags:
            payload["evidence"] = [
                f"{hit.flag}  ({hit.via}, {hit.source})" for hit in self.flags
            ]
        if self.error:
            payload["error"] = self.error
        elif not self.flags:
            payload["note"] = (
                f"No flag matched any known pattern in {self.files_scanned} file(s). "
                "This is a real result, not a failure — try a wider path, enable "
                "recursion, or inspect binaries with strings/exiftool."
            )
        return payload


def _read_text(path: Path, limit: int = MAX_SCAN_BYTES) -> str | None:
    """Return file text, or None when the file is binary/oversized/unreadable."""
    try:
        if path.stat().st_size > limit:
            return None
        raw = path.read_bytes()[:limit]
    except (OSError, PermissionError):
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def scan_path(path: str, *, recursive: bool = True, max_files: int = MAX_FILES) -> ScanReport:
    """Scan a file or directory for flags. Never raises for bad paths."""
    report = ScanReport(path=path)
    try:
        root = Path(path).expanduser()
    except (OSError, ValueError) as exc:
        report.error = f"Invalid path: {exc}"
        return report

    if not root.exists():
        report.error = f"Path does not exist: {root}"
        return report

    if root.is_file():
        text = _read_text(root)
        if text is None:
            report._skip("binary-or-oversized-or-unreadable")
            report.error = ""
            report.to_dict()  # keep shape identical
            return report
        report.files_scanned = 1
        report.flags = find_flags(text, source=str(root), decode=True)
        return report

    if not root.is_dir():
        report.error = f"Not a file or directory: {root}"
        return report

    pattern = "**/*" if recursive else "*"
    try:
        candidates = root.glob(pattern)
        for entry in candidates:
            if report.files_scanned >= max_files:
                report._skip("max-files-reached")
                break
            if not entry.is_file():
                continue
            text = _read_text(entry)
            if text is None:
                report._skip("binary-or-oversized-or-unreadable")
                continue
            report.files_scanned += 1
            for hit in find_flags(text, source=str(entry), decode=True):
                report.flags.append(hit)
            if len(report.flags) >= MAX_RESULTS:
                break
    except (OSError, PermissionError) as exc:
        report.error = f"Directory scan error: {exc}"

    return report


# ---------------------------------------------------------------------------
# Web hunting
# ---------------------------------------------------------------------------

def _http_get(url: str, timeout: float) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "KaliAI-CTF/1.0 (+authorized-testing)",
            "Accept": "*/*",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            body = resp.read(MAX_SCAN_BYTES).decode("utf-8", errors="replace")
            return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_SCAN_BYTES).decode("utf-8", errors="replace")
        except Exception:  # pragma: no cover - defensive
            body = ""
        return exc.code, dict(exc.headers or {}), body


def hunt_web(
    url: str,
    *,
    timeout: float = 8.0,
    paths: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Probe *url* for flags in pages, comments, headers and common drop points."""
    target = url.strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    parsed = urllib.parse.urlparse(target)
    if not parsed.netloc:
        return {"url": url, "error": f"Not a usable URL: {url}"}

    base = f"{parsed.scheme}://{parsed.netloc}"
    probes: list[dict[str, Any]] = []
    flags: list[FlagHit] = []
    comments: list[dict[str, str]] = []
    seen: set[str] = set()

    for rel in (paths or WEB_PATHS):
        probe_url = base + rel if rel.startswith("/") else rel
        try:
            status, headers, body = _http_get(probe_url, timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            probes.append({"path": rel, "url": probe_url, "error": str(exc)})
            continue

        probes.append({"path": rel, "url": probe_url, "status": status, "bytes": len(body)})

        for hit in find_flags(body, source=probe_url, decode=True):
            if hit.flag not in seen:
                seen.add(hit.flag)
                flags.append(hit)

        # Flag-shaped values can hide in headers (X-Flag, Set-Cookie, ...).
        for name, value in headers.items():
            for hit in find_flags(value, source=f"{probe_url} [header {name}]"):
                if hit.flag not in seen:
                    seen.add(hit.flag)
                    flags.append(hit)

        for match in _COMMENT_RE.finditer(body):
            text = match.group(1).strip()
            if text and len(comments) < 20:
                comments.append({"url": probe_url, "comment": text[:400]})

    payload: dict[str, Any] = {
        "url": target,
        "flags": [hit.to_dict() for hit in flags],
        "flag_count": len(flags),
        "comments": comments,
        "probes": probes,
    }
    if flags:
        payload["evidence"] = [f"{hit.flag}  ({hit.via}, {hit.source})" for hit in flags]
    else:
        payload["note"] = (
            "No flag found at the standard drop points. Real result, not an error — "
            "map the app first, then try ctf_flag_hunt on any source you download."
        )
    return payload


# ---------------------------------------------------------------------------
# Tool executors (registry-facing)
# ---------------------------------------------------------------------------

async def ctf_flag_hunt_executor(args: dict[str, Any]) -> dict[str, Any]:
    """Local file / directory flag hunt."""
    path = str(args.get("path") or "").strip()
    if not path:
        return {"error": "A 'path' (file or directory) is required."}
    recursive = bool(args.get("recursive", True))
    try:
        max_files = int(args.get("max_files", MAX_FILES))
    except (TypeError, ValueError):
        max_files = MAX_FILES
    max_files = max(1, min(max_files, MAX_FILES))

    report = await asyncio.to_thread(
        scan_path, path, recursive=recursive, max_files=max_files
    )
    return report.to_dict()


async def ctf_web_hunt_executor(args: dict[str, Any]) -> dict[str, Any]:
    """Web-side flag hunt across the standard CTF drop points."""
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return {"error": "A 'url' or 'target' is required."}
    try:
        timeout = float(args.get("timeout", 8))
    except (TypeError, ValueError):
        timeout = 8.0
    timeout = max(1.0, min(timeout, 30.0))

    return await asyncio.to_thread(hunt_web, url, timeout=timeout)
