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
import hashlib
import io
import logging
import math
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

MAX_SCAN_BYTES = 4 * 1024 * 1024   # per-file ceiling
MAX_FILES = 400                    # per-directory-scan ceiling
MAX_RESULTS = 50                   # reported flags ceiling
MAX_B64_CANDIDATES = 200
MAX_DECODE_DEPTH = 3               # chained encoding unwind depth
MAX_ZIP_MEMBERS = 50               # zip-bomb guard: max entries inspected
MAX_ZIP_MEMBER_BYTES = 2 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 10 * 1024 * 1024
MAX_WEB_CRAWL_PAGES = 10           # shallow same-origin crawl budget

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

_B64_RE = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")
_B32_RE = re.compile(r"\b[A-Z2-7]{16,}={0,6}\b")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_SPACED_HEX_RE = re.compile(r"\b(?:(?:0x)?[0-9a-fA-F]{2}[\s,:;-]+){7,}(?:0x)?[0-9a-fA-F]{2}\b")
_BINARY_RE = re.compile(r"\b(?:[01]{8}[\s,]+){5,}[01]{8}\b")
_DECIMAL_RE = re.compile(r"\b(?:(?:[3-9]\d|1[01]\d|12[0-6])[\s,]+){7,}(?:[3-9]\d|1[01]\d|12[0-6])\b")
_URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){2,}")
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_PRINTABLE_STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
_HREF_SRC_RE = re.compile(
    r"""(?:href|src)\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_HASH_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
_HASH_SHA1_RE = re.compile(r"\b[0-9a-fA-F]{40}\b")
_HASH_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")

# Common magic bytes for pure-Python file identification & embedded-file detection.
_MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE/Windows executable"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image"),
    (b"GIF89a", "GIF image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP/JAR/APK archive"),
    (b"\x1f\x8b\x08", "GZIP archive"),
    (b"BZh", "BZIP2 archive"),
    (b"\xfd7zXZ\x00", "XZ archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"\xd4\xc3\xb2\xa1", "PCAP capture (LE)"),
    (b"\xa1\xb2\xc3\xd4", "PCAP capture (BE)"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG capture"),
    (b"RIFF", "RIFF/WAV/AVI/WEBP media"),
)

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


def _caesar_shift(text: str, shift: int) -> str:
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _mostly_printable(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return (printable / len(text)) >= 0.75


def _single_pass_decodes(text: str) -> Iterable[tuple[str, str]]:
    """Yield one-step decoded candidates (decoded_text, method_label)."""
    # URL encoding
    if _URL_ENC_RE.search(text):
        unquoted = urllib.parse.unquote(text)
        if unquoted != text:
            yield unquoted, "url"

    # base64 (standard and URL-safe)
    for idx, candidate in enumerate(_B64_RE.finditer(text)):
        if idx >= MAX_B64_CANDIDATES:
            break
        blob = candidate.group(0)
        if len(blob) < 12:
            continue
        padded = blob + "=" * (-len(blob) % 4)
        try:
            if "-" in blob or "_" in blob:
                raw = base64.urlsafe_b64decode(padded)
            else:
                raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        decoded = raw.decode("utf-8", errors="ignore")
        if _mostly_printable(decoded) and len(decoded) >= 4:
            yield decoded, "base64"

    # base32
    for idx, candidate in enumerate(_B32_RE.finditer(text)):
        if idx >= MAX_B64_CANDIDATES:
            break
        blob = candidate.group(0)
        padded = blob + "=" * (-len(blob) % 8)
        try:
            raw = base64.b32decode(padded, casefold=False)
        except (binascii.Error, ValueError):
            continue
        decoded = raw.decode("utf-8", errors="ignore")
        if _mostly_printable(decoded) and len(decoded) >= 4:
            yield decoded, "base32"

    # contiguous hex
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
        if _mostly_printable(decoded) and len(decoded) >= 4:
            yield decoded, "hex"

    # spaced / 0x-prefixed hex
    for idx, candidate in enumerate(_SPACED_HEX_RE.finditer(text)):
        if idx >= MAX_B64_CANDIDATES:
            break
        cleaned = re.sub(r"0x|[\s,:;-]+", "", candidate.group(0), flags=re.IGNORECASE)
        if len(cleaned) % 2:
            continue
        try:
            decoded = bytes.fromhex(cleaned).decode("utf-8", errors="ignore")
        except ValueError:
            continue
        if _mostly_printable(decoded) and len(decoded) >= 4:
            yield decoded, "hex"

    # binary 8-bit ASCII
    for idx, candidate in enumerate(_BINARY_RE.finditer(text)):
        if idx >= 50:
            break
        octets = re.findall(r"[01]{8}", candidate.group(0))
        try:
            decoded = bytes(int(o, 2) for o in octets).decode("utf-8", errors="ignore")
        except ValueError:
            continue
        if _mostly_printable(decoded) and len(decoded) >= 4:
            yield decoded, "binary"

    # decimal ASCII byte codes
    for idx, candidate in enumerate(_DECIMAL_RE.finditer(text)):
        if idx >= 50:
            break
        nums = [int(n) for n in re.findall(r"\d+", candidate.group(0))]
        if all(32 <= n <= 126 for n in nums):
            decoded = bytes(nums).decode("ascii", errors="ignore")
            if len(decoded) >= 4:
                yield decoded, "decimal"

    # ROT13 (checked first) & remaining Caesar shifts (1..25, gated to NAMED_PREFIXES)
    yield codecs.encode(text, "rot13"), "rot13"
    if "{" in text and "}" in text:
        for shift in range(1, 26):
            if shift == 13:
                continue
            yield _caesar_shift(text, shift), f"caesar+{shift}"


def _decode_variants(text: str, max_depth: int = MAX_DECODE_DEPTH) -> Iterable[tuple[str, str]]:
    """Yield decoded views of *text*, unwinding chained encodings up to *max_depth*."""
    visited: set[str] = {text}
    frontier: list[tuple[str, str, int]] = [(text, "", 0)]
    yielded = 0
    max_yields = 600

    while frontier and yielded < max_yields:
        current, chain, depth = frontier.pop(0)
        if depth >= max_depth:
            continue
        for decoded, method in _single_pass_decodes(current):
            if not decoded or decoded in visited:
                continue
            # Do not recursively re-decode arbitrary Caesar shifts (avoids blowup).
            new_chain = f"{chain}->{method}" if chain else method
            yielded += 1
            if "{" in decoded:
                yield decoded, new_chain
            if (
                depth + 1 < max_depth
                and not method.startswith("caesar")
                and method != "rot13"
                and len(decoded) <= 16_384
            ):
                visited.add(decoded)
                frontier.append((decoded, new_chain, depth + 1))
            if yielded >= max_yields:
                break


def find_flags(
    text: str,
    source: str = "<text>",
    *,
    decode: bool = False,
    max_depth: int = MAX_DECODE_DEPTH,
) -> list[FlagHit]:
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
            # ROT13 / Caesar turn ordinary words into other ordinary words, so
            # only accept shifted output when it decodes to a known flag prefix.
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
        for decoded, via in _decode_variants(text, max_depth=max_depth):
            needs_named = via == "rot13" or "caesar" in via or via.endswith("->rot13")
            _collect(decoded, via, require_named=needs_named)
            if len(hits) >= MAX_RESULTS:
                break
    return hits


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


def _extract_printable_strings(raw: bytes, min_len: int = 6) -> str:
    """Extract printable ASCII runs from binary bytes (pure-Python `strings`)."""
    pattern = _PRINTABLE_STR_RE if min_len == 6 else re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
    return "\n".join(m.decode("ascii", errors="ignore") for m in pattern.findall(raw))


def _scan_zip_bytes(raw: bytes, source: str, *, decode: bool = True) -> list[FlagHit]:
    """Safely inspect members inside a ZIP archive (with zip-bomb ceilings)."""
    hits: list[FlagHit] = []
    seen: set[str] = set()
    total_read = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for info in zf.infolist()[:MAX_ZIP_MEMBERS]:
                if info.is_dir() or info.flag_bits & 0x1:
                    continue
                if info.file_size > MAX_ZIP_MEMBER_BYTES:
                    continue
                if total_read + info.file_size > MAX_ZIP_TOTAL_BYTES:
                    break
                try:
                    data = zf.read(info.filename)[:MAX_ZIP_MEMBER_BYTES]
                except Exception:
                    continue
                total_read += len(data)
                member_text = (
                    _extract_printable_strings(data)
                    if b"\x00" in data[:8192]
                    else data.decode("utf-8", errors="replace")
                )
                for hit in find_flags(member_text, source=f"{source}!/{info.filename}", decode=decode):
                    if hit.flag not in seen:
                        seen.add(hit.flag)
                        hits.append(hit)
                        if len(hits) >= MAX_RESULTS:
                            return hits
    except (zipfile.BadZipFile, OSError, ValueError):
        return []
    return hits


def _scan_file_bytes(entry: Path, *, scan_binaries: bool = False) -> tuple[bool, list[FlagHit], str]:
    """Return (was_scanned, hits, skip_reason) for a single file path."""
    try:
        if entry.stat().st_size > MAX_SCAN_BYTES:
            return False, [], "binary-or-oversized-or-unreadable"
        raw = entry.read_bytes()[:MAX_SCAN_BYTES]
    except (OSError, PermissionError):
        return False, [], "binary-or-oversized-or-unreadable"

    is_binary = b"\x00" in raw[:8192]
    if is_binary and not scan_binaries:
        return False, [], "binary-or-oversized-or-unreadable"

    hits: list[FlagHit] = []
    if raw[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)):
                valid_zip = True
        except (zipfile.BadZipFile, OSError, ValueError):
            valid_zip = False
        if valid_zip:
            hits.extend(_scan_zip_bytes(raw, source=str(entry), decode=True))
            return True, hits, ""
    if is_binary:
        text = _extract_printable_strings(raw)
        for hit in find_flags(text, source=f"{entry} [strings]", decode=True):
            if hit.flag not in {h.flag for h in hits}:
                hits.append(hit)
    else:
        text = raw.decode("utf-8", errors="replace")
        hits.extend(find_flags(text, source=str(entry), decode=True))
    return True, hits, ""


def scan_path(
    path: str,
    *,
    recursive: bool = True,
    max_files: int = MAX_FILES,
    scan_binaries: bool = False,
) -> ScanReport:
    """Scan a file or directory for flags. Never raises for bad paths.

    Set ``scan_binaries=True`` to also extract printable ASCII strings from
    binaries (PNG/JPEG/PDF/ELF/PCAP/SQLite) and inspect ZIP archive members.
    """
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
        scanned, hits, reason = _scan_file_bytes(root, scan_binaries=scan_binaries)
        if not scanned:
            report._skip(reason)
            return report
        report.files_scanned = 1
        report.flags = hits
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
            scanned, hits, reason = _scan_file_bytes(entry, scan_binaries=scan_binaries)
            if not scanned:
                report._skip(reason)
                continue
            report.files_scanned += 1
            for hit in hits:
                report.flags.append(hit)
            if len(report.flags) >= MAX_RESULTS:
                break
    except (OSError, PermissionError) as exc:
        report.error = f"Directory scan error: {exc}"

    return report


# ---------------------------------------------------------------------------
# Web hunting
# ---------------------------------------------------------------------------

def _http_get_raw(url: str, timeout: float) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "KaliAI-CTF/1.0 (+authorized-testing)",
            "Accept": "*/*",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read(MAX_SCAN_BYTES)
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_SCAN_BYTES)
        except Exception:  # pragma: no cover - defensive
            raw = b""
        return exc.code, dict(exc.headers or {}), raw


def _http_get(url: str, timeout: float) -> tuple[int, dict[str, str], str]:
    status, headers, raw = _http_get_raw(url, timeout)
    return status, headers, raw.decode("utf-8", errors="replace")


def hunt_web(
    url: str,
    *,
    timeout: float = 8.0,
    paths: Iterable[str] | None = None,
    crawl: bool = True,
    max_crawl_pages: int = MAX_WEB_CRAWL_PAGES,
) -> dict[str, Any]:
    """Probe *url* for flags in pages, JS, ZIP downloads, comments and headers.

    Includes decoded header scanning (base64/base32/hex/URL/ROT13/chained) and
    shallow same-origin crawling of links and ``<script src=...>`` assets.
    """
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
    seen_flags: set[str] = set()
    visited_urls: set[str] = set()
    crawl_queue: list[str] = []

    def _add_hit(hit: FlagHit) -> None:
        if hit.flag not in seen_flags:
            seen_flags.add(hit.flag)
            flags.append(hit)

    def _process_url(probe_url: str, rel_label: str, *, allow_enqueue: bool) -> None:
        if probe_url in visited_urls:
            return
        visited_urls.add(probe_url)
        try:
            status, headers, raw = _http_get_raw(probe_url, timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            probes.append({"path": rel_label, "url": probe_url, "error": str(exc)})
            return

        content_type = next(
            (v.lower() for k, v in headers.items() if k.lower() == "content-type"),
            "",
        )
        is_zip = raw[:4] == b"PK\x03\x04" or "application/zip" in content_type
        is_binary = b"\x00" in raw[:8192]
        body = (
            _extract_printable_strings(raw)
            if is_binary
            else raw.decode("utf-8", errors="replace")
        )
        probes.append({"path": rel_label, "url": probe_url, "status": status, "bytes": len(raw)})

        if is_zip:
            try:
                with zipfile.ZipFile(io.BytesIO(raw)):
                    valid_zip = True
            except (zipfile.BadZipFile, OSError, ValueError):
                valid_zip = False
            if valid_zip:
                for hit in _scan_zip_bytes(raw, source=probe_url, decode=True):
                    _add_hit(hit)
            else:
                for hit in find_flags(body, source=probe_url, decode=True):
                    _add_hit(hit)
        else:
            for hit in find_flags(body, source=probe_url, decode=True):
                _add_hit(hit)

        # Decode headers too (catches base64/hex/url-encoded flags in X-Flag, Set-Cookie, ...).
        for name, value in headers.items():
            for hit in find_flags(value, source=f"{probe_url} [header {name}]", decode=True):
                _add_hit(hit)

        if not is_binary:
            for match in _COMMENT_RE.finditer(body):
                text = match.group(1).strip()
                if text and len(comments) < 20:
                    comments.append({"url": probe_url, "comment": text[:400]})
            if allow_enqueue and status == 200 and len(crawl_queue) < max_crawl_pages:
                for link_match in _HREF_SRC_RE.finditer(body):
                    raw_link = link_match.group(1).strip()
                    if raw_link.startswith(("javascript:", "mailto:", "data:")):
                        continue
                    abs_link = urllib.parse.urljoin(probe_url, raw_link)
                    lp = urllib.parse.urlparse(abs_link)
                    if lp.netloc == parsed.netloc and lp.scheme in ("http", "https"):
                        clean_url = f"{lp.scheme}://{lp.netloc}{lp.path or '/'}" + (
                            f"?{lp.query}" if lp.query else ""
                        )
                        if clean_url not in visited_urls and clean_url not in crawl_queue:
                            crawl_queue.append(clean_url)
                            if len(crawl_queue) >= max_crawl_pages:
                                break

    for rel in (paths or WEB_PATHS):
        probe_url = base + rel if rel.startswith("/") else rel
        _process_url(probe_url, rel, allow_enqueue=crawl)

    if crawl:
        for next_url in crawl_queue[:max_crawl_pages]:
            rel_label = urllib.parse.urlparse(next_url).path or "/"
            _process_url(next_url, rel_label, allow_enqueue=False)

    payload: dict[str, Any] = {
        "url": target,
        "flags": [hit.to_dict() for hit in flags],
        "flag_count": len(flags),
        "comments": comments,
        "crawled_extra": len(crawl_queue[:max_crawl_pages]) if crawl else 0,
        "probes": probes,
    }
    if flags:
        payload["evidence"] = [f"{hit.flag}  ({hit.via}, {hit.source})" for hit in flags]
    else:
        payload["note"] = (
            "No flag found at the standard drop points or crawled pages. Real result, not an error — "
            "try ctf_triage on any downloaded challenge files or inspect deeper app endpoints."
        )
    return payload


# ---------------------------------------------------------------------------
# Multi-step CTF triage (file type, entropy, embedded magics, tool plan)
# ---------------------------------------------------------------------------

def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return round(
        -sum((c / total) * math.log2(c / total) for c in counts if c > 0),
        3,
    )


def _identify_file_type(raw: bytes, path: Path) -> str:
    for magic, label in _MAGIC_SIGNATURES:
        if raw.startswith(magic):
            return label
    if b"\x00" not in raw[:8192]:
        suffix = path.suffix.lower()
        return f"Text ({suffix})" if suffix else "Plain text / script"
    return "Unknown binary"


def _find_embedded_signatures(raw: bytes, max_hits: int = 12) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    # Skip offset 0 (the file's own header) and look for appended/embedded artifacts.
    check_magics = (
        (b"PK\x03\x04", "ZIP archive"),
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\x7fELF", "ELF binary"),
        (b"%PDF-", "PDF document"),
        (b"\x1f\x8b\x08", "GZIP archive"),
    )
    for magic, label in check_magics:
        start = 4
        while len(hits) < max_hits:
            pos = raw.find(magic, start)
            if pos == -1:
                break
            hits.append({"offset": pos, "type": label})
            start = pos + len(magic)
    return sorted(hits, key=lambda h: h["offset"])


def _triage_recommendations(file_type: str, entropy: float, embedded: list[dict[str, Any]]) -> list[dict[str, Any]]:
    lower = file_type.lower()
    suggested: list[tuple[str, str]] = []
    if "elf" in lower or "pe/windows" in lower:
        suggested = [
            ("checksec", "Check binary protections (NX, PIE, canary, RELRO)"),
            ("strings", "Extract printable strings and clues"),
            ("radare2", "Disassemble / inspect functions"),
            ("gdb", "Dynamic debugging"),
            ("ghidra", "Full decompilation"),
        ]
    elif "png" in lower or "jpeg" in lower or "gif" in lower:
        suggested = [
            ("exiftool", "Inspect EXIF/metadata comments"),
            ("zsteg", "Check LSB steganography (PNG/BMP)"),
            ("steghide", "Check passphrase-protected hidden payloads (JPEG/WAV)"),
            ("binwalk", "Extract appended/embedded files"),
        ]
    elif "pcap" in lower:
        suggested = [
            ("tshark", "Inspect streams, HTTP/DNS traffic, and exported objects"),
            ("strings", "Quick text search across captured packets"),
        ]
    elif "zip" in lower or "rar" in lower or "gzip" in lower:
        suggested = [
            ("fcrackzip", "Audit weak archive passwords (if encrypted)"),
            ("binwalk", "Inspect nested archives/files"),
        ]
    elif "pdf" in lower:
        suggested = [
            ("exiftool", "Inspect PDF metadata"),
            ("pdfcrack", "Audit weak PDF passwords (if encrypted)"),
        ]
    else:
        suggested = [
            ("strings", "Search for readable clues"),
            ("exiftool", "Check embedded metadata"),
            ("binwalk", "Check for embedded files"),
        ]
    if embedded and all(t != "binwalk" for t, _ in suggested):
        suggested.append(("binwalk", "Embedded signatures detected — carve/extract them"))
    if entropy >= 7.2:
        suggested.append(("hashid", "High entropy — likely compressed, packed, or encrypted"))

    plan: list[dict[str, Any]] = []
    for tool, reason in suggested:
        plan.append({
            "tool": tool,
            "reason": reason,
            "installed": bool(shutil.which(tool)),
        })
    return plan


def triage_challenge(path: str) -> dict[str, Any]:
    """Perform safe multi-step local CTF triage on a file or directory."""
    target = Path(path).expanduser()
    if not target.exists():
        return {"path": path, "error": f"Path does not exist: {target}"}

    flag_report = scan_path(str(target), recursive=True, scan_binaries=True)
    result: dict[str, Any] = {
        "path": str(target),
        "flags": [h.to_dict() for h in flag_report.flags],
        "flag_count": len(flag_report.flags),
        "files_scanned": flag_report.files_scanned,
    }
    if target.is_file():
        try:
            raw = target.read_bytes()[:MAX_SCAN_BYTES]
        except OSError as exc:
            result["error"] = f"Cannot read file: {exc}"
            return result
        file_type = _identify_file_type(raw, target)
        entropy = _shannon_entropy(raw)
        embedded = _find_embedded_signatures(raw)
        text_view = _extract_printable_strings(raw) if b"\x00" in raw[:8192] else raw.decode("utf-8", errors="replace")
        clues = {
            "jwt_tokens": _JWT_RE.findall(text_view)[:5],
            "md5_candidates": _HASH_MD5_RE.findall(text_view)[:5],
            "sha1_candidates": _HASH_SHA1_RE.findall(text_view)[:5],
            "sha256_candidates": _HASH_SHA256_RE.findall(text_view)[:5],
            "base64_candidates": [m.group(0)[:80] for m in list(_B64_RE.finditer(text_view))[:5]],
        }
        result.update({
            "file_type": file_type,
            "size_bytes": target.stat().st_size,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "entropy": entropy,
            "high_entropy": entropy >= 7.2,
            "embedded_signatures": embedded,
            "clues": {k: v for k, v in clues.items() if v},
            "recommended_next_steps": _triage_recommendations(file_type, entropy, embedded),
        })
    else:
        result["recommended_next_steps"] = [
            {"tool": "discover_kali_tools", "reason": "Find installed forensics/RE/crypto tools for specific challenge files", "installed": True},
        ]
    return result


# ---------------------------------------------------------------------------
# Tool executors (registry-facing)
# ---------------------------------------------------------------------------

async def ctf_flag_hunt_executor(args: dict[str, Any]) -> dict[str, Any]:
    """Local file / directory flag hunt (supports binary strings, ZIPs & chained decoding)."""
    path = str(args.get("path") or "").strip()
    if not path:
        return {"error": "A 'path' (file or directory) is required."}
    recursive = bool(args.get("recursive", True))
    scan_binaries = bool(args.get("scan_binaries", True))
    try:
        max_files = int(args.get("max_files", MAX_FILES))
    except (TypeError, ValueError):
        max_files = MAX_FILES
    max_files = max(1, min(max_files, MAX_FILES))

    report = await asyncio.to_thread(
        scan_path, path, recursive=recursive, max_files=max_files, scan_binaries=scan_binaries
    )
    return report.to_dict()


async def ctf_web_hunt_executor(args: dict[str, Any]) -> dict[str, Any]:
    """Web-side flag hunt across drop points, headers (decoded), crawled links, JS & ZIPs."""
    url = str(args.get("url") or args.get("target") or "").strip()
    if not url:
        return {"error": "A 'url' or 'target' is required."}
    crawl = bool(args.get("crawl", True))
    try:
        timeout = float(args.get("timeout", 8))
    except (TypeError, ValueError):
        timeout = 8.0
    timeout = max(1.0, min(timeout, 30.0))

    return await asyncio.to_thread(hunt_web, url, timeout=timeout, crawl=crawl)


async def ctf_triage_executor(args: dict[str, Any]) -> dict[str, Any]:
    """Multi-step CTF challenge file/folder triage with magic bytes, entropy & tool plan."""
    path = str(args.get("path") or "").strip()
    if not path:
        return {"error": "A 'path' (file or directory) is required."}
    return await asyncio.to_thread(triage_challenge, path)
