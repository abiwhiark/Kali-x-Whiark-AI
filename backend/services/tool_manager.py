"""
Kali AI - System Tool Manager
=============================
Knows what is actually installed on this machine, across Kali Linux and Windows,
and installs a missing tool only after the operator says yes.

Three jobs:
  1. Inventory — scan PATH plus the usual install directories for every known
     security tool and report where each binary lives. Everything else found on
     PATH is counted too, so nothing installed is invisible.
  2. Gap analysis — map a user request ("scan this wordpress site") to the tools
     that request needs and say which of them are missing.
  3. Installation — build the right command for the package manager this system
     has (apt, winget, choco, pip, go, cargo, gem), require explicit
     confirmation, run it, then verify the binary appeared on PATH.

Rules that keep this honest and safe:
  * Nothing is installed without ``confirm=True`` from a human.
  * ``sudo`` is never executed for the user. When a plan needs root and we do
    not have it, the exact command is returned for the user to run themselves.
  * A tool that cannot be installed from a package manager returns a manual
    hint instead of a fake success.
  * Success is decided by re-finding the binary on PATH afterwards, never by the
    installer's exit code alone.
"""

from __future__ import annotations

import asyncio
import os
import platform
import shutil
import sys
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

Resolver = Callable[[str], str | None]
ExecFn = Callable[[list[str], int], "asyncio.Future[tuple[int, str, str]]"]


# ---------------------------------------------------------------------------
# Tool catalog
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ToolSpec:
    id: str
    binaries: tuple[str, ...]
    description: str
    category: str
    apt: str = ""
    pip: str = ""
    go: str = ""
    winget: str = ""
    choco: str = ""
    manual: str = ""


CATALOG: tuple[ToolSpec, ...] = (
    # ── network / recon ─────────────────────────────────────────────────────
    ToolSpec("nmap", ("nmap",), "Port, service and OS discovery", "Recon",
             apt="nmap", winget="Insecure.Nmap", choco="nmap"),
    ToolSpec("masscan", ("masscan",), "Very fast port scanner", "Recon", apt="masscan"),
    ToolSpec("netcat", ("nc", "ncat", "netcat"), "Raw TCP/UDP connections and listeners", "Recon",
             apt="netcat-traditional", choco="netcat"),
    ToolSpec("socat", ("socat",), "Bidirectional data relay / tunnels", "Recon", apt="socat"),
    ToolSpec("tcpdump", ("tcpdump",), "Packet capture", "Recon", apt="tcpdump"),
    ToolSpec("tshark", ("tshark",), "Wireshark's command-line analyser", "Recon",
             apt="tshark", winget="WiresharkFoundation.Wireshark", choco="wireshark"),
    ToolSpec("whois", ("whois",), "Domain registration lookup", "Recon", apt="whois"),
    ToolSpec("dig", ("dig",), "DNS queries and zone checks", "Recon", apt="dnsutils"),
    ToolSpec("dnsrecon", ("dnsrecon",), "DNS enumeration", "Recon", apt="dnsrecon"),
    ToolSpec("fierce", ("fierce",), "DNS reconnaissance", "Recon", apt="fierce"),
    ToolSpec("subfinder", ("subfinder",), "Passive subdomain discovery", "Recon",
             apt="subfinder", go="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ToolSpec("amass", ("amass",), "Attack-surface mapping", "Recon", apt="amass"),
    ToolSpec("theharvester", ("theHarvester", "theharvester"), "OSINT emails, hosts and names",
             "Recon", apt="theharvester", pip="theHarvester"),

    # ── web discovery / fingerprinting ──────────────────────────────────────
    ToolSpec("whatweb", ("whatweb",), "Web technology fingerprinter", "Web", apt="whatweb"),
    ToolSpec("gobuster", ("gobuster",), "Directory and DNS brute-forcer", "Web",
             apt="gobuster", go="github.com/OJ/gobuster/v3@latest"),
    ToolSpec("ffuf", ("ffuf",), "Fast web fuzzer", "Web", apt="ffuf",
             go="github.com/ffuf/ffuf/v2@latest"),
    ToolSpec("dirb", ("dirb",), "Web content scanner", "Web", apt="dirb"),
    ToolSpec("feroxbuster", ("feroxbuster",), "Recursive content discovery", "Web",
             apt="feroxbuster"),
    ToolSpec("nikto", ("nikto",), "Web server misconfiguration scanner", "Web", apt="nikto"),
    ToolSpec("nuclei", ("nuclei",), "Template-based CVE / exposure scanner", "Web",
             apt="nuclei", go="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ToolSpec("wpscan", ("wpscan",), "WordPress vulnerability scanner", "Web", apt="wpscan",
             manual="Windows: gem install wpscan (needs Ruby), or run it from WSL/Kali"),
    ToolSpec("zap", ("zap.sh", "zaproxy", "zap"), "OWASP ZAP web app scanner", "Web",
             apt="zaproxy"),
    ToolSpec("mitmproxy", ("mitmproxy", "mitmdump"), "Intercepting HTTP(S) proxy", "Web",
             pip="mitmproxy"),
    ToolSpec("curl", ("curl",), "HTTP client", "Utility", apt="curl",
             winget="cURL.cURL", choco="curl"),
    ToolSpec("openssl", ("openssl",), "TLS inspection and crypto tasks", "Utility",
             apt="openssl", choco="openssl.light"),

    # ── injection / exploitation ────────────────────────────────────────────
    ToolSpec("sqlmap", ("sqlmap",), "SQL injection detection and exploitation", "Exploit",
             apt="sqlmap",
             manual="Windows: run sqlmap from WSL or Kali (git clone --depth 1 "
                    "https://github.com/sqlmapproject/sqlmap, then python sqlmap.py)"),
    ToolSpec("commix", ("commix",), "OS command injection tester", "Exploit", apt="commix",
             manual="Windows: run commix from WSL or Kali (git clone "
                    "https://github.com/commixproject/commix)"),
    ToolSpec("dalfox", ("dalfox",), "XSS scanner", "Exploit", apt="dalfox",
             go="github.com/hahwul/dalfox/v2@latest"),
    ToolSpec("xsstrike", ("xsstrike", "XSStrike"), "XSS fuzzer", "Exploit",
             manual="git clone https://github.com/s0md3v/XSStrike && pip install -r requirements.txt"),
    ToolSpec("metasploit", ("msfconsole",), "Metasploit Framework", "Exploit",
             apt="metasploit-framework",
             manual="Windows: use WSL/Kali; Metasploit has no native Windows package"),
    ToolSpec("msfvenom", ("msfvenom",), "Payload generator (ships with Metasploit)", "Exploit",
             apt="metasploit-framework"),
    ToolSpec("impacket", ("impacket-smbserver", "psexec.py"), "SMB/AD protocol toolkit",
             "Exploit", apt="python3-impacket", pip="impacket"),
    ToolSpec("netexec", ("nxc", "netexec", "crackmapexec"), "Network/AD execution and spray",
             "Exploit", apt="netexec", pip="netexec"),
    ToolSpec("responder", ("Responder.py", "responder"), "LLMNR/NBT-NS poisoning", "Exploit",
             apt="responder"),

    # ── credentials ─────────────────────────────────────────────────────────
    ToolSpec("hydra", ("hydra",), "Online password brute force", "Credentials", apt="hydra",
             manual="Windows: use WSL/Kali (hydra is Linux-only)"),
    ToolSpec("medusa", ("medusa",), "Parallel login brute force", "Credentials", apt="medusa"),
    ToolSpec("john", ("john",), "Offline hash cracking", "Credentials", apt="john"),
    ToolSpec("hashcat", ("hashcat",), "GPU hash cracking", "Credentials", apt="hashcat"),
    ToolSpec("aircrack", ("aircrack-ng",), "Wi-Fi capture and cracking", "Credentials",
             apt="aircrack-ng"),
    ToolSpec("sherlock", ("sherlock",), "Username search across social networks", "Credentials",
             pip="sherlock-project"),

    # ── SMB / directory services ────────────────────────────────────────────
    ToolSpec("enum4linux", ("enum4linux", "enum4linux-ng"), "SMB/Samba enumeration",
             "Windows/AD", apt="enum4linux"),
    ToolSpec("smbclient", ("smbclient",), "SMB share client", "Windows/AD", apt="smbclient"),
    ToolSpec("ldapsearch", ("ldapsearch",), "LDAP queries", "Windows/AD", apt="ldap-utils"),
    ToolSpec("snmpwalk", ("snmpwalk",), "SNMP enumeration", "Windows/AD", apt="snmp"),

    # ── binary / file analysis ──────────────────────────────────────────────
    ToolSpec("binwalk", ("binwalk",), "Firmware and embedded file analysis", "Forensics",
             apt="binwalk"),
    ToolSpec("exiftool", ("exiftool",), "Metadata extraction", "Forensics", apt="libimage-exiftool-perl",
             choco="exiftool"),
    ToolSpec("radare2", ("r2", "radare2"), "Reverse engineering framework", "Forensics",
             apt="radare2"),
    ToolSpec("gdb", ("gdb",), "Debugger", "Forensics", apt="gdb"),
    ToolSpec("strings", ("strings",), "Printable strings from binaries", "Forensics",
             apt="binutils", choco="binutils"),
    ToolSpec("steghide", ("steghide",), "Steganography", "Forensics", apt="steghide"),

    # ── runtime / plumbing ──────────────────────────────────────────────────
    ToolSpec("python3", ("python3", "python"), "Python runtime", "Runtime",
             apt="python3", winget="Python.Python.3.12", choco="python"),
    ToolSpec("pip", ("pip3", "pip"), "Python package installer", "Runtime",
             apt="python3-pip", choco="python"),
    ToolSpec("go", ("go",), "Go toolchain (installs ProjectDiscovery tools)", "Runtime",
             winget="GoLang.Go", choco="golang"),
    ToolSpec("git", ("git",), "Version control / source installs", "Runtime", apt="git",
             winget="Git.Git", choco="git"),
    ToolSpec("docker", ("docker",), "Container runtime for lab targets", "Runtime",
             apt="docker.io", winget="Docker.DockerDesktop", choco="docker-desktop"),
    ToolSpec("node", ("node",), "Node.js runtime", "Runtime", apt="nodejs",
             winget="OpenJS.NodeJS.LTS", choco="nodejs"),
)

CATALOG_BY_ID: dict[str, ToolSpec] = {spec.id: spec for spec in CATALOG}

# Aliases people actually type.
ALIASES = {
    "ncat": "netcat", "nc": "netcat", "netcat-traditional": "netcat",
    "msf": "metasploit", "msfconsole": "metasploit",
    "crackmapexec": "netexec", "nxc": "netexec",
    "zaproxy": "zap", "owasp-zap": "zap",
    "aircrack-ng": "aircrack",
    "theHarvester": "theharvester",
    "python": "python3", "pip3": "pip",
    "r2": "radare2",
    "sherlock-project": "sherlock",
    "enum4linux-ng": "enum4linux",
    "impacket-smbclient": "impacket",
    "wireshark": "tshark", "tcpflow": "tcpdump",
    "dnsutils": "dig",
}

# What a request needs. Matching is on whole words/phrases in the request.
QUERY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "nmap": ("port scan", "portscan", "open ports", "services", "nmap", "network scan",
             "host discovery"),
    "masscan": ("masscan", "fast scan", "whole subnet", "cidr"),
    "nikto": ("nikto", "web server scan", "server misconfiguration", "dangerous files"),
    "whatweb": ("fingerprint", "whatweb", "tech stack", "cms", "what is it running"),
    "nuclei": ("nuclei", "cve", "known vulnerabilities", "templates", "vulnerability scan"),
    "gobuster": ("gobuster", "directory brute", "hidden directories", "content discovery"),
    "ffuf": ("ffuf", "fuzz", "fuzzing"),
    "dirb": ("dirb", "directory listing"),
    "feroxbuster": ("feroxbuster",),
    "wpscan": ("wordpress", "wp site", "wp scan", "plugin vulnerability"),
    "sqlmap": ("sql injection", "sqli", "sqlmap", "database injection"),
    "commix": ("command injection", "rce", "os command"),
    "dalfox": ("xss", "cross site scripting", "cross-site scripting"),
    "xsstrike": ("xsstrike",),
    "zap": ("zap", "owasp zap", "web app scan"),
    "metasploit": ("metasploit", "msf", "exploit module", "meterpreter"),
    "msfvenom": ("payload", "reverse shell payload", "msfvenom"),
    "hydra": ("brute force", "password spray", "hydra", "login cracking"),
    "medusa": ("medusa", "parallel brute"),
    "john": ("john", "crack hash", "password hashes"),
    "hashcat": ("hashcat", "gpu cracking"),
    "aircrack": ("wifi", "wi-fi", "wpa", "handshake"),
    "enum4linux": ("smb enum", "enum4linux", "samba", "shares"),
    "smbclient": ("smb share", "smbclient"),
    "netexec": ("netexec", "crackmapexec", "active directory", "kerberoast"),
    "impacket": ("impacket", "psexec", "secretsdump"),
    "ldapsearch": ("ldap", "ldapsearch"),
    "snmpwalk": ("snmp", "snmpwalk"),
    "subfinder": ("subdomain", "subdomains", "subfinder"),
    "amass": ("amass", "attack surface"),
    "theharvester": ("osint", "emails", "theharvester"),
    "dnsrecon": ("dns enum", "dnsrecon", "zone transfer"),
    "fierce": ("fierce",),
    "dig": ("dns lookup", "dig", "mx record"),
    "whois": ("whois", "domain registration"),
    "tcpdump": ("packet capture", "tcpdump", "sniff traffic"),
    "tshark": ("wireshark", "pcap", "tshark"),
    "netcat": ("netcat", "ncat", "reverse shell listener", "bind shell"),
    "socat": ("socat", "port forward"),
    "binwalk": ("firmware", "binwalk", "extract embedded"),
    "exiftool": ("metadata", "exif", "exiftool"),
    "radare2": ("reverse engineer", "radare2", "disassemble"),
    "gdb": ("gdb", "debug binary"),
    "steghide": ("steganography", "steghide", "hidden in image"),
    "strings": ("strings", "extract strings"),
    "mitmproxy": ("mitm", "intercept traffic", "mitmproxy"),
    "docker": ("docker", "container lab"),
    "go": ("go install", "golang"),
    "git": ("git clone", "clone repo"),
    "node": ("node", "npm"),
    "python3": ("python", "pip install"),
}


# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------

@dataclass
class PlatformInfo:
    os: str                     # "windows" | "linux" | "macos" | other
    distro: str
    elevated: bool
    managers: dict[str, str]    # manager name -> resolved binary

    def to_dict(self) -> dict[str, Any]:
        return {"os": self.os, "distro": self.distro, "elevated": self.elevated,
                "managers": dict(self.managers)}


def _read_distro() -> str:
    if sys.platform.startswith("linux"):
        try:
            with open("/etc/os-release", encoding="utf-8") as handle:
                for line in handle:
                    if line.startswith("PRETTY_NAME="):
                        return line.split("=", 1)[1].strip().strip('"')
        except OSError:
            pass
        return "Linux"
    if sys.platform == "darwin":
        return "macOS"
    if sys.platform.startswith("win"):
        return f"Windows {platform.release()}"
    return platform.system()


def _is_elevated() -> bool:
    if sys.platform.startswith("win"):
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def detect_platform(resolver: Resolver | None = None) -> PlatformInfo:
    resolve = resolver or shutil.which
    if sys.platform.startswith("win"):
        os_name = "windows"
    elif sys.platform == "darwin":
        os_name = "macos"
    elif sys.platform.startswith("linux"):
        os_name = "linux"
    else:
        os_name = platform.system().lower()

    candidates = {
        "apt": ("apt-get", "apt"),
        "dnf": ("dnf",),
        "pacman": ("pacman",),
        "apk": ("apk",),
        "winget": ("winget",),
        "choco": ("choco",),
        "scoop": ("scoop",),
        "pip": ("pip3", "pip"),
        "go": ("go",),
        "cargo": ("cargo",),
        "gem": ("gem",),
    }
    managers: dict[str, str] = {}
    for name, binaries in candidates.items():
        for binary in binaries:
            path = resolve(binary)
            if path:
                managers[name] = path
                break

    return PlatformInfo(os=os_name, distro=_read_distro(), elevated=_is_elevated(),
                        managers=managers)


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

def tool_path(spec: ToolSpec, resolver: Resolver | None = None) -> str:
    resolve = resolver or shutil.which
    for binary in spec.binaries:
        path = resolve(binary)
        if path:
            return path
    return ""


def scan_installed(resolver: Resolver | None = None,
                   specs: Iterable[ToolSpec] | None = None) -> dict[str, dict[str, str]]:
    """Map catalog id -> {binary, path} for every tool present on this system."""
    found: dict[str, dict[str, str]] = {}
    for spec in specs or CATALOG:
        path = tool_path(spec, resolver)
        if path:
            found[spec.id] = {"binary": os.path.basename(path), "path": path}
    return found


def _path_directories() -> list[str]:
    directories = [entry for entry in os.environ.get("PATH", "").split(os.pathsep) if entry]
    home = os.path.expanduser("~")
    extra = [
        "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/snap/bin",
        "/opt", os.path.join(home, ".local", "bin"), os.path.join(home, "go", "bin"),
        os.path.join(home, ".cargo", "bin"),
    ]
    if sys.platform.startswith("win"):
        local = os.environ.get("LOCALAPPDATA", "")
        extra += [
            os.path.join(local, "Programs"),
            os.path.join(local, "Microsoft", "WinGet", "Links"),
            r"C:\Program Files", r"C:\Program Files (x86)",
            os.path.join(home, "scoop", "shims"),
            r"C:\ProgramData\chocolatey\bin",
            os.path.join(home, "go", "bin"),
        ]
    seen: set[str] = set()
    result: list[str] = []
    for directory in directories + extra:
        key = os.path.normcase(os.path.abspath(directory))
        if key not in seen and os.path.isdir(directory):
            seen.add(key)
            result.append(directory)
    return result


def list_system_executables(limit: int = 4000) -> list[str]:
    """Every executable name that is reachable on this machine.

    Used so the tool can tell the operator what the system actually has, not
    only what our catalog happens to know about.
    """
    names: set[str] = set()
    for directory in _path_directories():
        try:
            entries = os.listdir(directory)
        except OSError:
            continue
        for entry in entries:
            if len(names) >= limit:
                break
            full = os.path.join(directory, entry)
            if os.path.isfile(full) and os.access(full, os.X_OK):
                if sys.platform.startswith("win"):
                    stem, extension = os.path.splitext(entry)
                    if extension.lower() in (".exe", ".cmd", ".bat", ".com", ".ps1"):
                        names.add(stem)
                else:
                    names.add(entry)
    return sorted(names)


def inventory(resolver: Resolver | None = None) -> dict[str, Any]:
    """Platform, installed catalog tools, missing catalog tools, PATH summary."""
    resolver = resolver or shutil.which
    info = detect_platform(resolver)
    installed = scan_installed(resolver)
    missing = [spec.id for spec in CATALOG if spec.id not in installed]
    system_binaries = list_system_executables()
    return {
        "platform": info.to_dict(),
        "installed": installed,
        "missing": missing,
        "installed_count": len(installed),
        "catalog_count": len(CATALOG),
        "path_binaries": len(system_binaries),
        "catalog_installed": [
            {"id": spec.id, "category": spec.category, "description": spec.description,
             "path": installed[spec.id]["path"]}
            for spec in CATALOG if spec.id in installed
        ],
        "catalog_missing": [
            {"id": spec.id, "category": spec.category, "description": spec.description}
            for spec in CATALOG if spec.id not in installed
        ],
    }


def resolve_tool_name(name: str) -> str:
    """Turn what the user typed into a catalog id (or '' when unknown)."""
    cleaned = (name or "").strip().lower()
    if cleaned in CATALOG_BY_ID:
        return cleaned
    if cleaned in ALIASES:
        return ALIASES[cleaned]
    for spec in CATALOG:
        if cleaned in {b.lower() for b in spec.binaries}:
            return spec.id
    return ""


# ---------------------------------------------------------------------------
# Gap analysis for a request
# ---------------------------------------------------------------------------

def needs_for_query(query: str) -> list[str]:
    """Catalog ids a request implies, most specific first, de-duplicated."""
    text = f" {(query or '').lower()} "
    scored: list[tuple[int, str]] = []
    for tool_id, keywords in QUERY_KEYWORDS.items():
        hits = sum(1 for keyword in keywords if keyword in text)
        if hits:
            scored.append((hits, tool_id))
    scored.sort(key=lambda item: (-item[0], item[1]))
    ordered: list[str] = []
    for _score, tool_id in scored:
        if tool_id not in ordered:
            ordered.append(tool_id)
    return ordered


def missing_for_query(query: str, resolver: Resolver | None = None) -> dict[str, Any]:
    """Which tools this request needs, which are missing, and whether each is installable."""
    resolver = resolver or shutil.which
    needed = needs_for_query(query)
    installed = scan_installed(resolver)
    missing = [tool_id for tool_id in needed if tool_id not in installed]
    return {
        "query": query,
        "needed": needed,
        "installed": [tool_id for tool_id in needed if tool_id in installed],
        "missing": missing,
        "plans": {tool_id: plan_install(tool_id, resolver=resolver) for tool_id in missing},
    }


# ---------------------------------------------------------------------------
# Installation
# ---------------------------------------------------------------------------

@dataclass
class InstallPlan:
    manager: str
    command: list[str]
    needs_root: bool
    label: str

    def to_dict(self) -> dict[str, Any]:
        return {"manager": self.manager, "command": list(self.command),
                "needs_root": self.needs_root, "label": self.label}


def plan_install(tool_id: str, resolver: Resolver | None = None) -> list[InstallPlan]:
    """Every way this machine could install the tool, best first."""
    resolver = resolver or shutil.which
    spec = CATALOG_BY_ID.get(resolve_tool_name(tool_id))
    if spec is None:
        return []
    info = detect_platform(resolver)
    plans: list[InstallPlan] = []

    if info.os == "windows":
        if "winget" in info.managers and spec.winget:
            plans.append(InstallPlan(
                "winget",
                ["winget", "install", "--id", spec.winget, "-e",
                 "--accept-package-agreements", "--accept-source-agreements"],
                False, f"winget install {spec.winget}",
            ))
        if "choco" in info.managers and spec.choco:
            plans.append(InstallPlan("choco", ["choco", "install", "-y", spec.choco],
                                     False, f"choco install {spec.choco}"))
    else:
        apt_like = info.managers.get("apt")
        if apt_like and spec.apt:
            root = info.elevated
            plans.append(InstallPlan(
                "apt",
                ([] if root else []) + ["apt-get", "install", "-y", spec.apt],
                not root, f"apt-get install {spec.apt}",
            ))
        for manager, binary in (("dnf", "dnf"), ("pacman", "pacman"), ("apk", "apk")):
            if manager not in info.managers or not spec.apt:
                continue
            if manager == "pacman":
                command = ["pacman", "-S", "--noconfirm", spec.apt]
            elif manager == "apk":
                command = ["apk", "add", spec.apt]
            else:
                command = ["dnf", "install", "-y", spec.apt]
            plans.append(InstallPlan(manager, command, not info.elevated,
                                     f"{binary} install {spec.apt}"))

    if "pip" in info.managers and spec.pip:
        pip = info.managers["pip"]
        plans.append(InstallPlan("pip", [pip, "install", spec.pip], False,
                                 f"pip install {spec.pip}"))
    if "go" in info.managers and spec.go:
        plans.append(InstallPlan("go", ["go", "install", spec.go], False,
                                 f"go install {spec.go}"))
    return plans


async def _default_exec(command: list[str], timeout: int) -> tuple[int, str, str]:
    """Run an installer and return (exit code, stdout, stderr)."""
    resolved = command[0]
    if os.sep not in resolved and not (os.altsep and os.altsep in resolved):
        found = shutil.which(resolved)
        if found:
            resolved = found
    try:
        proc = await asyncio.create_subprocess_exec(
            resolved, *command[1:],
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
    except FileNotFoundError:
        return -1, "", f"installer not found: {command[0]}"
    except Exception as exc:  # pragma: no cover - platform specific
        return -1, "", f"{type(exc).__name__}: {exc}"
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        for stream in (proc.stdout, proc.stderr):
            transport = getattr(stream, "transport", None) or getattr(stream, "_transport", None)
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
        return -9, "", f"installer timed out after {timeout}s"
    return (proc.returncode if proc.returncode is not None else -1,
            out.decode("utf-8", errors="replace"), "")


async def install_tool(
    tool_id: str,
    confirm: bool = False,
    resolver: Resolver | None = None,
    exec_fn: ExecFn | None = None,
    timeout: int = 900,
) -> dict[str, Any]:
    """Install one tool, but only after a human confirmed.

    Returns ``status``:
      ``already_installed`` — nothing to do;
      ``needs_confirmation`` — plans are returned, nothing was run;
      ``manual`` — no usable package manager; the hint tells the user what to run;
      ``installed`` — the binary was found on PATH after the installer ran;
      ``failed`` / ``timeout`` — the installer ran but the tool is still missing.
    """
    resolve = resolver or shutil.which
    execute = exec_fn or _default_exec
    tool_id = resolve_tool_name(tool_id)

    spec = CATALOG_BY_ID.get(tool_id)
    if spec is None:
        return {"status": "unknown_tool", "tool": tool_id,
                "error": f"no catalog entry for {tool_id!r}"}

    existing = tool_path(spec, resolve)
    if existing:
        return {"status": "already_installed", "tool": tool_id, "path": existing}

    plans = plan_install(tool_id, resolver=resolve)
    if not plans:
        return {"status": "manual", "tool": tool_id,
                "hint": spec.manual or f"No package manager on this system provides {spec.id}.",
                "plans": []}

    if not confirm:
        return {"status": "needs_confirmation", "tool": tool_id,
                "plans": [plan.to_dict() for plan in plans],
                "hint": spec.manual}

    runnable = [plan for plan in plans if not plan.needs_root]
    if not runnable:
        plan = plans[0]
        return {"status": "manual", "tool": tool_id,
                "hint": ("This needs root and I will not run sudo for you. Run it yourself: "
                         f"sudo {' '.join(plan.command)}"),
                "plans": [plan.to_dict() for plan in plans]}

    plan = runnable[0]
    started = time.monotonic()
    exit_code, stdout, stderr = await execute(plan.command, timeout)
    duration = round(time.monotonic() - started, 1)
    output = (stdout or stderr or "").strip()

    verified = tool_path(CATALOG_BY_ID[tool_id], resolve)
    if verified:
        status = "installed"
    elif exit_code == -9:
        status = "timeout"
    else:
        status = "failed"

    return {
        "status": status,
        "tool": tool_id,
        "plan": plan.to_dict(),
        "backup_plans": [item.to_dict() for item in plans if item is not plan],
        "exit_code": exit_code,
        "duration": duration,
        "output_tail": output[-1200:],
        "path": verified,
        "hint": spec.manual,
        "error": "" if status == "installed" else (
            output[-300:] or f"installer exited {exit_code} and {spec.binaries[0]} is still missing"),
    }


def install_missing(
    tool_ids: Iterable[str],
    confirm: bool = False,
    resolver: Resolver | None = None,
) -> list[dict[str, Any]]:
    """Dry-run view: what installing each missing tool would run (no execution)."""
    return [{"tool": tool_id,
             "plans": [plan.to_dict() for plan in plan_install(tool_id, resolver=resolver)]}
            for tool_id in tool_ids]


def summarise_inventory(data: dict[str, Any]) -> str:
    platform_info = data.get("platform", {})
    managers = ", ".join(sorted(platform_info.get("managers", {}))) or "none detected"
    return (f"{platform_info.get('distro', '?')} ({platform_info.get('os', '?')}), "
            f"package managers: {managers}. "
            f"{data.get('installed_count', 0)}/{data.get('catalog_count', 0)} catalog tools "
            f"installed, {data.get('path_binaries', 0)} executables on PATH.")
