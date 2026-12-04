"""
Kali AI - System Command Executor
===================================
Runs real OS commands (ip a, ipconfig, whoami, ps, netstat, etc.) via
subprocess — just like HexStrike's /api/command endpoint.
No AI hallucination: real output from the real system.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

IS_WINDOWS = platform.system() == "Windows"


@dataclass
class SysCommandResult:
    command: str
    stdout: str
    stderr: str
    exit_code: int
    success: bool
    runtime: float
    error: str = ""

    def to_output(self) -> str:
        """Return clean output for the AI to read."""
        out = self.stdout.strip()
        err = self.stderr.strip()
        if out and err:
            return f"{out}\n\n[stderr]\n{err}"
        return out or err or f"(no output, exit code {self.exit_code})"


# ─── Safe allowlist of OS commands that are always permitted ──────────────────
# These reveal system info without touching any external target
SAFE_SYSTEM_COMMANDS: set[str] = {
    "ip", "ipconfig", "ifconfig", "ip addr", "ip a", "ip link",
    "whoami", "id", "hostname", "uname", "uname -a",
    "ps", "ps aux", "top", "htop",
    "netstat", "netstat -an", "netstat -tulpn", "ss", "ss -tulpn",
    "cat /etc/os-release", "lsb_release", "cat /etc/hostname",
    "df", "df -h", "free", "free -h",
    "env", "printenv", "echo",
    "which", "type", "find", "ls", "dir",
    "ping", "traceroute", "tracert", "nslookup", "dig",
    "arp", "arp -a", "route", "route -n", "ip route",
    "systeminfo",   # Windows
    "ipconfig /all",  # Windows
    "getmac",       # Windows
    "net user", "net localgroup",  # Windows
    "cat /etc/passwd", "cat /etc/shadow",
    "kubectl", "docker", "docker ps",
}


def _is_safe_command(cmd: str) -> bool:
    """Check if command starts with an allowed safe binary."""
    first_token = cmd.strip().split()[0].lower() if cmd.strip() else ""
    safe_binaries = {
        "ip", "ipconfig", "ifconfig", "whoami", "id", "hostname",
        "uname", "ps", "netstat", "ss", "cat", "echo", "which",
        "ping", "traceroute", "tracert", "nslookup", "dig", "arp",
        "route", "df", "free", "env", "printenv", "ls", "dir",
        "find", "getmac", "net", "systeminfo", "kubectl", "docker",
        "lsb_release", "head", "tail", "grep", "wc", "top",
    }
    return first_token in safe_binaries


def _close_pipes(proc: asyncio.subprocess.Process) -> None:
    """Close the pipe transports of a subprocess that will not be read again.

    asyncio exposes no public close() on a Process, so this reaches for the
    transport behind each stream (and the subprocess transport that owns them).
    It must run while the event loop is still alive.
    """
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        transport = getattr(stream, "transport", None) or getattr(stream, "_transport", None)
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()

    parent = getattr(proc, "_transport", None)
    if parent is not None:
        with contextlib.suppress(Exception):
            parent.close()


async def run_system_command(
    command: str,
    timeout: int = 30,
    cwd: str | None = None,
) -> SysCommandResult:
    """
    Execute a real OS command and return its output.
    Used for 'what is my ip', 'show system info', direct terminal commands, etc.
    """
    start = time.monotonic()
    try:
        # Use shell=True for natural command strings (ip a, ipconfig /all, etc.)
        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            stdout = stdout_b.decode("utf-8", errors="replace").strip()
            stderr = stderr_b.decode("utf-8", errors="replace").strip()
            code = proc.returncode or 0
            return SysCommandResult(
                command=command, stdout=stdout, stderr=stderr,
                exit_code=code, success=(code == 0),
                runtime=round(time.monotonic() - start, 2),
            )
        except asyncio.TimeoutError:
            # communicate() was cancelled by the timeout, so nothing will read
            # these pipes again. Close them here, while the loop is alive:
            # leaving them open produced the unraisable "unclosed transport" /
            # "Event loop is closed" errors from BaseSubprocessTransport.__del__.
            # proc.wait() is deliberately not awaited — on Windows it only
            # resolves once every inherited pipe handle closes, so a surviving
            # grandchild would stall the caller for its full runtime.
            proc.kill()
            _close_pipes(proc)
            return SysCommandResult(
                command=command, stdout="", stderr="",
                exit_code=-1, success=False,
                runtime=round(time.monotonic() - start, 2),
                error=f"Command timed out after {timeout}s",
            )
    except Exception as e:
        return SysCommandResult(
            command=command, stdout="", stderr="",
            exit_code=-1, success=False,
            runtime=round(time.monotonic() - start, 2),
            error=str(e),
        )


# ─── Smart OS Query Router ────────────────────────────────────────────────────

def get_ip_command() -> str:
    """Return the right 'get IP' command for this OS."""
    if IS_WINDOWS:
        return "ipconfig"
    if shutil.which("ip"):
        return "ip a"
    return "ifconfig"


def get_whoami_command() -> str:
    if IS_WINDOWS:
        return "whoami /all"
    return "id && whoami"


def get_netstat_command() -> str:
    if IS_WINDOWS:
        return "netstat -an"
    if shutil.which("ss"):
        return "ss -tulpn"
    return "netstat -tulpn"


def get_process_list_command() -> str:
    if IS_WINDOWS:
        return "tasklist"
    return "ps aux"


def get_sysinfo_command() -> str:
    if IS_WINDOWS:
        return "systeminfo"
    return "uname -a && cat /etc/os-release 2>/dev/null || lsb_release -a 2>/dev/null"


# ─── Keyword → Command mapper (for the orchestrator to use) ──────────────────

SYSTEM_QUERY_PATTERNS: list[tuple[list[str], str]] = [
    # IP address queries
    (
        ["what is my ip", "my ip address", "show ip", "ip address", "ipconfig",
         "ip a", "ifconfig", "my local ip", "network ip", "what's my ip",
         "find my ip", "get my ip", "ip addr", "ip info", "network info",
         "show me my ip", "tell me my ip", "give me my ip", "check my ip",
         "current ip", "display ip", "my network ip", "show my ip"],
        get_ip_command(),
    ),
    # Who am I
    (
        ["whoami", "who am i", "current user", "my username", "logged in user",
         "what user", "my user", "who is logged", "current username",
         "what is my username", "my account"],
        get_whoami_command(),
    ),
    # Hostname
    (
        ["hostname", "computer name", "machine name", "system name", "host name"],
        "hostname",
    ),
    # OS info
    (
        ["what os", "operating system", "os version", "system info", "system version",
         "uname", "linux version", "windows version", "kali version", "distro"],
        get_sysinfo_command(),
    ),
    # Open ports / network connections
    (
        ["open ports", "listening ports", "netstat", "network connections",
         "what ports", "active connections", "ss -tulpn", "port list"],
        get_netstat_command(),
    ),
    # Processes
    (
        ["running processes", "process list", "what processes", "ps aux",
         "tasklist", "active processes"],
        get_process_list_command(),
    ),
    # Memory (check before storage so "consuming ram/memory" doesn't hit disk rules)
    (
        ["memory usage", "high memory", "consuming ram", "consuming memory",
         "using ram", "using memory", "ram usage", "free -h", "free memory",
         "how much ram", "memory", "ram"],
        (
            "free -h && echo '\n=== TOP MEMORY PROCESSES ===' && "
            "ps aux --sort=-%mem | head -n 12"
        )
        if not IS_WINDOWS
        else "wmic os get FreePhysicalMemory,TotalVisibleMemorySize",
    ),
    # CPU / high usage processes
    (
        ["high cpu", "consuming cpu", "using cpu", "cpu usage"],
        "ps aux --sort=-%cpu | head -n 15" if not IS_WINDOWS else "tasklist",
    ),
    # Storage / large folder breakdown (run before generic df-only check)
    (
        ["high storage", "consuming high storage", "consuming storage", "consuming space",
         "disk usage", "using space", "taking space", "eating space", "full disk",
         "space hog", "which directory", "which directories", "which folder",
         "which folders", "large files", "big files"],
        (
            "df -h && echo '' && echo '=== LARGEST TOP-LEVEL DIRECTORIES (/) ===' && "
            "timeout 10 du -xh -d 1 / 2>/dev/null | sort -hr | head -n 15; "
            "echo '' && echo '=== LARGEST IN HOME (~) ===' && "
            "timeout 10 du -sh ~/* ~/.[!.]* 2>/dev/null | sort -hr | head -n 15"
        )
        if not IS_WINDOWS
        else "wmic logicaldisk get size,freespace,caption",
    ),
    # Disk summary
    (
        ["disk space", "storage", "df -h", "free disk", "hard disk", "drive space"],
        (
            "df -h && echo '' && echo '=== TOP DIRECTORIES ===' && "
            "timeout 10 du -xh -d 1 / 2>/dev/null | sort -hr | head -n 12"
        )
        if not IS_WINDOWS
        else "wmic logicaldisk get size,freespace,caption",
    ),
    # ARP / local network
    (
        ["arp table", "arp -a", "local hosts", "network hosts", "mac address"],
        "arp -a",
    ),
    # Route / gateway
    (
        ["route", "default gateway", "routing table", "gateway", "ip route"],
        "ip route" if shutil.which("ip") and not IS_WINDOWS else ("route print" if IS_WINDOWS else "route -n"),
    ),
    # DNS
    (
        ["dns", "nslookup", "resolve", "dig", "dns lookup", "name server"],
        "cat /etc/resolv.conf" if not IS_WINDOWS else "ipconfig /all",
    ),
    # Docker
    (
        ["docker ps", "docker containers", "running containers", "docker info"],
        "docker ps" if shutil.which("docker") else "docker not installed",
    ),
]


def detect_system_query(user_input: str) -> str | None:
    """
    If the user is asking about THEIR system (not a conceptual how-to question),
    return the OS command to run. Otherwise return None.
    """
    lower = user_input.lower().strip()
    if lower.startswith(("what is a ", "explain ", "how does ", "how do ", "difference between ", "define ")):
        return None
    for keywords, command in SYSTEM_QUERY_PATTERNS:
        if any(kw in lower for kw in keywords):
            return command
    return None


# ─── Direct Terminal Command Classification & Safety ──────────────────────────

# Commands that rarely begin natural-language English questions/sentences.
_UNAMBIGUOUS_CLI_COMMANDS: set[str] = {
    # Core shell & system utilities
    "ollama", "ls", "ll", "la", "pwd", "whoami", "uname", "hostname",
    "ifconfig", "ipconfig", "ip", "netstat", "ss", "ps", "top", "htop",
    "arp", "route", "traceroute", "tracert", "ping", "dig", "nslookup", "whois",
    "curl", "wget", "git", "python", "python3", "pip", "pip3", "uv",
    "node", "npm", "npx", "docker", "docker-compose", "kubectl", "helm",
    "systemctl", "journalctl", "service", "apt", "apt-get", "apt-cache", "dpkg",
    "snap", "flatpak", "lsblk", "blkid", "fdisk", "mount", "umount",
    "lsof", "fuser", "dmesg", "lsmod", "modprobe", "lspci", "lsusb", "dmidecode",
    "ufw", "iptables", "nft", "ssh", "scp", "sftp", "rsync",
    "nc", "ncat", "netcat", "socat", "tcpdump", "tshark", "wireshark",
    "awk", "sed", "grep", "egrep", "fgrep", "rg", "jq", "yq",
    "tar", "gzip", "gunzip", "zip", "unzip", "7z", "xxd", "hexdump",
    "base64", "md5sum", "sha256sum", "sha1sum", "gpg", "openssl", "ssh-keygen",
    "chmod", "chown", "chgrp", "mkdir", "rmdir", "rm", "cp", "mv", "ln", "touch",
    "cat", "tac", "less", "more", "head", "tail", "wc", "sort", "uniq", "tr", "cut", "tee", "xargs",
    "sudo", "su", "bash", "sh", "zsh", "fish", "pwsh", "powershell", "cmd",
    "tasklist", "systeminfo", "getmac", "netsh", "dir", "cls", "where", "uptime",
    # Kali Linux offensive/security tools (non-AI-wrapped or CLI-heavy)
    "searchsploit", "msfconsole", "msfvenom", "msfdb",
    "ettercap", "bettercap", "responder", "mitmproxy", "proxychains", "proxychains4",
    "openvpn", "wg", "nmcli", "iwconfig",
    "airmon-ng", "airodump-ng", "aireplay-ng", "aircrack-ng", "reaver", "wifite", "kismet",
    "hcxpcapngtool", "hcxdumptool",
    "hashcat", "john", "crunch", "cewl", "cupp", "medusa", "ncrack", "patator",
    "crackmapexec", "nxc", "netexec", "evil-winrm", "smbclient", "smbmap", "rpcclient",
    "enum4linux-ng", "ldapsearch", "kerbrute", "bloodhound-python",
    "commix", "xsstrike", "xssstrike", "ffuf", "feroxbuster", "dirsearch", "wfuzz",
    "assetfinder", "httpx", "naabu", "katana", "gau", "waybackurls",
    "dnsenum", "rustscan", "zmap", "testssl", "testssl.sh", "sslscan",
    "radare2", "r2", "rizin", "gdb", "objdump", "readelf", "strace", "ltrace",
    "binwalk", "exiftool", "steghide", "stegseek", "zsteg", "foremost", "scalpel", "volatility",
    "burpsuite", "zaproxy",
}

# Security tools that also have natural-language AI scan prompts in README (e.g. "nmap scan on ...").
# When invoked with CLI flags or pipes/paths they run directly in the shell; otherwise AI handles them.
_AI_WRAPPED_KALI_TOOLS: set[str] = {
    "nmap", "nikto", "gobuster", "dirb", "whatweb", "nuclei",
    "sqlmap", "wpscan", "hydra", "subfinder", "amass", "fierce",
    "dnsrecon", "masscan", "enum4linux", "sslyze",
}

# Commands that overlap with common English words (only treat as CLI when syntax is clearly shell-like).
# NOTE: "test", "check", "find" are intentionally excluded — they are in _NATURAL_LANGUAGE_STARTERS
# and must NOT trigger shell routing for natural-language pentest requests like
# "test for sql injection on ..." or "check for vulnerabilities on ...".
_ENGLISH_WORD_COMMANDS: set[str] = {
    "who", "id", "host", "file", "time", "watch", "man",
    "sleep", "kill", "free", "df", "du", "env", "stat", "make", "date",
    "users", "groups", "which", "whereis", "type", "read", "write",
}

_BARE_STATUS_COMMANDS: set[str] = {
    "id", "df", "free", "env", "date", "uptime", "pwd", "ls", "ll", "la",
    "dir", "whoami", "hostname", "uname", "ifconfig", "ipconfig", "netstat",
    "ps", "arp", "systeminfo", "tasklist", "getmac", "git",
}

_NATURAL_LANGUAGE_STARTERS: set[str] = {
    "what", "who", "where", "when", "why", "how", "which",
    "can", "could", "would", "should", "will", "do", "does", "did",
    "is", "are", "was", "were", "have", "has", "had",
    "please", "explain", "describe", "tell", "write", "create", "generate",
    "check", "test", "find", "help", "show", "list", "make", "run",
    "start", "stop", "open", "read", "get", "set", "give", "compare",
    "hi", "hello", "hey", "scan", "audit", "enumerate", "brute", "crack",
    "browse", "zap",
}

_ENGLISH_FILLER_WORDS: set[str] = {
    "is", "are", "was", "were", "the", "a", "an", "for", "of", "with",
    "about", "my", "your", "me", "you", "to", "in", "on", "please",
    "this", "that", "it", "should", "would", "could", "can", "u",
}

_SHELL_OPERATORS_RE = re.compile(r"(?:\|\||&&|\||>>|>|<|;)")

_INTERACTIVE_BINARIES: set[str] = {
    "vim", "vi", "nano", "emacs", "pico", "ed",
    "top", "htop", "btop", "less", "more", "man",
    "ssh", "sftp", "ftp", "telnet", "sudo", "su",
    "bash", "sh", "zsh", "fish", "pwsh", "cmd",
    "tmux", "screen", "gdb", "radare2", "r2",
    "msfconsole", "ettercap", "kismet",
}

_DANGEROUS_AI_PATTERNS: list[tuple[str, str]] = [
    (r"(?:^|[;&|\s])rm\s+-[^\s]*r[^\s]*f[^\s]*\s+/(?:\s|$|\*)", "Refusing destructive recursive deletion of root filesystem."),
    (r"(?:^|[;&|\s])rm\s+-[^\s]*f[^\s]*r[^\s]*\s+/(?:\s|$|\*)", "Refusing destructive recursive deletion of root filesystem."),
    (r"(?:^|[;&|\s])mkfs(?:\.\w+)?\s+", "Refusing filesystem format command (mkfs)."),
    (r"(?:^|[;&|\s])dd\s+.*\bof=/dev/(?:sd|hd|nvme|vd|mmcblk)", "Refusing raw disk write command (dd to block device)."),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:", "Refusing fork bomb pattern."),
    (r"(?:^|[;&|\s])(?:shutdown|reboot|poweroff|halt)(?:\s|$)", "Refusing system power/reboot command from AI tool."),
]


def is_dangerous_ai_command(command: str) -> tuple[bool, str]:
    """Check whether an AI-generated command matches catastrophic destructive patterns."""
    cmd = (command or "").strip()
    if not cmd:
        return True, "Empty command."
    for pattern, reason in _DANGEROUS_AI_PATTERNS:
        if re.search(pattern, cmd, re.IGNORECASE):
            return True, reason
    return False, ""


def _split_tokens_safe(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _has_cli_syntax(tokens: list[str], raw: str) -> bool:
    """Return True if arguments look like CLI flags, paths, targets, or shell pipelines."""
    if _SHELL_OPERATORS_RE.search(raw):
        return True
    for tok in tokens[1:]:
        if tok.startswith("-") and len(tok) >= 2:
            return True
        if tok.startswith(("/", "./", "../", "~/", "~\\")):
            return True
        if "\\" in tok or "=" in tok:
            return True
        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?$", tok):
            return True
        if tok.startswith(("http://", "https://")):
            return True
        if re.search(r"\.[a-zA-Z0-9]{1,8}$", tok) and not tok.endswith("?"):
            return True
    return False


def is_direct_shell_command(user_input: str) -> tuple[bool, str]:
    """
    Determine if user_input should execute directly as a local/Kali terminal command.
    Returns (True, command_to_run) or (False, "").

    Explicit prefixes ('!cmd', '$ cmd', '/sh cmd', '/exec cmd') always execute.
    Natural-language questions and README AI scan commands ('nmap scan on ...')
    are preserved for the AI orchestrator.
    """
    raw = (user_input or "").strip()
    if not raw:
        return False, ""

    # 1. Explicit shell escape prefixes
    if raw.startswith("!") and len(raw) > 1:
        return True, raw[1:].strip()
    if raw.startswith("$ ") and len(raw) > 2:
        return True, raw[2:].strip()
    for prefix in ("/sh ", "/exec ", "/bash "):
        if raw.lower().startswith(prefix) and len(raw) > len(prefix):
            return True, raw[len(prefix):].strip()

    # Questions ending in '?' without shell operators are conversational
    if raw.endswith("?") and not _SHELL_OPERATORS_RE.search(raw):
        return False, ""

    tokens = _split_tokens_safe(raw)
    if not tokens:
        return False, ""

    first_raw = tokens[0]
    first = Path(first_raw).name.lower() if ("/" in first_raw or "\\" in first_raw) else first_raw.lower()
    lower_words = {t.lower() for t in tokens[1:]}
    has_cli = _has_cli_syntax(tokens, raw)

    # 2. Explicit relative/absolute executable path (./script.sh, /usr/bin/id)
    if first_raw.startswith(("./", "../", "/", "~/")) or re.match(r"^[a-zA-Z]:\\", first_raw):
        return True, raw

    # 3. AI-wrapped Kali tools: execute directly if invoked as real CLI (single token,
    #    flags like -sV/--dbs, shell pipes/redirects, or clean `<tool> <target>`),
    #    while preserving README natural-language prompts like 'nmap scan on 192.168.1.1'.
    if first in _AI_WRAPPED_KALI_TOOLS:
        if len(tokens) == 1:
            return True, raw
        has_flags_or_pipes = bool(_SHELL_OPERATORS_RE.search(raw)) or any(
            t.startswith("-") and len(t) >= 2 for t in tokens[1:]
        )
        if has_flags_or_pipes:
            return True, raw
        if any(w in lower_words for w in ("scan", "on", "against", "target", "brute", "check", "assess", "audit", "find")):
            return False, ""
        # e.g. "nmap 127.0.0.1" or "gobuster dir http://..."
        if has_cli or (len(tokens) <= 3 and not (lower_words & _ENGLISH_FILLER_WORDS)):
            return True, raw
        return False, ""

    # 4. English-word commands (who, id, find, host, file, test, man, which, ...)
    if first in _ENGLISH_WORD_COMMANDS:
        if len(tokens) == 1 and first in _BARE_STATUS_COMMANDS:
            return True, raw
        if first in ("which", "whereis", "man") and len(tokens) == 2 and not tokens[1].endswith("?"):
            return True, raw
        if first == "kill" and len(tokens) >= 2 and (tokens[-1].lstrip("-").isdigit() or has_cli):
            return True, raw
        if first == "sleep" and len(tokens) == 2 and tokens[1].replace(".", "", 1).isdigit():
            return True, raw
        if has_cli and not (lower_words & {"is", "are", "was", "were", "can", "could", "should", "what", "how"}):
            return True, raw
        return False, ""

    # 5. Unambiguous CLI / Kali binaries (ollama, ls, cat, ip, ss, python3, searchsploit, ...)
    if first in _UNAMBIGUOUS_CLI_COMMANDS:
        if len(tokens) == 1:
            matched = first in _BARE_STATUS_COMMANDS or first in {
                "ollama", "htop", "top", "bash", "sh", "zsh", "fish",
                "msfconsole", "searchsploit", "ss", "route", "lsof", "dmesg", "lsblk",
                "lsusb", "lspci", "docker", "kubectl", "systemctl",
            }
            return (True, raw) if matched else (False, "")
        # Guard against rare prose like "cat is cute" or "git is a tool"
        if first in ("cat", "head", "tail", "grep", "rm", "cp", "mv", "touch", "mkdir", "rmdir"):
            if has_cli or _SHELL_OPERATORS_RE.search(raw):
                return True, raw
            # Single filename/arg like "cat hosts" or "mkdir testdir" (exists or no filler words)
            if len(tokens) == 2 and tokens[1].lower() not in _ENGLISH_FILLER_WORDS:
                return True, raw
            return False, ""
        if not has_cli and (lower_words & {"is", "are", "was", "were", "means", "mean"}):
            return False, ""
        return True, raw

    # 6. Any other binary installed on PATH (provided it doesn't start like English prose)
    if first not in _NATURAL_LANGUAGE_STARTERS and shutil.which(first_raw):
        if len(tokens) == 1 or has_cli or (len(tokens) <= 4 and not (lower_words & _ENGLISH_FILLER_WORDS)):
            return True, raw

    return False, ""


def is_interactive_command(command: str) -> bool:
    """Return True if the command typically requires an interactive TTY (editors, shells, etc.)."""
    tokens = _split_tokens_safe(command.strip())
    if not tokens:
        return False
    first = Path(tokens[0]).name.lower()
    if first in ("sudo", "su") and len(tokens) > 1:
        # sudo <interactive> or password prompt
        return True
    if first == "ollama" and len(tokens) >= 2 and tokens[1].lower() == "run":
        return True
    if first == "msfconsole":
        return "-r" not in tokens and "-x" not in tokens
    if first in ("python", "python3") and len(tokens) == 1:
        return True
    return first in _INTERACTIVE_BINARIES
