"""Hexstrike-style tool registry — ONE table drives the server and the MCP client.

Each entry: id, category, binary, description, params, argv builder, parser.
The Flask server exposes one route per tool; the MCP client generates one
@mcp.tool() per entry. Adding a tool = adding one dict here. No shell=True.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable


def _lines(out: str) -> dict[str, Any]:
    return {"lines": [l for l in out.splitlines() if l.strip()][:200]}


def _nmap_parse(out: str) -> dict[str, Any]:
    ports = []
    for m in re.finditer(r"^(\d+)/tcp\s+(\w+)\s+(\S+)\s*(.*)$", out, re.M):
        ports.append({"port": int(m.group(1)), "state": m.group(2),
                      "service": m.group(3), "version": m.group(4).strip()})
    return {"open_ports": ports, "raw": out[:2000]}


def _jsonl_parse(out: str) -> dict[str, Any]:
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return {"findings": findings, "count": len(findings)}


def _nikto_parse(out: str) -> dict[str, Any]:
    return {"issues": [l[2:] for l in out.splitlines() if l.startswith("- ")]}


def _gobuster_parse(out: str) -> dict[str, Any]:
    found = re.findall(r"Found:\s+(\S+)\s+\(Status:\s*(\d+)\)", out)
    return {"found": [{"path": p, "status": int(s)} for p, s in found]}


def _ffuf_parse(out: str) -> dict[str, Any]:
    return {"found": re.findall(r"^\[(\w+)\]\s+(\S+)", out, re.M)}


def _sqlmap_parse(out: str) -> dict[str, Any]:
    return {"vulnerable": "is vulnerable" in out.lower() or "injectable" in out.lower(),
            "parameters": re.findall(r"Parameter:\s+(\S+)", out),
            "raw": out[-2000:]}


def _whatweb_parse(out: str) -> dict[str, Any]:
    tech = re.findall(r"\[([^\]]+)\]", out)
    return {"technologies": tech, "raw": out[:2000]}


def _httpx_parse(out: str) -> dict[str, Any]:
    return {"results": [l for l in out.splitlines() if l.startswith("http")]}


def _netexec_parse(out: str) -> dict[str, Any]:
    return {"shares": re.findall(r"^(\S+)\s+DISK\s+.*$", out, re.M), "raw": out[:2000]}


def _enum_parse(out: str) -> dict[str, Any]:
    return {"raw": out[:2000], "lines": out.splitlines()[:100]}


def _hydra_parse(out: str) -> dict[str, Any]:
    return {"credentials": re.findall(r"login:\s*(\S+)\s+password:\s*(\S+)", out)}


def _john_parse(out: str) -> dict[str, Any]:
    return {"cracked": re.findall(r"^(\S+):(\S+)", out, re.M)}


def _hashcat_parse(out: str) -> dict[str, Any]:
    return {"cracked": re.findall(r"^(\S+):(\S+)", out, re.M)}


def _wpscan_parse(out: str) -> dict[str, Any]:
    return {"vulnerabilities": re.findall(r"\[(\d+)\]\s+(\S+)", out), "raw": out[:2000]}


def _generic_parse(out: str) -> dict[str, Any]:
    return {"raw": out[:3000]}


def T(tool_id: str, category: str, binary: str, description: str,
      params: list[str], build: Callable[[dict], list[str]],
      parse: Callable[[str], dict] = _lines, timeout: int = 300,
      version_args: list[str] | None = None) -> dict[str, Any]:
    return {"id": tool_id, "category": category, "binary": binary,
            "description": description, "params": params, "build": build,
            "parse": parse, "timeout": timeout,
            "version_args": version_args or ["--version"]}


TOOLS: dict[str, dict[str, Any]] = {}

def _reg(entry: dict[str, Any]) -> None:
    TOOLS[entry["id"]] = entry

# --- Network ---
_reg(T("nmap", "network", "nmap", "Port scan and service version detection.",
       ["target", "ports", "scan_type"],
       lambda p: ["nmap", p.get("scan_type") or "-sV", "-p", p.get("ports") or "1-1024",
                  "--open", p["target"]], _nmap_parse, timeout=300))
_reg(T("masscan", "network", "masscan", "High-speed internet-scale port scanner.",
       ["target", "ports", "rate"],
       lambda p: ["masscan", p["target"], "-p", p.get("ports") or "1-1024",
                  "--rate", p.get("rate") or "1000"], _lines, timeout=300))
_reg(T("netexec", "network", "netexec", "SMB/WinRM/SSH network enumeration (nxc).",
       ["target", "protocol", "username", "password"],
       lambda p: ["netexec", p.get("protocol") or "smb", p["target"],
                  "-u", p.get("username") or "", "-p", p.get("password") or ""], _netexec_parse, timeout=180))
_reg(T("enum4linux", "network", "enum4linux", "SMB share and user enumeration.",
       ["target"], lambda p: ["enum4linux", "-a", p["target"]], _enum_parse, timeout=180))
_reg(T("smbmap", "network", "smbmap", "SMB share enumeration.",
       ["target", "username", "password"],
       lambda p: ["smbmap", "-H", p["target"], "-u", p.get("username") or "",
                  "-p", p.get("password") or ""], _lines, timeout=120))
_reg(T("nbtscan", "network", "nbtscan", "NetBIOS name scan.",
       ["target"], lambda p: ["nbtscan", p["target"]], _lines, timeout=120))
_reg(T("arp-scan", "network", "arp-scan", "ARP host discovery.",
       ["target"], lambda p: ["arp-scan", p["target"]], _lines, timeout=120))

# --- Recon / OSINT ---
_reg(T("amass", "recon", "amass", "Passive and active subdomain enumeration.",
       ["target", "mode"],
       lambda p: ["amass", p.get("mode") or "enum", "-d", p["target"]], _lines, timeout=300))
_reg(T("fierce", "recon", "fierce", "DNS zone transfer and subdomain brute force.",
       ["target"], lambda p: ["fierce", "--domain", p["target"]], _lines, timeout=180))
_reg(T("dnsenum", "recon", "dnsenum", "DNS enumeration and zone transfer.",
       ["target"], lambda p: ["dnsenum", "--noreverse", p["target"]], _lines, timeout=180))
_reg(T("theharvester", "recon", "theharvester", "Email, subdomain and people OSINT.",
       ["target", "source"],
       lambda p: ["theharvester", "-d", p["target"], "-b", p.get("source") or "bing"],
       _lines, timeout=180))
_reg(T("shodan", "recon", "shodan", "Shodan internet search.",
       ["target"], lambda p: ["shodan", "host", p["target"]], _lines, timeout=120))
_reg(T("censys", "recon", "censys", "Censys host search.",
       ["target"], lambda p: ["censys", "search", p["target"]], _lines, timeout=120))
_reg(T("recon-ng", "recon", "recon-ng", "Modular web recon framework.",
       ["target"], lambda p: ["recon-ng", "--command", f"modules load recon/domains-crt; run"], _lines, timeout=180))
_reg(T("sherlock", "recon", "sherlock", "Username OSINT across social networks.",
       ["target"], lambda p: ["sherlock", p["target"]], _lines, timeout=180))

# --- Web ---
_reg(T("whatweb", "web", "whatweb", "Web technology fingerprinting.",
       ["target"], lambda p: ["whatweb", "--no-errors", p["target"]], _whatweb_parse, timeout=120))
_reg(T("nikto", "web", "nikto", "Web server vulnerability scanner.",
       ["target"], lambda p: ["nikto", "-h", p["target"], "-nointeractive"], _nikto_parse, timeout=300))
_reg(T("nuclei", "web", "nuclei", "Template-based vulnerability scanner (CVE, misconfig).",
       ["target", "severity", "tags"],
       lambda p: ["nuclei", "-u", p["target"], "-jsonl", "-silent",
                  "-severity", p.get("severity") or "low,medium,high,critical"]
                 + (["-tags", p["tags"]] if p.get("tags") else []),
       _jsonl_parse, timeout=600))
_reg(T("gobuster", "web", "gobuster", "Directory and file brute forcing.",
       ["target", "wordlist", "mode"],
       lambda p: ["gobuster", p.get("mode") or "dir", "-u", p["target"],
                  "-w", p.get("wordlist") or "/usr/share/wordlists/dirb/common.txt"],
       _gobuster_parse, timeout=300))
_reg(T("feroxbuster", "web", "feroxbuster", "Content discovery fuzzer.",
       ["target", "wordlist"],
       lambda p: ["feroxbuster", "-u", p["target"],
                  "-w", p.get("wordlist") or "/usr/share/wordlists/dirb/common.txt",
                  "--silent"], _lines, timeout=300))
_reg(T("ffuf", "web", "ffuf", "Fast web fuzzer.",
       ["target", "wordlist"],
       lambda p: ["ffuf", "-u", p["target"] + "/FUZZ",
                  "-w", p.get("wordlist") or "/usr/share/wordlists/dirb/common.txt",
                  "-s"], _ffuf_parse, timeout=300))
_reg(T("dirb", "web", "dirb", "Web content scanner.",
       ["target", "wordlist"],
       lambda p: ["dirb", p["target"],
                  p.get("wordlist") or "/usr/share/wordlists/dirb/common.txt"],
       _lines, timeout=300))
_reg(T("httpx", "web", "httpx", "HTTP probing, tech detection and status checks.",
       ["target"], lambda p: ["httpx", "-u", p["target"], "-silent", "-status-code"], _httpx_parse, timeout=120))
_reg(T("wpscan", "web", "wpscan", "WordPress vulnerability scanner.",
       ["target", "api_token"],
       lambda p: ["wpscan", "--url", p["target"], "--enumerate", "vp,vt"] + (["--api-token", p["api_token"]] if p.get("api_token") else []),
       _wpscan_parse, timeout=600))
_reg(T("sqlmap", "web", "sqlmap", "SQL injection detection and exploitation.",
       ["target", "level", "risk", "dump"],
       lambda p: ["sqlmap", "-u", p["target"], "--batch",
                  "--level", p.get("level") or "1", "--risk", p.get("risk") or "1"]
                 + (["--dump-all"] if p.get("dump") == "true" else []),
       _sqlmap_parse, timeout=600))
_reg(T("wafw00f", "web", "wafw00f", "Web Application Firewall detection.",
       ["target"], lambda p: ["wafw00f", p["target"]], _lines, timeout=120))
_reg(T("wfuzz", "web", "wfuzz", "Web fuzzer.",
       ["target", "wordlist"],
       lambda p: ["wfuzz", "-c", "-z", f"file,{p.get('wordlist') or '/usr/share/wordlists/dirb/common.txt'}",
                  p["target"]], _lines, timeout=300))
_reg(T("commix", "web", "commix", "Command injection detection and exploitation.",
       ["target"], lambda p: ["commix", "--url", p["target"], "--batch"], _lines, timeout=300))

# --- Password / Exploitation ---
_reg(T("hydra", "password", "hydra", "Online password brute forcing.",
       ["target", "service", "username", "wordlist"],
       lambda p: ["hydra", "-l", p.get("username") or "admin", "-P",
                  p.get("wordlist") or "/usr/share/wordlists/rockyou.txt",
                  p.get("service") or "ssh", p["target"]], _hydra_parse, timeout=600))
_reg(T("john", "password", "john", "Offline password cracker.",
       ["target"], lambda p: ["john", p["target"]], _john_parse, timeout=300))
_reg(T("hashcat", "password", "hashcat", "GPU password cracker.",
       ["target", "mode", "wordlist"],
       lambda p: ["hashcat", "-m", p.get("mode") or "0", p["target"],
                  p.get("wordlist") or "/usr/share/wordlists/rockyou.txt"],
       _hashcat_parse, timeout=600))
_reg(T("medusa", "password", "medusa", "Parallel login brute forcer.",
       ["target", "service", "username", "wordlist"],
       lambda p: ["medusa", "-h", p["target"], "-u", p.get("username") or "admin",
                  "-P", p.get("wordlist") or "/usr/share/wordlists/rockyou.txt",
                  "-M", p.get("service") or "ssh"], _lines, timeout=300))
_reg(T("patator", "password", "patator", "Massive parallel brute forcer.",
       ["target", "service"],
       lambda p: ["patator", p.get("service") or "ssh_login", "host=" + p["target"]],
       _lines, timeout=300))
_reg(T("msfconsole", "exploitation", "msfconsole", "Metasploit framework console.",
       ["target", "module"],
       lambda p: ["msfconsole", "-q", "-x",
                  f"use {p.get('module') or 'auxiliary/scanner/portscan/tcp'}; set RHOSTS {p['target']}; run; exit"],
       _lines, timeout=300))
_reg(T("msfvenom", "exploitation", "msfvenom", "Payload generator.",
       ["target", "payload", "format"],
       lambda p: ["msfvenom", "-p", p.get("payload") or "linux/x64/meterpreter/reverse_tcp",
                  f"LHOST={p.get('target') or '127.0.0.1'}", f"LPORT={p.get('port') or '4444'}",
                  "-f", p.get("format") or "elf", "-o", "/tmp/payload"], _lines, timeout=120))

# --- Binary / Forensics / Cloud ---
_reg(T("radare2", "binary", "radare2", "Reverse engineering framework.",
       ["target"], lambda p: ["r2", "-qc", "aaa; afl; q", p["target"]], _lines, timeout=180))
_reg(T("binwalk", "binary", "binwalk", "Firmware / embedded file analysis.",
       ["target"], lambda p: ["binwalk", p["target"]], _lines, timeout=180))
_reg(T("strings", "binary", "strings", "Extract printable strings from a binary.",
       ["target"], lambda p: ["strings", p["target"]], _lines, timeout=60))
_reg(T("objdump", "binary", "objdump", "Disassemble object files.",
       ["target"], lambda p: ["objdump", "-d", p["target"]], _lines, timeout=60))
_reg(T("xxd", "binary", "xxd", "Hex dump a file.",
       ["target"], lambda p: ["xxd", p["target"]], _lines, timeout=60))
_reg(T("exiftool", "forensics", "exiftool", "Metadata extraction.",
       ["target"], lambda p: ["exiftool", p["target"]], _lines, timeout=60))
_reg(T("responder", "network", "responder", "LLMNR/NBT-NS/MDNS poisoner.",
       ["target"], lambda p: ["responder", "-I", p.get("target") or "eth0", "-v"], _lines, timeout=120))

CATEGORIES = sorted({e["category"] for e in TOOLS.values()})