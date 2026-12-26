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
import re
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
    gem: str = ""
    cargo: str = ""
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

    # ── DNS / recon (extended) ──────────────────────────────────────────────
    ToolSpec("dnsenum", ("dnsenum",), "DNS records, zone transfer and brute force", "Recon",
             apt="dnsenum"),
    ToolSpec("dnsx", ("dnsx",), "Fast DNS resolver and probe", "Recon", apt="dnsx",
             go="github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    ToolSpec("assetfinder", ("assetfinder",), "Related domains and subdomains", "Recon",
             apt="assetfinder", go="github.com/tomnomnom/assetfinder@latest"),
    ToolSpec("findomain", ("findomain",), "Subdomain discovery from certificate feeds", "Recon",
             apt="findomain"),
    ToolSpec("httpx", ("httpx",), "HTTP probe: status, title, tech, TLS, CDN", "Recon",
             apt="httpx-toolkit", go="github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ToolSpec("naabu", ("naabu",), "Fast SYN/CONNECT port scanner", "Recon", apt="naabu",
             go="github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
    ToolSpec("hping3", ("hping3",), "Custom TCP/IP packets, firewall testing", "Recon",
             apt="hping3"),
    ToolSpec("zmap", ("zmap",), "Single-packet internet-wide scanner", "Recon", apt="zmap"),

    # ── pivoting / traffic ──────────────────────────────────────────────────
    ToolSpec("proxychains", ("proxychains4", "proxychains"), "Route any tool through proxies",
             "Utility", apt="proxychains4"),
    ToolSpec("chisel", ("chisel",), "HTTP tunnelling for pivoting", "Utility",
             go="github.com/jpillora/chisel@latest"),
    ToolSpec("sshuttle", ("sshuttle",), "Transparent VPN-like proxy over SSH", "Utility",
             apt="sshuttle", pip="sshuttle"),
    ToolSpec("bettercap", ("bettercap",), "MITM, ARP/DNS spoofing and network recon", "Exploit",
             apt="bettercap"),
    ToolSpec("ettercap", ("ettercap",), "Classic MITM and protocol dissection", "Exploit",
             apt="ettercap-text-only"),
    ToolSpec("dsniff", ("arpspoof", "dnsspoof"), "ARP/DNS spoofing toolkit", "Exploit",
             apt="dsniff"),

    # ── web (extended) ──────────────────────────────────────────────────────
    ToolSpec("wafw00f", ("wafw00f",), "Detect and fingerprint web application firewalls",
             "Web", apt="wafw00f", pip="wafw00f"),
    ToolSpec("dirsearch", ("dirsearch",), "Web path brute-forcer", "Web", pip="dirsearch"),
    ToolSpec("arjun", ("arjun",), "HTTP parameter discovery", "Web", pip="arjun"),
    ToolSpec("katana", ("katana",), "Crawler that finds endpoints and parameters", "Web",
             apt="katana", go="github.com/projectdiscovery/katana/cmd/katana@latest"),
    ToolSpec("gau", ("gau",), "Known URLs from AlienVault, Wayback, Common Crawl", "Web",
             apt="gau", go="github.com/lc/gau/v2/cmd/gau@latest"),
    ToolSpec("waybackurls", ("waybackurls",), "Archived URLs for one host", "Web",
             go="github.com/tomnomnom/waybackurls@latest"),
    ToolSpec("gowitness", ("gowitness",), "Headless screenshots of every host found", "Web",
             go="github.com/sensepost/gowitness@latest"),
    ToolSpec("eyewitness", ("eyewitness",), "Screenshot and report web targets", "Web",
             apt="eyewitness"),
    ToolSpec("testssl", ("testssl.sh", "testssl"), "Deep TLS/SSL configuration audit", "SSL",
             apt="testssl.sh"),
    ToolSpec("sslscan", ("sslscan",), "Fast SSL cipher and protocol enumeration", "SSL",
             apt="sslscan"),
    ToolSpec("sslyze", ("sslyze",), "TLS audit: Heartbleed, ROBOT, weak ciphers", "SSL",
             pip="sslyze"),
    ToolSpec("joomscan", ("joomscan",), "Joomla vulnerability scanner", "Web", apt="joomscan"),
    ToolSpec("droopescan", ("droopescan",), "Drupal/SilverStripe/WordPress scanner", "Web",
             pip="droopescan"),
    ToolSpec("wapiti", ("wapiti",), "Black-box web application scanner", "Web",
             apt="wapiti", pip="wapiti3"),
    ToolSpec("wfuzz", ("wfuzz", "Wfuzz"), "Web fuzzer for paths, parameters and auth", "Web",
             apt="wfuzz", pip="wfuzz"),

    # ── payload / exploit discovery ─────────────────────────────────────────
    ToolSpec("searchsploit", ("searchsploit",), "Offline Exploit-DB search", "Exploit",
             apt="exploitdb"),
    ToolSpec("ghauri", ("ghauri",), "SQL injection scanner/exploiter (sqlmap alternative)",
             "Exploit", pip="ghauri"),
    ToolSpec("kerbrute", ("kerbrute",), "Kerberos user enumeration and spraying", "Exploit",
             go="github.com/ropnop/kerbrute@latest"),
    ToolSpec("certipy", ("certipy", "certipy-ad"), "AD Certificate Services abuse", "Exploit",
             pip="certipy-ad"),
    ToolSpec("evil-winrm", ("evil-winrm",), "WinRM shell for Windows hosts", "Exploit",
             gem="evil-winrm"),
    ToolSpec("smbmap", ("smbmap",), "SMB share permissions across hosts", "Windows/AD",
             apt="smbmap"),
    ToolSpec("rpcclient", ("rpcclient",), "MS-RPC enumeration", "Windows/AD",
             apt="samba-common-bin"),
    ToolSpec("xfreerdp", ("xfreerdp", "xfreerdp3"), "RDP client for checked credentials",
             "Windows/AD", apt="freerdp3-x11"),

    # ── credentials (extended) ──────────────────────────────────────────────
    ToolSpec("ncrack", ("ncrack",), "Network authentication cracking", "Credentials",
             apt="ncrack"),
    ToolSpec("patator", ("patator",), "Multi-protocol brute forcer", "Credentials",
             apt="patator", pip="patator"),
    ToolSpec("crunch", ("crunch",), "Wordlist generator", "Credentials", apt="crunch"),
    ToolSpec("cewl", ("cewl",), "Wordlist from words on a target site", "Credentials",
             apt="cewl"),
    ToolSpec("hashid", ("hashid",), "Identify a hash type", "Credentials", pip="hashid"),
    ToolSpec("wifite", ("wifite",), "Automated Wi-Fi attack tool", "Credentials",
             apt="wifite"),
    ToolSpec("reaver", ("reaver",), "WPS PIN attack", "Credentials", apt="reaver"),
    ToolSpec("kismet", ("kismet",), "Wireless detector, sniffer and IDS", "Credentials",
             apt="kismet"),
    ToolSpec("mdk4", ("mdk4",), "Wi-Fi denial-of-service testing", "Credentials", apt="mdk4"),

    # ── service enumeration ─────────────────────────────────────────────────
    ToolSpec("onesixtyone", ("onesixtyone",), "Fast SNMP community string scanner",
             "Windows/AD", apt="onesixtyone"),
    ToolSpec("smtp-user-enum", ("smtp-user-enum",), "SMTP user enumeration", "Windows/AD",
             apt="smtp-user-enum"),
    ToolSpec("ssh-audit", ("ssh-audit",), "SSH server configuration audit", "Windows/AD",
             pip="ssh-audit"),

    # ── source / secret analysis ────────────────────────────────────────────
    ToolSpec("gitleaks", ("gitleaks",), "Hard-coded secrets in git repositories", "Forensics",
             apt="gitleaks", go="github.com/gitleaks/gitleaks/v8@latest"),
    ToolSpec("trufflehog", ("trufflehog",), "Verified secret discovery", "Forensics",
             apt="trufflehog", go="github.com/trufflesecurity/trufflehog/v3@latest"),
    ToolSpec("checksec", ("checksec",), "Binary hardening: NX, PIE, canary, RELRO", "Forensics",
             apt="checksec"),

    # ── binary / forensics (extended) ───────────────────────────────────────
    ToolSpec("rizin", ("rizin", "rz-bin"), "Reverse engineering framework (radare2 fork)",
             "Forensics", apt="rizin"),
    ToolSpec("ghidra", ("ghidra", "analyzeHeadless"), "NSA decompiler and analyser", "Forensics",
             apt="ghidra"),
    ToolSpec("ropper", ("ropper",), "ROP gadget finder and chain builder", "Forensics",
             pip="ropper"),
    ToolSpec("ropgadget", ("ROPgadget", "ropgadget"), "ROP/JOP gadget search", "Forensics",
             pip="ROPgadget"),
    ToolSpec("volatility3", ("vol", "volatility3", "vol.py"), "Memory forensics framework",
             "Forensics", pip="volatility3"),
    ToolSpec("zsteg", ("zsteg",), "LSB steganography in PNG/BMP", "Forensics", gem="zsteg"),
    ToolSpec("foremost", ("foremost",), "Carve files from disk images", "Forensics",
             apt="foremost"),
    ToolSpec("scalpel", ("scalpel",), "Fast file carver", "Forensics", apt="scalpel"),
    ToolSpec("bulk-extractor", ("bulk_extractor",), "Extract emails, URLs, cards from images",
             "Forensics", apt="bulk-extractor"),
    ToolSpec("sleuthkit", ("fls", "mmls", "icat"), "Filesystem forensics toolkit", "Forensics",
             apt="sleuthkit"),
    ToolSpec("fcrackzip", ("fcrackzip",), "ZIP password cracking", "Credentials",
             apt="fcrackzip"),
    ToolSpec("pdfcrack", ("pdfcrack",), "PDF password cracking", "Credentials", apt="pdfcrack"),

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
    "exploitdb": "searchsploit", "volatility": "volatility3", "vol": "volatility3",
    "testssl.sh": "testssl", "arpspoof": "dsniff", "dnsspoof": "dsniff",
    "certipy-ad": "certipy", "httpx-toolkit": "httpx", "rz-bin": "rizin",
    "samba-common-bin": "rpcclient", "freerdp3-x11": "xfreerdp",
    "proxychains4": "proxychains", "bulk_extractor": "bulk-extractor",
    "ettercap-text-only": "ettercap", "wapiti3": "wapiti",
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
    "dnsenum": ("dnsenum", "zone transfer enum"),
    "dnsx": ("dnsx",),
    "assetfinder": ("assetfinder", "related domains"),
    "findomain": ("findomain",),
    "httpx": ("httpx", "probe http", "http probe"),
    "naabu": ("naabu", "fast port scan"),
    "hping3": ("hping", "craft packet", "firewall test"),
    "zmap": ("zmap",),
    "proxychains": ("proxychains", "pivot through proxy"),
    "chisel": ("chisel", "pivot", "tunnel through http"),
    "sshuttle": ("sshuttle", "tunnel over ssh"),
    "bettercap": ("bettercap", "mitm", "arp spoof"),
    "ettercap": ("ettercap", "man in the middle"),
    "dsniff": ("dsniff", "dns spoof", "arp spoofing"),
    "wafw00f": ("waf", "wafw00f", "firewall detection"),
    "dirsearch": ("dirsearch", "brute force directories"),
    "arjun": ("arjun", "parameter discovery", "hidden parameters"),
    "katana": ("katana", "crawl", "crawler", "spider"),
    "gau": ("gau", "archived urls", "wayback"),
    "waybackurls": ("waybackurls", "wayback machine urls"),
    "gowitness": ("gowitness", "screenshots of hosts"),
    "eyewitness": ("eyewitness", "screenshot the site"),
    "testssl": ("testssl", "tls audit", "cipher audit"),
    "sslscan": ("sslscan", "ssl ciphers"),
    "sslyze": ("sslyze", "heartbleed", "robot attack"),
    "joomscan": ("joomla", "joomscan"),
    "droopescan": ("drupal", "droopescan", "silverstripe"),
    "wapiti": ("wapiti",),
    "wfuzz": ("wfuzz", "web fuzz"),
    "searchsploit": ("searchsploit", "exploit-db", "exploit db", "public exploit"),
    "ghauri": ("ghauri",),
    "kerbrute": ("kerbrute", "kerberos spray", "as-rep"),
    "certipy": ("certipy", "adcs", "certificate template"),
    "evil-winrm": ("evil-winrm", "winrm shell"),
    "smbmap": ("smbmap", "share permissions"),
    "rpcclient": ("rpcclient", "rpc enum"),
    "xfreerdp": ("rdp client", "xfreerdp", "remote desktop login"),
    "ncrack": ("ncrack",),
    "patator": ("patator",),
    "crunch": ("crunch", "wordlist generator"),
    "cewl": ("cewl", "wordlist from site"),
    "hashid": ("hashid", "identify hash"),
    "wifite": ("wifite",),
    "reaver": ("reaver", "wps pin"),
    "kismet": ("kismet",),
    "mdk4": ("mdk4", "wifi deauth"),
    "onesixtyone": ("onesixtyone", "snmp community"),
    "smtp-user-enum": ("smtp user enum", "smtp enumeration"),
    "ssh-audit": ("ssh-audit", "ssh config audit"),
    "gitleaks": ("gitleaks", "secrets in git", "leaked key"),
    "trufflehog": ("trufflehog", "verified secret"),
    "checksec": ("checksec", "pie", "nx enabled", "relro"),
    "rizin": ("rizin",),
    "ghidra": ("ghidra", "decompile"),
    "ropper": ("ropper", "gadget"),
    "ropgadget": ("ropgadget", "rop chain"),
    "volatility3": ("volatility", "memory dump", "memory forensics"),
    "zsteg": ("zsteg", "lsb", "stego png"),
    "foremost": ("foremost", "carve"),
    "scalpel": ("scalpel",),
    "bulk-extractor": ("bulk extractor", "bulk_extractor"),
    "sleuthkit": ("sleuthkit", "mmls", "fls", "disk image"),
    "fcrackzip": ("zip password", "fcrackzip", "crack zip"),
    "pdfcrack": ("pdf password", "pdfcrack"),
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


def _search_install_dirs(binaries: Iterable[str]) -> str:
    """Look for a binary in the usual install roots when it is not on PATH.

    winget/choco installs (Wireshark, Nmap, Burp, ...) often land in a directory
    that only appears on PATH after a new shell or a reboot. Without this, a real
    install would be reported as a failure. Only used to verify an install that
    just ran — never to decide whether a tool exists up front.
    """
    roots: list[str] = []
    if sys.platform.startswith("win"):
        local = os.environ.get("LOCALAPPDATA", "")
        program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        roots = [
            os.path.join(local, "Programs") if local else "",
            os.path.join(local, "Microsoft", "WinGet", "Packages") if local else "",
            r"C:\ProgramData\chocolatey\bin",
            program_files,
            program_files_x86,
            program_files + r"\Wireshark" if program_files else "",
            program_files + r"\Nmap" if program_files else "",
        ]
    else:
        roots = [os.path.expanduser("~/.local/bin"), "/usr/local/bin", "/opt"]

    names = [name for name in binaries if name]
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for name in names:
            for candidate in (name, f"{name}.exe"):
                direct = os.path.join(root, candidate)
                if os.path.isfile(direct):
                    return direct
        try:
            entries = os.listdir(root)[:400]
        except OSError:
            continue
        for entry in entries:
            vendor = os.path.join(root, entry)
            if not os.path.isdir(vendor):
                continue
            for sub in ("", "bin"):
                base = os.path.join(vendor, sub) if sub else vendor
                for name in names:
                    for candidate in (name, f"{name}.exe"):
                        found = os.path.join(base, candidate)
                        if os.path.isfile(found):
                            return found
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
        "/usr/local/bin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/sbin", "/sbin",
        "/snap/bin", "/opt", os.path.join(home, ".local", "bin"), os.path.join(home, "go", "bin"),
        os.path.join(home, ".cargo", "bin"), "/root/go/bin",
    ]
    # Include /opt/<tool>/bin directories common on Kali Linux installs.
    if os.path.isdir("/opt"):
        try:
            for entry in os.listdir("/opt")[:200]:
                candidate = os.path.join("/opt", entry, "bin")
                if os.path.isdir(candidate):
                    extra.append(candidate)
        except OSError:
            pass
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


def list_system_executables(limit: int = 20000) -> list[str]:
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


_DPKG_DESC_CACHE: dict[str, str] | None = None


def _get_dpkg_descriptions() -> dict[str, str]:
    """Best-effort cached package summary map on Debian/Kali Linux (empty elsewhere)."""
    global _DPKG_DESC_CACHE
    if _DPKG_DESC_CACHE is not None:
        return _DPKG_DESC_CACHE
    if not sys.platform.startswith("linux") or not shutil.which("dpkg-query"):
        _DPKG_DESC_CACHE = {}
        return _DPKG_DESC_CACHE
    import subprocess
    desc_map: dict[str, str] = {}
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${binary:Summary}\n"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "\t" in line:
                    pkg, summary = line.split("\t", 1)
                    pkg_clean = pkg.strip().lower()
                    if pkg_clean and summary.strip():
                        desc_map[pkg_clean] = summary.strip()
    except Exception:
        pass
    _DPKG_DESC_CACHE = desc_map
    return desc_map


def discover_all_installed_tools(
    query: str = "",
    limit: int = 100,
    resolver: Resolver | None = None,
) -> dict[str, Any]:
    """Discover ALL installed tools on this machine (catalogued + uncatalogued Kali binaries).

    Safe, read-only discovery: lets the operator and AI see every executable really
    present on PATH / Kali tool directories with package descriptions when available.
    """
    resolve = resolver or shutil.which
    q = (query or "").strip().lower()
    terms = [t for t in re.split(r"\s+", q) if t]

    installed_catalog = scan_installed(resolve)
    catalog_bin_names: set[str] = set()
    for spec in CATALOG:
        for b in spec.binaries:
            catalog_bin_names.add(b.lower())

    results: list[dict[str, str]] = []
    # 1. Catalogued tools first (rich metadata)
    for spec in CATALOG:
        if spec.id not in installed_catalog:
            continue
        entry = {
            "name": spec.id,
            "binary": installed_catalog[spec.id]["binary"],
            "path": installed_catalog[spec.id]["path"],
            "category": spec.category,
            "description": spec.description,
            "source": "catalog",
        }
        haystack = f"{entry['name']} {entry['binary']} {entry['category']} {entry['description']}".lower()
        if not terms or all(term in haystack for term in terms):
            results.append(entry)

    # 2. All other installed executables on PATH / Kali directories
    dpkg_desc = _get_dpkg_descriptions()
    system_bins = list_system_executables()
    for binary in system_bins:
        if binary.lower() in catalog_bin_names:
            continue
        desc = dpkg_desc.get(binary.lower(), "")
        haystack = f"{binary} {desc}".lower()
        if terms and not all(term in haystack for term in terms):
            continue
        if len(results) >= max(limit, 1):
            break
        resolved_path = resolve(binary) or ""
        results.append({
            "name": binary,
            "binary": binary,
            "path": resolved_path,
            "category": "System/Kali",
            "description": desc or "Installed system executable",
            "source": "system",
        })

    total_catalog_installed = len(installed_catalog)
    return {
        "query": query,
        "total_path_executables": len(system_bins),
        "total_catalog_installed": total_catalog_installed,
        "returned_count": len(results[:limit]),
        "tools": results[:limit],
    }


async def inspect_tool_help(tool_name: str, timeout: int = 5) -> dict[str, Any]:
    """Safely inspect `--help` (or `-h`) output for an installed binary on PATH."""
    from backend.services.process_runner import run_argv

    name = (tool_name or "").strip()
    if not name or not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", name):
        return {"success": False, "tool": name, "error": "Invalid tool binary name."}

    # Allow catalog ids/aliases to resolve to the real binary name.
    resolved_id = resolve_tool_name(name)
    candidates = list(CATALOG_BY_ID[resolved_id].binaries) if resolved_id else [name]
    binary_path = ""
    binary_name = name
    for cand in candidates:
        found = shutil.which(cand)
        if found:
            binary_path = found
            binary_name = cand
            break
    if not binary_path:
        return {"success": False, "tool": name, "error": f"Tool '{name}' is not installed on PATH."}

    for flag in ("--help", "-h"):
        res = await run_argv([binary_path, flag], timeout=max(1, min(timeout, 15)))
        combined = (res.stdout or res.stderr or "").strip()
        if combined and not res.timed_out:
            return {
                "success": True,
                "tool": binary_name,
                "path": binary_path,
                "flag": flag,
                "help": combined[:6000],
            }
    return {
        "success": False,
        "tool": binary_name,
        "path": binary_path,
        "error": f"No help output returned by '{binary_name}' (--help / -h).",
    }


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


def _generic_plans(package: str, info: PlatformInfo) -> list[InstallPlan]:
    """Install commands for a package that is not in the catalog.

    Lets "install <anything>" work for tools we never catalogued. The name is
    validated and passed as one argv element, so it can never become shell syntax.
    """
    name = (package or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9@._+-]{0,63}", name):
        return []
    plans: list[InstallPlan] = []
    if info.os == "windows":
        if "winget" in info.managers:
            plans.append(InstallPlan(
                "winget",
                ["winget", "install", "--accept-package-agreements",
                 "--accept-source-agreements", name],
                False, f"winget install {name}",
            ))
        if "choco" in info.managers:
            plans.append(InstallPlan("choco", ["choco", "install", "-y", name], False,
                                     f"choco install {name}"))
        return plans
    if "apt" in info.managers:
        plans.append(InstallPlan("apt", ["apt-get", "install", "-y", name],
                                 not info.elevated, f"apt-get install {name}"))
    for manager, command in (
        ("dnf", ["dnf", "install", "-y", name]),
        ("pacman", ["pacman", "-S", "--noconfirm", name]),
        ("apk", ["apk", "add", name]),
    ):
        if manager in info.managers:
            plans.append(InstallPlan(manager, command, not info.elevated,
                                     f"{manager} install {name}"))
    return plans


def plan_install(tool_id: str, resolver: Resolver | None = None) -> list[InstallPlan]:
    """Every way this machine could install the tool, best first."""
    resolver = resolver or shutil.which
    info = detect_platform(resolver)
    spec = CATALOG_BY_ID.get(resolve_tool_name(tool_id))
    if spec is None:
        return _generic_plans(tool_id, info)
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
    if "gem" in info.managers and spec.gem:
        plans.append(InstallPlan("gem", ["gem", "install", spec.gem], False,
                                 f"gem install {spec.gem}"))
    if "cargo" in info.managers and spec.cargo:
        plans.append(InstallPlan("cargo", ["cargo", "install", spec.cargo], False,
                                 f"cargo install {spec.cargo}"))
    return plans


async def _default_exec(command: list[str], timeout: int) -> tuple[int, str, str]:
    """Run an installer and return (exit code, stdout, stderr)."""
    from backend.services.process_runner import run_argv

    res = await run_argv(command, timeout=timeout)
    if res.error and res.exit_code == -1 and "binary not found" in res.error:
        return -1, "", f"installer not found: {command[0]}"
    if res.timed_out:
        return -9, "", f"installer timed out after {timeout}s"
    combined = (res.stdout + ("\n" + res.stderr if res.stderr else "")).strip()
    return res.exit_code, combined, ""


def search_catalog(query: str, limit: int = 12) -> list[ToolSpec]:
    """Catalog entries matching a word or phrase (id, description, category)."""
    words = [word for word in re.split(r"[^a-z0-9.-]+", (query or "").lower()) if len(word) > 2]
    if not words:
        return []
    scored: list[tuple[int, ToolSpec]] = []
    for spec in CATALOG:
        haystack = f"{spec.id} {spec.category} {spec.description} {' '.join(spec.binaries)}".lower()
        hits = sum(1 for word in words if word in haystack)
        if hits:
            scored.append((hits, spec))
    scored.sort(key=lambda item: -item[0])
    return [spec for _hits, spec in scored[:limit]]


async def _install_generic(
    package: str,
    *,
    confirm: bool,
    resolve: Resolver,
    execute: ExecFn,
    timeout: int,
) -> dict[str, Any]:
    """Install a package that has no catalog entry ("install <anything>")."""
    name = (package or "").strip()
    if not name:
        return {"status": "unknown_tool", "tool": name, "error": "no tool name given"}

    def _find() -> str | None:
        found = resolve(name)
        if not found and sys.platform.startswith("win"):
            found = resolve(f"{name}.exe")
        return found

    existing = _find() or _search_install_dirs([name])
    if existing:
        return {"status": "already_installed", "tool": name, "path": existing,
                "on_path": bool(_find())}

    plans = _generic_plans(name, detect_platform(resolve))
    if not plans:
        return {"status": "manual", "tool": name, "plans": [],
                "hint": (f"No package manager on this machine can install {name!r}. "
                         "On Windows, Linux-only tools need WSL or a Kali VM.")}
    if not confirm:
        return {"status": "needs_confirmation", "tool": name,
                "plans": [plan.to_dict() for plan in plans], "hint": ""}

    runnable = [plan for plan in plans if not plan.needs_root]
    if not runnable:
        plan = plans[0]
        return {"status": "manual", "tool": name,
                "hint": ("This needs root and I will not run sudo for you. Run it yourself: "
                         f"sudo {' '.join(plan.command)}"),
                "plans": [plan.to_dict() for plan in plans]}

    plan = runnable[0]
    started = time.monotonic()
    exit_code, stdout, stderr = await execute(plan.command, timeout)
    duration = round(time.monotonic() - started, 1)
    output = (stdout or stderr or "").strip()

    verified = _find() or _search_install_dirs([name])
    if verified:
        status = "installed"
    elif exit_code == -9:
        status = "timeout"
    elif exit_code == 0:
        # The installer said it worked, but the binary is not on PATH yet. Never
        # report a success we did not verify.
        status = "installed_unverified"
    else:
        status = "failed"

    return {
        "status": status,
        "tool": name,
        "plan": plan.to_dict(),
        "backup_plans": [item.to_dict() for item in plans if item is not plan],
        "exit_code": exit_code,
        "duration": duration,
        "output_tail": output[-1200:],
        "path": verified or "",
        "hint": "" if status == "installed" else (
            "The installer reported success but the command is not on PATH yet. "
            "Open a new shell, or check where the package installed its binary."
            if status == "installed_unverified" else ""),
        "error": "" if status in ("installed", "installed_unverified") else (
            output[-300:] or f"installer exited {exit_code} and {name} is still missing"),
    }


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
    requested = (tool_id or "").strip()
    tool_id = resolve_tool_name(requested)

    spec = CATALOG_BY_ID.get(tool_id)
    if spec is None:
        return await _install_generic(requested, confirm=confirm, resolve=resolve,
                                      execute=execute, timeout=timeout)

    existing = tool_path(spec, resolve)
    if existing:
        return {"status": "already_installed", "tool": tool_id, "path": existing,
                "on_path": True}

    # Installed by winget/choco/MSI, but its directory is not on PATH yet: do not
    # reinstall it, say where it is.
    off_path = _search_install_dirs(spec.binaries)
    if off_path:
        return {"status": "already_installed", "tool": tool_id, "path": off_path,
                "on_path": False,
                "hint": (f"{spec.id} is installed at {off_path}, which is not on PATH yet. "
                         "Open a new shell (or reboot) before running it.")}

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

    verified = tool_path(CATALOG_BY_ID[tool_id], resolve) or _search_install_dirs(
        CATALOG_BY_ID[tool_id].binaries)
    if verified:
        status = "installed"
    elif exit_code == -9:
        status = "timeout"
    else:
        status = "failed"

    on_path = bool(tool_path(spec, resolve))
    return {
        "status": status,
        "tool": tool_id,
        "plan": plan.to_dict(),
        "backup_plans": [item.to_dict() for item in plans if item is not plan],
        "exit_code": exit_code,
        "duration": duration,
        "output_tail": output[-1200:],
        "path": verified,
        "on_path": on_path,
        "hint": spec.manual if (status == "installed" and on_path) else (
            f"Installed at {verified}. That directory is not on PATH yet — open a new shell "
            "(or reboot) before the tool can be executed."
            if status == "installed" else spec.manual),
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
