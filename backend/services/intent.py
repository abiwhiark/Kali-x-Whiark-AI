"""Kali AI - Intent router: do ONLY what the user asked, nothing on its own.

Deterministic, keyword-based, no LLM. "do sql injection on X" runs sqlmap
against X and ONLY sqlmap (plus the probes needed to feed it). If the user
names no technique, it falls back to a scan - but never invents a full
assessment when a single technique was named.

Each intent maps to registry tools (kali_registry.py) via the server API,
or directly via argv when the server is down. Evidence only.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass

SERVER_URL = os.environ.get("KALIAI_SERVER_URL", "http://127.0.0.1:8888")

# keyword -> (intent name, [tool ids], needs_url_params)
_INTENTS = [
    (["sql injection", "sqli", "sqlmap"], "sqli", ["sqlmap"]),
    (["xss", "cross-site", "cross site"], "xss", ["dalfox", "xsser"]),
    (["command injection", "rce", "remote code", "commix"], "rce", ["commix"]),
    (["lfi", "local file", "path traversal", "directory traversal"], "lfi", ["nuclei"]),
    (["ssrf", "server-side request"], "ssrf", ["nuclei"]),
    (["port scan", "nmap", "masscan", "rustscan"], "portscan", ["nmap", "masscan"]),
    (["subdomain", "recon", "enumerate subdomains", "amass", "subfinder"], "subdomains", ["amass"]),
    (["directory brute", "dir brute", "gobuster", "feroxbuster", "ffuf", "dirb", "find directories", "find hidden"], "dirs", ["gobuster", "ffuf"]),
    (["vulnerability scan", "vuln scan", "nuclei scan", "nikto scan"], "vulnscan", ["nuclei", "nikto"]),
    (["wordpress", "wp scan", "wpscan"], "wordpress", ["wpscan"]),
    (["brute force", "bruteforce", "hydra", "password attack", "crack"], "bruteforce", ["hydra"]),
    (["osint", "theharvester", "shodan", "sherlock"], "osint", ["theharvester"]),
    (["fingerprint", "whatweb", "technology detection", "tech detect"], "fingerprint", ["whatweb"]),
    (["waf", "wafw00f"], "waf", ["wafw00f"]),
    (["zap", "owasp zap"], "zap", ["nuclei"]),
    (["exploit", "attack", "pentest", "hack", "penetrate"], "attack", ["nmap", "nikto", "nuclei", "sqlmap"]),
]

def _target_of(text: str) -> str:
    for tok in re.findall(r"[^\s,;]+", text or ""):
        t = tok.strip("()[]<>\"'")
        bare = re.sub(r"^https?://", "", t, flags=re.I)
        if re.match(r"^[\w.-]+\.[a-z]{2,}(:\d+)?(/.*)?$", bare, re.I) or re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?(/.*)?$", bare):
            return t if "://" in t else "http://" + t
    return ""

def parse_intent(text: str) -> dict:
    """Return {intent, tools, target, raw}. First match wins; 'attack' is last."""
    low = (text or "").lower()
    target = _target_of(text)
    for keywords, name, tools in _INTENTS:
        if any(k in low for k in keywords):
            return {"intent": name, "tools": tools, "target": target, "raw": text}
    return {"intent": "scan", "tools": ["nmap", "whatweb", "nikto"], "target": target, "raw": text}

def _run_direct(tool: str, target: str) -> dict:
    """Run a registry tool directly via argv (server-independent)."""
    from kali_registry import TOOLS
    entry = TOOLS.get(tool)
    if not entry or not shutil.which(entry["binary"]):
        return {"tool": tool, "success": False, "error": f"{entry['binary'] if entry else tool} not installed"}
    try:
        argv = entry["build"]({"target": target})
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=entry["timeout"])
        return {"tool": tool, "success": proc.returncode == 0, "argv": argv,
                "parsed": entry["parse"](proc.stdout), "stdout": proc.stdout[:3000]}
    except Exception as exc:
        return {"tool": tool, "success": False, "error": str(exc)}

def run_intent(text: str) -> dict:
    """Execute ONLY the intent the user named. Returns evidence."""
    intent = parse_intent(text)
    if not intent["target"]:
        return {**intent, "status": "failed", "results": [],
                "errors": ["no target host/URL found in the request"]}
    results, errors = [], []
    for tool in intent["tools"]:
        r = _run_direct(tool, intent["target"])
        results.append(r)
        if not r.get("success"):
            errors.append(f"{tool}: {r.get('error', 'failed')}")
    return {**intent, "status": "done" if not errors else ("partial" if results else "failed"),
            "results": results, "errors": errors}

def render_intent(result: dict) -> str:
    lines = [f"Intent: {result['intent']}  Target: {result['target']}",
             f"Tools run (only what you asked): {', '.join(t for t in result['tools'])}",
             f"Status: {result['status']}"]
    for r in result.get("results", []):
        lines.append(f"  [{r.get('tool')}] {'OK' if r.get('success') else 'FAILED'} "
                     f"{r.get('error', '')} argv={r.get('argv', '')}")
        parsed = r.get("parsed") or {}
        for key in ("findings", "open_ports", "issues", "vulnerable", "parameters"):
            if parsed.get(key):
                lines.append(f"    {key}: {json.dumps(parsed[key])[:400]}")
    if result.get("errors"):
        lines.append("Errors: " + "; ".join(result["errors"]))
    return "\n".join(lines)

if __name__ == "__main__":
    import sys
    print(render_intent(run_intent(" ".join(sys.argv[1:]) or "do sql injection on http://127.0.0.1:8899")))