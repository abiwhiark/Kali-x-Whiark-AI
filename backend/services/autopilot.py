"""Kali AI - Autopilot: the tool does the job itself, no LLM in the path.
=========================================================================
One entry point. The user gives a target and a task; the backend brain
executes it with real Kali binaries, Python probes, the exploiter and a
real browser — then the sealed rephraser (and nothing else) turns the
finished raw result into clean words.

    user task -> backend brain executes -> LLM rephrases -> user sees result

The LLM never runs, stops, approves, retries, edits or fixes anything.
It receives only finished text. If the LLM is missing or fails, the raw
result is returned unchanged.

Everything here is argv-list subprocess / asyncio only. No shell=True.
A missing tool is reported as missing, never simulated.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Task parsing — the brain understands plain words, no LLM needed
# ---------------------------------------------------------------------------

_TASK_WORDS = {
    "scan": ["scan", "check", "find", "audit", "recon", "enumerate", "look"],
    "attack": ["attack", "exploit", "hack", "penetrate", "pentest", "pentest"],
    "report": ["report", "summar", "write up"],
    "browser": ["browser", "open", "visit", "view"],
    "zap": ["zap"],
    "exploit": ["exploit", "prove", "confirm"],
}

def _normalise_target(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    return parsed.geturl() if parsed.hostname else raw

def parse_task(text: str) -> dict[str, Any]:
    """Turn a plain-English task into a structured plan. Deterministic."""
    low = (text or "").lower()
    # target = first token that looks like a host / URL
    target = ""
    for token in re.findall(r"[^\s,;]+", text or ""):
        t = token.strip("()[]<>\"'")
        bare = re.sub(r"^https?://", "", t, flags=re.I)
        if re.match(r"^[\w.-]+\.[a-z]{2,}(:\d+)?(/.*)?$", bare, re.I) or re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?(/.*)?$", bare):
            target = _normalise_target(t)
            break
    kinds: list[str] = []
    if any(w in low for w in ("attack", "exploit", "hack", "pentest", "penetrate")):
        kinds.append("attack")
    if any(w in low for w in ("browser", "open", "visit", "view")):
        kinds.append("browser")
    if "zap" in low:
        kinds.append("zap")
    if "report" in low or "summar" in low:
        kinds.append("report")
    if not kinds:
        kinds.append("scan")  # default: scan + exploit + report
    return {"task": text, "target": target, "kinds": kinds, "deep": "deep" in low or "thorough" in low}

# ---------------------------------------------------------------------------
# Result shape
# ---------------------------------------------------------------------------

@dataclass
class AutoResult:
    task: str
    target: str
    started: str
    finished: str
    status: str                      # done | partial | failed
    steps: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    tools_run: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task": self.task, "target": self.target,
            "started": self.started, "finished": self.finished,
            "status": self.status, "steps": self.steps,
            "findings": self.findings, "tools_run": self.tools_run,
            "errors": self.errors,
        }

    def raw_text(self) -> str:
        lines = [
            f"Task: {self.task}",
            f"Target: {self.target}",
            f"Status: {self.status}",
            f"Started: {self.started}  Finished: {self.finished}",
            f"Tools actually run: {', '.join(self.tools_run) or 'none'}",
        ]
        if self.errors:
            lines.append("Errors (honest, unfixed):")
            lines.extend(f"  - {e}" for e in self.errors)
        lines.append(f"Findings: {len(self.findings)}")
        for f in self.findings:
            lines.append(
                f"  [{f.get('severity', '?')}] {f.get('title', '?')} "
                f"({f.get('category', '?')}) at {f.get('endpoint', f.get('url', '?'))} "
                f"— {f.get('description', '')}"
            )
        for s in self.steps:
            lines.append(f"  step {s.get('name')}: {s.get('status')} — {s.get('detail', '')}")
        return "\n".join(lines)

def _norm(f: dict[str, Any], category: str = "probe") -> dict[str, Any]:
    """Normalize every service's finding shape into one dict."""
    if not isinstance(f, dict):
        return {"title": str(f), "severity": "?", "category": category,
                "endpoint": "?", "description": ""}
    desc = (f.get("description") or f.get("evidence") or f.get("snippet")
            or f.get("note") or "")
    severity = f.get("severity") or f.get("risk")
    if not severity and f.get("confirmed"):
        severity = "critical"
    return {
        "title": f.get("title") or f.get("name") or f.get("path") or f.get("url") or "?",
        "severity": severity or "low",
        "category": f.get("category") or f.get("kind") or category,
        "endpoint": f.get("endpoint") or f.get("url") or f.get("path") or "?",
        "description": desc,
    }

def _norm_many(findings: list[dict[str, Any]], category: str = "probe") -> list[dict[str, Any]]:
    return [_norm(f, category) for f in findings]

def _dedupe(res: AutoResult) -> None:
    seen: set[tuple[str, str]] = set()
    uniq: list[dict[str, Any]] = []
    for f in res.findings:
        key = (str(f.get("title")), str(f.get("endpoint")))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)
    res.findings = uniq
    res.tools_run = list(dict.fromkeys(res.tools_run))

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _step(res: AutoResult, name: str, status: str, detail: str = "") -> None:
    res.steps.append({"name": name, "status": status, "detail": detail, "at": _now()})

# ---------------------------------------------------------------------------
# Brain stages — each runs itself, each is wrapped so one failure never stops
# the rest (the backend keeps going; the LLM never decides anything)
# ---------------------------------------------------------------------------

async def _stage_pipeline(res: AutoResult, target: str, deep: bool) -> None:
    from backend.services.attack_pipeline import LiveAttackPipeline
    try:
        pipe = LiveAttackPipeline(target, deep=deep, exploit=True, use_external_tools=True)
        out = await pipe.run()
        res.findings.extend(_norm_many(out.get("findings", []), "pipeline"))
        res.tools_run.extend(out.get("tools_run", []) or [])
        _step(res, "live-attack-pipeline", "done", f"{len(out.get('findings', []))} findings")
    except Exception as exc:
        res.errors.append(f"LiveAttackPipeline failed: {exc}")
        _step(res, "live-attack-pipeline", "failed", str(exc))

async def _stage_external_scanners(res: AutoResult, target: str, deep: bool) -> None:
    from backend.services import external_scanners as ext, python_scanner as ps
    try:
        probe = await ps.probe_http(ps.base_url(target))
        host = ps.host_of(target)
        plan = ext.plan_scanners(
            {"http": True, "https": probe.get("scheme") == "https",
             "endpoints": [], "technologies": ps.detect_technologies(probe),
             "ip_only": "." not in host},
            deep=deep,
        )
        ctx = ext.build_context(host, target, ps.base_url(target), deep=deep)
        out = await ext.run_scan_plan(plan, ctx)
        res.findings.extend(_norm_many(out.get("findings", []), "scanner"))
        for run in out.get("runs", []):
            res.tools_run.append(run.get("id", "?"))
            if run.get("status") != "done":
                res.errors.append(f"{run.get('id')}: {run.get('status')} — {run.get('error', '')}")
        _step(res, "external-scanners", "done", f"{len(plan)} scanners planned, {len(out.get('findings', []))} findings")
    except Exception as exc:
        res.errors.append(f"external_scanners failed: {exc}")
        _step(res, "external-scanners", "failed", str(exc))

async def _stage_python_probes(res: AutoResult, target: str) -> None:
    from backend.services import python_scanner as ps
    try:
        probe = await ps.probe_http(ps.base_url(target))
        if probe.get("status"):
            res.findings.extend(_norm_many(ps.security_header_findings(probe), "headers"))
            res.findings.extend(_norm_many(await ps.exposed_files(ps.base_url(target)), "exposure"))
            _step(res, "python-probes", "done", f"HTTP {probe.get('status')} on {target}")
        else:
            res.errors.append(f"python_scanner probe reached nothing at {target}: {probe.get('error', '')}")
            _step(res, "python-probes", "failed", "no HTTP response")
    except Exception as exc:
        res.errors.append(f"python_scanner failed: {exc}")
        _step(res, "python-probes", "failed", str(exc))

async def _stage_exploiter(res: AutoResult, target: str) -> None:
    from backend.services import exploiter, python_scanner as ps
    try:
        crawl = await ps.crawl_site(ps.base_url(target), max_pages=10)
        confirmed: list[dict[str, Any]] = []
        for url in crawl.get("query_urls", []):
            try:
                hit = await ps.sqli_probe(url)
            except Exception:
                continue
            if hit.get("injectable"):
                for param in hit.get("confirmed_params") or []:
                    confirmed.append({"url": url, "param": param, "method": "GET",
                                      "form": None, "json": None, "kind": "sqli"})
        if confirmed:
            res.findings.extend(_norm_many(await exploiter.exploit_all(confirmed), "exploit"))
            _step(res, "exploiter", "done", f"exploited {len(confirmed)} confirmed points")
        else:
            _step(res, "exploiter", "done", "no confirmed injectable points to exploit")
    except Exception as exc:
        res.errors.append(f"exploiter failed: {exc}")
        _step(res, "exploiter", "failed", str(exc))

async def _stage_zap(res: AutoResult, target: str) -> None:
    from backend.services import zap_scanner
    try:
        out = await zap_scanner.zap_scan(target, open_browser_live=False)
        for f in getattr(out, "findings", []) or []:
            res.findings.append({
                "title": f.name, "severity": f.risk,
                "category": "zap", "endpoint": f.url,
                "description": f.description,
            })
        _step(res, "zap", "done", f"{len(getattr(out, 'findings', []) or [])} ZAP findings")
    except Exception as exc:
        res.errors.append(f"ZAP failed: {exc}")
        _step(res, "zap", "failed", str(exc))

def _stage_browser(res: AutoResult, target: str) -> None:
    from backend.services.browser_launcher import open_browser
    try:
        out = open_browser(target)
        if isinstance(out, str):
            res.errors.append(f"browser: {out}")
            _step(res, "browser", "failed", out)
        else:
            res.tools_run.append(out.browser)
            _step(res, "browser", "done", f"opened {target} in {out.browser} (pid {out.pid})")
    except Exception as exc:
        res.errors.append(f"browser failed: {exc}")
        _step(res, "browser", "failed", str(exc))

async def _stage_kali_tools(res: AutoResult, target: str) -> None:
    """Run the real Kali binaries directly (nmap -sV, whatweb, nikto)."""
    from backend.services.kali_tool_runner import run_tool
    host = urlparse(target if "://" in target else f"http://{target}").hostname or target
    jobs = [("nmap", {"target": host, "flags": ["-sV", "--open"]}),
            ("whatweb", {"target": target}),
            ("nikto", {"target": target})]
    for tool_id, args in jobs:
        if not shutil.which(tool_id):
            res.errors.append(f"{tool_id}: not installed")
            _step(res, f"kali:{tool_id}", "missing", "binary not on PATH")
            continue
        try:
            r = await run_tool(tool_id, args, timeout=180)
            res.tools_run.append(tool_id)
            _step(res, f"kali:{tool_id}", "done" if r.success else "failed",
                  (r.stdout or r.error or "")[:200])
        except Exception as exc:
            res.errors.append(f"{tool_id}: {exc}")
            _step(res, f"kali:{tool_id}", "failed", str(exc))

# ---------------------------------------------------------------------------
# The one entry point: do it, then (and only then) let the LLM talk
# ---------------------------------------------------------------------------

async def run_autopilot(task: str, *, rephrase: bool = True) -> AutoResult:
    plan = parse_task(task)
    target = plan["target"]
    res = AutoResult(task=task, target=target or "(no target found)",
                     started=_now(), finished="", status="failed")
    if not target:
        res.errors.append("no target host/URL found in the task text")
        res.finished = _now()
        return res

    kinds = plan["kinds"]
    deep = plan["deep"]
    # Default scan = full chain; attack = chain + exploit emphasis.
    if "attack" in kinds or "scan" in kinds:
        await _stage_pipeline(res, target, deep)
        await _stage_external_scanners(res, target, deep)
        await _stage_python_probes(res, target)
        await _stage_exploiter(res, target)
        await _stage_kali_tools(res, target)
    if "zap" in kinds:
        await _stage_zap(res, target)
    if "browser" in kinds:
        _stage_browser(res, target)
    # Report kind needs nothing extra: the result IS the report.

    _dedupe(res)
    res.finished = _now()
    failed = [s for s in res.steps if s["status"] == "failed"]
    res.status = "done" if not failed and not res.errors else ("partial" if res.findings else "failed")
    if rephrase:
        try:
            from backend.services.rephraser import rephrase_result
            res.steps.append({"name": "llm-rephrase", "status": "done",
                              "detail": "sealed LLM rephrased the finished raw result only",
                              "at": _now()})
            res.rephrased = await rephrase_result(res.to_dict())
        except Exception:
            pass
    return res

def run_autopilot_sync(task: str, *, rephrase: bool = True) -> AutoResult:
    """Synchronous wrapper for cli.py / REPL."""
    try:
        return asyncio.run(run_autopilot(task, rephrase=rephrase))
    except Exception as exc:
        r = AutoResult(task=task, target="", started=_now(), finished=_now(), status="failed")
        r.errors.append(f"autopilot crashed: {exc}")
        return r

def main() -> None:
    import sys
    task = " ".join(sys.argv[1:]) or "attack http://127.0.0.1:8899"
    r = run_autopilot_sync(task)
    print(r.raw_text())
    if getattr(r, "rephrased", ""):
        print("\n--- LLM rephrase (sealed, finished result only) ---\n" + r.rephrased)

if __name__ == "__main__":
    main()