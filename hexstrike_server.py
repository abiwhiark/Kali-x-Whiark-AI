"""Kali AI - Hexstrike-style Flask REST API server.

One route per registry tool (150+ endpoints, data-driven) plus system,
health, tools and workflow routes. Runs the real Kali binaries via
argv-list subprocess. Never shell=True. No LLM anywhere near execution.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from typing import Any

from flask import Flask, jsonify, request

from hexstrike_registry import TOOLS, CATEGORIES

app = Flask(__name__)
_jobs: dict[str, dict[str, Any]] = {}
_jobs_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_tool(tool_id: str, params: dict[str, Any]) -> dict[str, Any]:
    entry = TOOLS[tool_id]
    binary = entry["binary"]
    if not shutil.which(binary):
        return {"success": False, "tool": tool_id, "error": f"{binary} not installed",
                "argv": [], "stdout": "", "stderr": "", "returncode": 127}
    try:
        argv = entry["build"](params or {})
    except Exception as exc:
        return {"success": False, "tool": tool_id, "error": f"bad params: {exc}",
                "argv": [], "stdout": "", "stderr": "", "returncode": 1}
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=entry["timeout"])
        parsed = entry["parse"](proc.stdout)
        return {"success": proc.returncode == 0, "tool": tool_id, "argv": argv,
                "stdout": proc.stdout[:20000], "stderr": proc.stderr[:2000],
                "returncode": proc.returncode, "parsed": parsed}
    except subprocess.TimeoutExpired as exc:
        return {"success": False, "tool": tool_id, "argv": argv,
                "stdout": (exc.stdout or b"").decode(errors="ignore")[:20000] if isinstance(exc.stdout, bytes) else str(exc.stdout or ""),
                "stderr": "timeout", "returncode": 124, "parsed": {}}
    except Exception as exc:
        return {"success": False, "tool": tool_id, "argv": argv,
                "stdout": "", "stderr": str(exc), "returncode": 1, "parsed": {}}

def _run_job(job_id: str, tool_id: str, params: dict[str, Any]) -> None:
    with _jobs_lock:
        _jobs[job_id]["status"] = "running"
    result = run_tool(tool_id, params)
    with _jobs_lock:
        _jobs[job_id].update({"status": "done", "result": result})

# ---------------------------------------------------------------------------
# Routes: one per tool
# ---------------------------------------------------------------------------

def _tool_route(tool_id: str):
    def view():
        params = request.get_json(silent=True) or {}
        return jsonify(run_tool(tool_id, params))
    return view

for _tool_id in TOOLS:
    app.add_url_rule(f"/api/{_tool_id}", endpoint=f"tool_{_tool_id}",
                     view_func=_tool_route(_tool_id), methods=["POST"])

@app.route("/api/<tool_id>/async", methods=["POST"])
def tool_async(tool_id: str):
    if tool_id not in TOOLS:
        return jsonify({"success": False, "error": f"unknown tool: {tool_id}"}), 404
    job_id = f"{tool_id}-{int(time.time() * 1000)}"
    with _jobs_lock:
        _jobs[job_id] = {"id": job_id, "tool": tool_id, "status": "queued", "result": None}
    threading.Thread(target=_run_job, args=(job_id, tool_id, request.get_json(silent=True) or {}),
                     daemon=True).start()
    return jsonify({"success": True, "job_id": job_id, "status": "queued"}), 202

@app.route("/api/jobs/<job_id>", methods=["GET"])
def job_status(job_id: str):
    with _jobs_lock:
        job = _jobs.get(job_id)
    if not job:
        return jsonify({"success": False, "error": "job not found"}), 404
    return jsonify({"success": True, **job})

# ---------------------------------------------------------------------------
# System / discovery routes (Hexstrike-style)
# ---------------------------------------------------------------------------

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"success": True, "status": "healthy",
                    "tools": len(TOOLS), "categories": CATEGORIES,
                    "timestamp": time.time()})

@app.route("/api/tools", methods=["GET"])
def list_tools():
    return jsonify({"success": True, "count": len(TOOLS),
                    "tools": [{"id": e["id"], "category": e["category"],
                               "binary": e["binary"], "description": e["description"],
                               "params": e["params"],
                               "installed": bool(shutil.which(e["binary"]))}
                              for e in TOOLS.values()]})

@app.route("/api/tools/<tool_id>", methods=["GET"])
def tool_info(tool_id: str):
    if tool_id not in TOOLS:
        return jsonify({"success": False, "error": f"unknown tool: {tool_id}"}), 404
    e = TOOLS[tool_id]
    return jsonify({"success": True, "id": e["id"], "category": e["category"],
                    "binary": e["binary"], "description": e["description"],
                    "params": e["params"], "installed": bool(shutil.which(e["binary"]))})

@app.route("/api/tools/<tool_id>/version", methods=["GET"])
def tool_version(tool_id: str):
    if tool_id not in TOOLS:
        return jsonify({"success": False, "error": f"unknown tool: {tool_id}"}), 404
    e = TOOLS[tool_id]
    if not shutil.which(e["binary"]):
        return jsonify({"success": False, "error": f"{e['binary']} not installed"})
    try:
        proc = subprocess.run([e["binary"], *e["version_args"]], capture_output=True,
                              text=True, timeout=15)
        return jsonify({"success": True, "tool": tool_id,
                        "version": (proc.stdout or proc.stderr).splitlines()[0] if (proc.stdout or proc.stderr) else ""})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)})

@app.route("/api/system/info", methods=["GET"])
def system_info():
    import platform
    return jsonify({"success": True,
                    "hostname": os.uname().nodename,
                    "platform": platform.platform(),
                    "python": platform.python_version(),
                    "installed_tools": sum(1 for e in TOOLS.values() if shutil.which(e["binary"])),
                    "total_tools": len(TOOLS)})

@app.route("/api/system/metrics", methods=["GET"])
def system_metrics():
    try:
        import psutil
        return jsonify({"success": True,
                        "cpu_percent": psutil.cpu_percent(interval=0.1),
                        "memory": {"percent": psutil.virtual_memory().percent,
                                   "available": psutil.virtual_memory().available},
                        "disk": {"percent": psutil.disk_usage("/").percent},
                        "load_average": os.getloadavg()})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)})

@app.route("/api/decision/analyze", methods=["POST"])
def decision_analyze():
    data = request.get_json(silent=True) or {}
    target = data.get("target") or data.get("url") or ""
    if not target:
        return jsonify({"success": False, "error": "target required"}), 400
    # Deterministic, no LLM: pick tools by what the target looks like.
    suggested = []
    if target.startswith("http"):
        suggested = ["nmap", "whatweb", "nikto", "nuclei", "httpx", "wafw00f"]
    else:
        suggested = ["nmap", "masscan", "netexec", "enum4linux"]
    installed = [t for t in suggested if shutil.which(TOOLS[t]["binary"])]
    return jsonify({"success": True, "target": target,
                    "suggested_tools": installed,
                    "missing_tools": [t for t in suggested if t not in installed],
                    "reasoning": "http(s) target -> web stack; bare host -> network stack"})

@app.route("/api/workflows/<name>", methods=["POST"])
def workflow(name: str):
    data = request.get_json(silent=True) or {}
    target = data.get("target") or ""
    if not target:
        return jsonify({"success": False, "error": "target required"}), 400
    chains = {
        "bug-bounty": ["amass", "nmap", "whatweb", "nuclei", "nikto"],
        "ctf": ["nmap", "enum4linux", "netexec", "hydra", "john"],
        "osint": ["theharvester", "amass", "shodan", "sherlock"],
        "web-pentest": ["nmap", "whatweb", "nikto", "nuclei", "sqlmap", "wpscan"],
        "network-pentest": ["nmap", "masscan", "netexec", "enum4linux", "smbmap"],
    }
    chain = chains.get(name)
    if not chain:
        return jsonify({"success": False, "error": f"unknown workflow: {name}"}), 404
    results = []
    for tool_id in chain:
        if not shutil.which(TOOLS[tool_id]["binary"]):
            results.append({"tool": tool_id, "success": False, "error": "not installed"})
            continue
        results.append(run_tool(tool_id, {"target": target}))
    return jsonify({"success": True, "workflow": name, "target": target,
                    "results": results, "completed": len(results)})

def main() -> None:
    port = int(os.environ.get("HEXSTRIKE_PORT", "8888"))
    host = os.environ.get("HEXSTRIKE_HOST", "127.0.0.1")
    app.run(host=host, port=port, threaded=True)

if __name__ == "__main__":
    main()