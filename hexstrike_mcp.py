"""Kali AI - Hexstrike-style MCP client.

One generated @mcp.tool() per registry entry (data-driven, not 5,400 lines
of hand-written wrappers). Each tool POSTs to the Flask server and returns
JSON. The LLM (Claude/Codex/Gemini) picks tools; the server runs them.
"""

from __future__ import annotations

import json
import os
from typing import Any

import requests
from mcp.server.fastmcp import FastMCP

from hexstrike_registry import TOOLS, CATEGORIES

SERVER_URL = os.environ.get("HEXSTRIKE_SERVER_URL", "http://127.0.0.1:8888")
mcp = FastMCP("Kali-AI-Hexstrike")


def _post(path: str, payload: dict[str, Any] | None = None, timeout: int = 600) -> str:
    try:
        r = requests.post(f"{SERVER_URL}{path}", json=payload or {}, timeout=timeout)
        return json.dumps(r.json(), indent=2)[:20000]
    except Exception as exc:
        return json.dumps({"success": False, "error": str(exc), "server": SERVER_URL})


def _get(path: str, timeout: int = 30) -> str:
    try:
        r = requests.get(f"{SERVER_URL}{path}", timeout=timeout)
        return json.dumps(r.json(), indent=2)[:20000]
    except Exception as exc:
        return json.dumps({"success": False, "error": str(exc), "server": SERVER_URL})


def _make_tool(entry: dict[str, Any]):
    tool_id = entry["id"]

    def tool_fn(**kwargs: Any) -> str:
        return _post(f"/api/{tool_id}", kwargs, timeout=entry["timeout"])

    tool_fn.__name__ = f"{tool_id}_scan"
    tool_fn.__doc__ = f"{entry['description']} (category: {entry['category']}, binary: {entry['binary']}). Params: {', '.join(entry['params'])}."
    return mcp.tool()(tool_fn)


for _entry in TOOLS.values():
    _make_tool(_entry)


@mcp.tool()
def hexstrike_health() -> str:
    """Check the Hexstrike server is up and list installed tools."""
    return _get("/api/health")


@mcp.tool()
def list_tools() -> str:
    """List all available tools with install status."""
    return _get("/api/tools")


@mcp.tool()
def decide_tools(target: str) -> str:
    """Deterministic decision engine: pick the optimal tool stack for a target."""
    return _post("/api/decision/analyze", {"target": target}, timeout=30)


@mcp.tool()
def run_workflow(name: str, target: str) -> str:
    """Run a chained workflow: bug-bounty, ctf, osint, web-pentest, network-pentest."""
    return _post(f"/api/workflows/{name}", {"target": target}, timeout=3600)


@mcp.tool()
def system_metrics() -> str:
    """Server CPU/memory/disk/load metrics."""
    return _get("/api/system/metrics")


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()