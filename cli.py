#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║          KALI x WHIARK AI — Terminal CLI Interface           ║
║          Autonomous Cybersecurity Operator & Terminal Agent  ║
║          HexStrike AI & ChainRaptor Hybrid Architecture      ║
╚══════════════════════════════════════════════════════════════╝

Usage:
    python cli.py                              # Interactive REPL
    python cli.py -o "nmap scan" -t localhost  # One-shot scan
    python cli.py --no-color                   # Disable colors
"""

from __future__ import annotations

import sys
import os
import json
import asyncio
import argparse
import re
import textwrap
from pathlib import Path

# ─── Add project root to path & auto-switch to local venv if present ─
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def _auto_activate_venv() -> None:
    """
    If cli.py was launched with system Python (forgot `source venv/bin/activate`)
    and a local ./venv or ./.venv exists, seamlessly re-exec using that venv Python.
    """
    if __name__ != "__main__":
        return
    if "pytest" in sys.modules or os.environ.get("PYTEST_CURRENT_TEST"):
        return
    if os.environ.get("KALI_AI_VENV_REEXEC") == "1":
        return

    in_venv = (
        getattr(sys, "base_prefix", sys.prefix) != sys.prefix
        or bool(os.environ.get("VIRTUAL_ENV"))
    )
    if in_venv:
        return

    rel_candidates = (
        ["Scripts/python.exe"] if sys.platform == "win32" else ["bin/python3", "bin/python"]
    )
    for venv_name in ("venv", ".venv"):
        venv_dir = ROOT / venv_name
        if not (venv_dir / "pyvenv.cfg").exists():
            continue
        for rel in rel_candidates:
            venv_py = venv_dir / rel
            if venv_py.exists():
                try:
                    if venv_py.resolve() == Path(sys.executable).resolve():
                        return
                except OSError:
                    pass
                os.environ["KALI_AI_VENV_REEXEC"] = "1"
                cmd = [str(venv_py), str(Path(__file__).resolve()), *sys.argv[1:]]
                if sys.platform != "win32":
                    os.execv(str(venv_py), cmd)
                import subprocess
                raise SystemExit(subprocess.call(cmd))


_auto_activate_venv()

# Load .env from project root (with stdlib fallback if python-dotenv is missing)
try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(dotenv_path: Path | str | None = None, override: bool = False, **_kwargs) -> bool:
        """Minimal stdlib .env fallback when python-dotenv is unavailable."""
        env_path = Path(dotenv_path) if dotenv_path else (ROOT / ".env")
        if not env_path.exists():
            return False
        for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if override or key not in os.environ:
                os.environ[key] = val
        return True

load_dotenv(ROOT / ".env")

# ─── Rich Terminal UI ────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.markdown import Markdown
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.prompt import Prompt
    from rich.rule import Rule
    from rich import box
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

console = Console() if HAS_RICH else None


# ─── Config Storage (like ChainRaptor's data/config.json) ────────
CONFIG_DIR  = ROOT / "data"
CONFIG_FILE = CONFIG_DIR / "config.json"

def load_config() -> dict:
    try:
        if CONFIG_FILE.exists():
            return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}

def save_config(cfg: dict) -> None:
    CONFIG_DIR.mkdir(exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


# ─── ASCII Banner ────────────────────────────────────────────────
BANNER = """\
  ██╗  ██╗ █████╗ ██╗     ██╗    ██╗  ██╗    ██╗    ██╗██╗  ██╗██╗ █████╗ ██████╗ ██╗  ██╗
  ██║ ██╔╝██╔══██╗██║     ██║    ╚██╗██╔╝    ██║    ██║██║  ██║██║██╔══██╗██╔══██╗██║ ██╔╝
  █████╔╝ ███████║██║     ██║     ╚███╔╝     ██║ █╗ ██║███████║██║███████║██████╔╝█████╔╝ 
  ██╔═██╗ ██╔══██║██║     ██║     ██╔██╗     ██║███╗██║██╔══██║██║██╔══██║██╔══██╗██╔═██╗ 
  ██║  ██╗██║  ██║███████╗██║    ██╔╝ ██╗    ╚███╔███╔╝██║  ██║██║██║  ██║██║  ██║██║  ██╗
  ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝    ╚═╝  ╚═╝     ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝"""


def print_banner(demo_mode: bool, provider: str = "gemini", model: str = "") -> None:
    model_suffix = f": {model}" if model and provider != "demo" else ""
    if HAS_RICH:
        console.print(f"[bold cyan]{BANNER}[/bold cyan]")
        console.print("[bold red]  ⚡ KALI x WHIARK AI ⚡[/bold red]  [bold white]— Autonomous Cybersecurity Operator[/bold white]")
        console.print("[dim]  Chatbot Engine: [bold cyan]Kali AI[/bold cyan] | HexStrike AI Architecture[/dim]")
        mode_badge = (
            "[bold yellow]  ⚠  DEMO MODE — simulated reasoning and mock security tools[/bold yellow]"
            if demo_mode else
            f"[bold green]  ✓  LIVE — AI Active ({provider.upper()}{model_suffix})[/bold green]"
        )
        console.print(mode_badge)
        console.print("[dim]  Chat naturally, run any Kali/OS command directly (e.g. [bold]ollama list[/bold], [bold]ls -la[/bold]), or run scans.[/dim]")
        console.print("[dim]  Type [bold]help[/bold] for commands, [bold]provider[/bold] / [bold]models[/bold] / [bold]/ollama[/bold] to switch AI models, [bold]quit[/bold] to exit.[/dim]")
        console.rule(style="dim")
    else:
        print(BANNER)
        print("  ⚡ KALI x WHIARK AI ⚡ — Autonomous Cybersecurity Operator")
        print("  Chatbot Engine: Kali AI")
        mode = "DEMO MODE" if demo_mode else f"LIVE ({provider.upper()}{model_suffix})"
        print(f"  Mode: [{mode}] — HexStrike AI Model")
        print("  Run Kali/OS commands directly, chat naturally, or ask for scans.")
        print("  Type 'provider', 'models', or '/ollama' to switch AI models.")
        print("  Type 'help' for commands, 'quit' to exit.")
        print("─" * 75)
    print()


def rprint(msg: str) -> None:
    """Print with rich markup if available, plain text otherwise."""
    if HAS_RICH:
        console.print(msg)
    else:
        # Strip rich markup tags
        import re
        clean = re.sub(r'\[/?[^\]]*\]', '', msg)
        print(clean)


# ─── Provider Setup & Model Helpers ───────────────────────────────
PROVIDERS = {
    "1": ("gemini",    "Google Gemini",    "GEMINI_API_KEY",    "gemini-2.0-flash"),
    "2": ("ollama",    "Local Ollama",     None,                "kali-cyber"),
    "3": ("openai",    "OpenAI GPT",       "OPENAI_API_KEY",    "gpt-4o-mini"),
    "4": ("anthropic", "Anthropic Claude", "ANTHROPIC_API_KEY", "claude-3-5-haiku-20241022"),
}

_PROVIDER_DEFAULT_MODELS = {
    "gemini":    "gemini-2.0-flash",
    "ollama":    "kali-cyber",
    "openai":    "gpt-4o-mini",
    "anthropic": "claude-3-5-haiku-20241022",
    "demo":      "demo",
}

def _sync_provider_env(provider: str, model: str = "", api_key: str = "") -> None:
    """Persist provider/model to .env and process env, then reload pydantic settings."""
    from backend.setup_wizard import _read_env, _write_env
    from backend.core.config import reload_settings

    p = provider.lower().strip()
    env = _read_env()
    env["ACTIVE_PROVIDER"] = p
    os.environ["ACTIVE_PROVIDER"] = p

    if p == "gemini":
        if api_key:
            env["GEMINI_API_KEY"] = api_key
            os.environ["GEMINI_API_KEY"] = api_key
        if model:
            env["GEMINI_MODEL"] = model
            os.environ["GEMINI_MODEL"] = model
    elif p == "ollama":
        host = env.get("OLLAMA_HOST") or os.environ.get("OLLAMA_HOST") or "http://localhost:11434"
        env["OLLAMA_HOST"] = host
        os.environ["OLLAMA_HOST"] = host
        if model:
            env["OLLAMA_MODEL"] = model
            os.environ["OLLAMA_MODEL"] = model
    elif p == "openai":
        if api_key:
            env["OPENAI_API_KEY"] = api_key
            os.environ["OPENAI_API_KEY"] = api_key
        if model:
            env["OPENAI_MODEL"] = model
            os.environ["OPENAI_MODEL"] = model
    elif p == "anthropic":
        if api_key:
            env["ANTHROPIC_API_KEY"] = api_key
            os.environ["ANTHROPIC_API_KEY"] = api_key
        if model:
            env["ANTHROPIC_MODEL"] = model
            os.environ["ANTHROPIC_MODEL"] = model

    _write_env(env)
    reload_settings()


def setup_provider(cfg: dict) -> dict:
    """Interactive provider setup fallback — syncs both config.json and .env."""
    rprint("\n[bold red]╔══════════════════════════════════════════════╗[/bold red]")
    rprint("[bold red]║    KALI x WHIARK AI — PROVIDER SETUP         ║[/bold red]")
    rprint("[bold red]╚══════════════════════════════════════════════╝[/bold red]\n")

    rprint("[bold white]Select AI Provider:[/bold white]")
    for key, (pid, name, _, default_model) in PROVIDERS.items():
        rprint(f"  [cyan]{key}[/cyan]. {name}  [dim](default: {default_model})[/dim]")

    choice = input("\nChoice [1]: ").strip() or "1"
    if choice not in PROVIDERS:
        choice = "1"

    pid, name, env_key, default_model = PROVIDERS[choice]

    if pid == "ollama":
        api_key = "ollama"
        try:
            from backend.services.gemini.client import list_ollama_models
            installed = list_ollama_models()
            if installed:
                rprint("[dim]  Installed Ollama models: " + ", ".join(m["name"] for m in installed) + "[/dim]")
                default_model = installed[0]["name"]
        except Exception:
            pass
    else:
        env_val = os.environ.get(env_key, "")
        if env_val and env_val not in ("your_key_here", ""):
            rprint(f"[dim]  Found {env_key} in environment.[/dim]")
            api_key = env_val
        else:
            api_key = input(f"Enter {name} API Key: ").strip()

    model = input(f"Model [{default_model}]: ").strip() or default_model

    cfg["active"] = pid
    cfg[pid] = api_key
    cfg[f"{pid}_model"] = model
    save_config(cfg)
    try:
        _sync_provider_env(pid, model=model, api_key="" if pid == "ollama" else api_key)
    except Exception:
        pass

    rprint(f"\n[bold green]✓  Configured {name} with model {model}[/bold green]\n")
    return cfg


def get_active_provider(cfg: dict) -> str:
    env_p = os.environ.get("ACTIVE_PROVIDER", "").strip().lower()
    if env_p:
        return env_p
    return cfg.get("active", "gemini")


def get_model_name(cfg: dict, orchestrator=None) -> str:
    p = get_active_provider(cfg)
    if orchestrator is not None:
        ai_client = getattr(orchestrator, "_ai_client", None)
        client_model = getattr(ai_client, "_model", None) or getattr(ai_client, "_model_name", None)
        if client_model:
            return str(client_model)
    default_m = _PROVIDER_DEFAULT_MODELS.get(p, "gemini-2.0-flash")
    env_m = os.environ.get(f"{p.upper()}_MODEL", "")
    return env_m or cfg.get(f"{p}_model") or default_m


def initialize_from_env() -> dict:
    """Build config from .env — multi-provider aware."""
    cfg = load_config()
    active = os.environ.get("ACTIVE_PROVIDER", "").strip().lower()
    if active:
        cfg["active"] = active
    elif not cfg.get("active"):
        if os.environ.get("GEMINI_API_KEY", "") not in ("", "your_key_here"):
            cfg["active"] = "gemini"
        elif os.environ.get("OPENAI_API_KEY", ""):
            cfg["active"] = "openai"
        elif os.environ.get("ANTHROPIC_API_KEY", ""):
            cfg["active"] = "anthropic"
        else:
            cfg["active"] = ""
    cfg["gemini_model"] = os.environ.get("GEMINI_MODEL", cfg.get("gemini_model", "gemini-2.0-flash"))
    cfg["ollama_model"] = os.environ.get("OLLAMA_MODEL", cfg.get("ollama_model", "kali-cyber"))
    cfg["openai_model"] = os.environ.get("OPENAI_MODEL", cfg.get("openai_model", "gpt-4o-mini"))
    cfg["anthropic_model"] = os.environ.get("ANTHROPIC_MODEL", cfg.get("anthropic_model", "claude-3-5-haiku-20241022"))
    return cfg


# ─── Severity & Event Styling ─────────────────────────────────────
SEV_STYLES = {
    "CRITICAL":      "bold white on red",
    "HIGH":          "bold red",
    "MEDIUM":        "bold yellow",
    "LOW":           "bold cyan",
    "INFORMATIONAL": "dim",
}

EVENT_ICONS = {
    "assessment_start":  "🚀",
    "thinking":          "🤔",
    "plan":              "📋",
    "tool_start":        "🔧",
    "tool_result":       "✅",
    "finding":           "🔍",
    "validation_failed": "🚫",
    "consent_required":  "⚠️",
    "complete":          "🏁",
    "assessment_end":    "📊",
    "error":             "❌",
}


def render_event(event_type: str, data: dict) -> None:
    """Render an agent event using Rich panels and styled output."""
    icon = EVENT_ICONS.get(event_type, "•")

    if event_type == "assessment_start":
        rprint("")
        if HAS_RICH:
            console.rule("[bold cyan]ASSESSMENT STARTED[/bold cyan]", style="cyan")
        rprint(f"  {icon}  [bold]Target:[/bold] [cyan]{data.get('target','?')}[/cyan]")
        rprint(f"      [dim]Objective:[/dim] {data.get('objective','?')}")
        rprint("")

    elif event_type == "thinking":
        step = data.get("step", "?")
        msg  = data.get("message", "Analyzing...")
        if HAS_RICH:
            console.print(f"  {icon}  [dim][Step {step}] {msg}[/dim]", end="\r")
        else:
            print(f"  {icon}  [Step {step}] {msg}", end="\r")

    elif event_type == "plan":
        rprint("")
        if HAS_RICH:
            console.rule("[bold magenta]AI ASSESSMENT PLAN[/bold magenta]", style="magenta")
            plan_text = data.get("plan", "")
            console.print(Markdown(plan_text))
        else:
            print("─── AI ASSESSMENT PLAN ───")
            for line in data.get("plan","").splitlines():
                print(f"  {line.strip()}")
        rprint("")

    elif event_type == "tool_start":
        tool_id = data.get("tool_id", "?")
        step    = data.get("step", "?")
        reason  = (data.get("ai_reasoning") or "").strip()
        rprint("")
        rprint(f"  {icon}  [dim][Step {step}] Running:[/dim] [bold yellow]{tool_id}[/bold yellow]")
        if reason:
            wrapped = textwrap.fill(reason, width=62, initial_indent="      ", subsequent_indent="      ")
            rprint(f"[dim]{wrapped}[/dim]")

    elif event_type == "tool_result":
        tool_id  = data.get("tool_id", "?")
        success  = data.get("success", False)
        ex_time  = data.get("execution_time", 0)
        findings = data.get("findings_extracted", 0)
        status   = "[bold green]SUCCESS[/bold green]" if success else "[bold red]FAILED[/bold red]"
        rprint(f"  ✅  [cyan]{tool_id}[/cyan] → {status} [dim]({ex_time}s)[/dim] | [yellow]{findings}[/yellow] findings")

    elif event_type == "finding":
        new_count   = data.get("new_count", 0)
        total_count = data.get("total_count", 0)
        findings    = data.get("findings", [])
        rprint("")
        if HAS_RICH:
            console.rule(f"[bold yellow]FINDINGS (+{new_count} new, {total_count} total)[/bold yellow]", style="yellow")
        else:
            print(f"─── FINDINGS (+{new_count} new, {total_count} total) ───")

        new_findings = findings[-new_count:] if new_count > 0 else findings
        for f in new_findings:
            sev   = f.get("severity", "informational").upper()
            title = f.get("title", "Unknown")
            asset = f.get("affected_asset", "")
            style = SEV_STYLES.get(sev, "white")
            if HAS_RICH:
                sev_text = Text(f" {sev:>13} ", style=style)
                line     = Text("  ")
                line.append_text(sev_text)
                line.append(f"  {title}")
                console.print(line)
                if asset:
                    console.print(f"[dim]              Asset: {asset}[/dim]")
            else:
                print(f"  [{sev:>13}]  {title}")
                if asset:
                    print(f"               Asset: {asset}")
        rprint("")

    elif event_type == "consent_required":
        consent_target = data.get("target", "?")
        rprint("")
        if HAS_RICH:
            console.rule("[bold yellow]⚠️  AUTHORIZATION REQUIRED[/bold yellow]", style="yellow")
            console.print(f"  Target: [cyan bold]{consent_target}[/cyan bold]")
            console.print(
                "\n  [bold white]You are about to scan an external target.[/bold white]\n"
                "  By typing [bold green]yes[/bold green] you confirm you OWN this system\n"
                "  or have WRITTEN authorization to test it.\n"
            )
        else:
            print(f"\n  ⚠️  AUTHORIZATION REQUIRED for: {consent_target}")
            print("  Confirm you own or have written permission to test this target.")
        rprint("")

    elif event_type == "validation_failed":
        tool_id = data.get("tool_id","?")
        errors  = data.get("errors",[])
        target  = data.get("target","?")
        rprint("")
        rprint(f"  {icon}  [bold red]BLOCKED:[/bold red] [yellow]{tool_id}[/yellow] on [cyan]{target}[/cyan]")
        for err in errors:
            rprint(f"      [red]↳ {err}[/red]")
        rprint("")

    elif event_type == "complete":
        report         = data.get("report","")
        total_tools    = data.get("total_tool_calls",0)
        total_findings = data.get("total_findings",0)
        steps          = data.get("step",0)
        tested         = data.get("tested", True)
        rprint("")
        if HAS_RICH:
            if tested:
                console.rule("[bold green]ASSESSMENT COMPLETE[/bold green]", style="green")
            else:
                console.rule("[bold yellow]ASSESSMENT INCOMPLETE — NOTHING WAS TESTED[/bold yellow]", style="yellow")
        else:
            print("─── ASSESSMENT COMPLETE ───" if tested else "─── ASSESSMENT INCOMPLETE — NOTHING WAS TESTED ───")
        rprint(f"  {icon}  Steps: [cyan]{steps}[/cyan]  |  Tools: [cyan]{total_tools}[/cyan]  |  Findings: [bold yellow]{total_findings}[/bold yellow]")
        rprint("")
        if report:
            _render_report(report)

    elif event_type == "assessment_end":
        status = data.get("status","")
        style  = "green" if status.lower() == "completed" else ("yellow" if status.lower() == "incomplete" else "red")
        if HAS_RICH:
            console.rule(style=style)
        rprint(f"  📊  Assessment ended — Status: [{style}]{status.upper()}[/{style}]")
        rprint("")

    elif event_type == "error":
        err = data.get("error","Unknown error")
        rprint("")
        if HAS_RICH:
            console.rule(style="red")
            console.print(Panel(f"[bold white]{err}[/bold white]", title="[bold red]❌ ERROR[/bold red]", border_style="red"))
        else:
            print(f"  ❌  ERROR: {err}")
        rprint("")


def _render_report(report: str) -> None:
    """Render markdown report with Rich or plain fallback."""
    if HAS_RICH:
        console.print(Markdown(report))
    else:
        for line in report.splitlines():
            stripped = line.strip()
            if stripped.startswith("# "):
                print(stripped)
            elif stripped.startswith("## "):
                print(f"\n{stripped}")
            elif stripped.startswith("### "):
                print(stripped)
            elif stripped:
                wrapped = textwrap.fill(stripped, width=70, initial_indent="  ", subsequent_indent="  ")
                print(wrapped)
            else:
                print()


# ─── Tool Table ───────────────────────────────────────────────────
def print_tools(registry) -> None:
    if HAS_RICH:
        console.rule("[bold cyan]REGISTERED SECURITY TOOLS[/bold cyan]", style="cyan")
        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan",
                      border_style="dim")
        table.add_column("Tool ID",     style="cyan bold", no_wrap=True)
        table.add_column("Name",        style="white")
        table.add_column("Category",    style="dim")
        table.add_column("Status",      justify="center")
        table.add_column("Risk",        justify="center")
        for d in registry.get_all_definitions():
            risk_map = {"low": "green", "medium": "yellow", "high": "red", "critical": "bold red"}
            risk_style = risk_map.get(d.risk_level.value, "white")
            status_value = d.status.value
            stat_style = {"available": "green", "builtin": "cyan"}.get(status_value, "yellow")
            table.add_row(
                d.id,
                d.name,
                d.category.value if hasattr(d.category, "value") else str(d.category),
                f"[{stat_style}]{d.status.value.upper()}[/{stat_style}]",
                f"[{risk_style}]{d.risk_level.value.upper()}[/{risk_style}]",
            )
        console.print(table)
    else:
        print("─── TOOLS ───")
        for d in registry.get_all_definitions():
            print(f"  {d.id:<30} [{d.status.value.upper()}]  Risk: {d.risk_level.value.upper()}")
            print(f"      {d.description[:70]}")
    rprint("")


# ─── Help ────────────────────────────────────────────────────────
def print_help() -> None:
    if HAS_RICH:
        console.rule("[bold cyan]KALI AI TERMINAL — AUTOPILOT BRAIN[/bold cyan]", style="cyan")
        table = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
        table.add_column("cmd",  style="cyan bold", no_wrap=True)
        table.add_column("desc", style="white")
        cmds = [
            ("help / ?",                   "Show this help manual"),
            ("tools",                      "List registered AI security tools"),
            ("kali tools",                 "List ALL 28 Kali tools the runner knows"),
            ("discover [query]",           "Search ALL installed Kali/system executables on PATH"),
            ("history",                    "List saved assessments in SQLite"),
            ("resume <id>",                "Resume a saved/incomplete assessment from SQLite"),
            ("assets [target]",            "View persistent asset graph (ports, APIs, tech, CVEs)"),
            ("attack-file <targets.txt>",  "Assess multiple authorized targets from a scope file"),
            ("auth-diff <url1,url2> ...",  "Dual-session access-control diff (A vs B vs unauth)"),
            ("notify <webhook> <msg>",     "Send a JSON alert to Slack/Discord/generic webhook"),
            ("report <id> [--format ...]", "Export report: md | html | json | sarif [--out file]"),
            ("diff <id1> <id2>",           "Compare findings between two saved assessments"),
            ("target <host>",              "Authorize + set a persistent scan target"),
            ("target *",                   "HexStrike Mode — scan ANY target"),
            ("yes / authorized",           "Confirm authorization for current target"),
            ("clear / cls",                "Clear screen and conversation history"),
            ("quit / exit",                "Exit Kali AI"),
            ("",                           ""),
            ("— File System Access —",     ""),
            ("read file /path/to/file",    "Read a host file (absolute path)"),
            ("ls /path/to/dir",            "List files in a directory"),
            ("",                           ""),
            ("— Terminal Launcher —",      ""),
            ("open terminal <command>",    "Open new terminal running any command"),
            ("open tool nmap on <host>",   "Open terminal running a specific Kali tool"),
            ("open metasploit",            "Open interactive Metasploit console"),
            ("terminals",                  "List all opened terminal sessions"),
            ("",                           ""),
            ("— Browser Launcher —",       ""),
            ("open browser <URL>",         "Open Firefox/Chromium on a website"),
            ("browse zap <URL>",           "Open browser proxied through ZAP (passive scan)"),
            ("open zap",                   "Open OWASP ZAP GUI"),
            ("",                           ""),
            ("— OWASP ZAP Auto-Scanner —", ""),
            ("zap scan <URL>",             "Full ZAP scan: spider + active scan + report"),
            ("",                           ""),
            ("— OSINT Investigation —",    ""),
            ("/osint <target>",            "OSINT scan: auto-detects username/email/domain/phone/person"),
            ("/osint user <username>",     "Username search across 690+ platforms (WhatsMyName)"),
            ("/osint email <email>",       "Email registration & breach check (Gravatar/GitHub/HIBP/crt.sh)"),
            ("/osint domain <domain>",     "Domain WHOIS/RDAP, cert transparency, DNS, subdomain enum"),
            ("/osint phone <number>",      "Phone number public dorks & metadata"),
            ("/osint person <full name>",  "People search: Google/LinkedIn/GitHub/social dorks"),
            ("/osint deep <target>",       "Deep scan — all 690+ platforms (slower)"),
            ("osint framework",           "Browse OSINT Framework tool catalog by category"),
            ("",                           ""),
            ("— Autonomous Security Scans —", ""),
            ("scan <target>",              "Full AI-driven security assessment"),
            ("inventory",                  "Installed / missing security tools on THIS system"),
            ("needs <request>",            "Show which tools a request needs and what is missing"),
            ("install <tool>",             "Install a missing tool (shows the command, asks first)"),
            ("attack <target>",            "LIVE ATTACK - real port scan + crawl + SQLi/XSS/LFI/RCE (no tools or API key needed)"),
            ("nmap scan on <target>",      "Port & service discovery"),
            ("sqlmap on <URL>",            "SQL injection test"),
            ("brute force ssh on <host>",  "Hydra online password cracker"),
            ("crack hashes /path/hash",    "John / Hashcat offline cracking"),
            ("find subdomains of <domain>","Subfinder / Amass enumeration"),
            ("check ssl on <host>",        "SSLyze TLS/SSL audit"),
            ("wordpress scan on <URL>",    "WPScan WordPress scanner"),
            ("/scan <target>",             "Force scan mode"),
            ("/chat <message>",            "Force chat mode"),
            ("",                           ""),
            ("— AI Configuration & Models —", ""),
            ("provider / setup",           "Choose AI provider (Gemini, Ollama, OpenAI, Claude, Demo)"),
            ("models / /models",           "Show current & available Ollama / Cloud models"),
            ("/ollama [model]",            "Switch to Local Ollama (lists installed models if no arg)"),
            ("/model <name>",              "Switch active model live (e.g. /model qwen3.8:27b)"),
            ("setkey",                     "Reconfigure API key or provider"),
            ("reset",                      "Reset config and re-run multi-provider setup wizard"),
            ("",                           ""),
            ("— Conversational Chat —",    ""),
            ("what is sql injection?",     "Ask any cybersecurity question"),
            ("explain CVE-2021-44228",     "Vulnerability explanations"),
            ("write a python port scanner","Code generation"),
        ]
        for cmd, desc in cmds:
            if cmd == "":
                continue
            elif cmd.startswith("—"):
                table.add_row(f"[bold magenta]{cmd}[/bold magenta]", f"[dim]{desc}[/dim]")
            else:
                table.add_row(cmd, desc)
        console.print(table)
    else:
        print("─── KALI AI TERMINAL (AUTOPILOT BRAIN) ───")
        print("  help              Show this help")
        print("  tools             List registered tools")
        print("  target <host>     Set target host")
        print("  clear             Clear screen and memory")
        print("  quit / exit       Quit")
        print()
        print("  Conversational Chat:")
        print("    what is sql injection?")
        print("    write a python port scanner")
        print("  Security Scans:")
        print("    attack <target>   full live attack chain (no tools needed)")
        print("    scan localhost")
        print("    nmap scan")
        print("    check ssl on mysite.com")
    rprint("")


_LOCAL_HOST_TASK_KEYWORDS = (
    "storage", "disk", "drive", "partition", "df -h", "du ",
    "folder", "folders", "directory", "directories", "large file", "big file",
    "consuming", "free space", "disk space", "disk usage", "file system", "filesystem",
    "memory", "ram ", " ram", "cpu", "gpu", "battery", "temperature",
    "process", "processes", "service ", "services", "systemctl", "journalctl",
    "package", "packages", "apt ", "dpkg", "logs", "/var/log", "/home", "/etc", "~/",
    "ollama", "docker", "wifi", "bluetooth", "usb", "hardware", "kernel", "uptime",
    "permission", "permissions", "chown", "chmod",
)

# OSINT natural-language triggers (routed to osint_scan via chat AI)
_OSINT_TASK_KEYWORDS = (
    "osint", "investigate", "find information about", "find info about",
    "search for person", "look up username", "lookup username",
    "who is", "who owns", "find email", "find username", "find account",
    "digital footprint", "track username", "search username",
    "reverse email", "phone lookup", "find social media",
    "open source intelligence", "people search", "find person",
    "username search", "email search", "check username",
)

_EXPLICIT_SECURITY_TOOLS = (
    "nmap", "whatweb", "nuclei", "nikto", "sslyze", "zap", "zaproxy",
    "gobuster", "sqlmap", "wpscan", "subfinder", "amass", "dirb",
    "masscan", "enum4linux", "fierce", "dnsrecon", "hydra",
    "port scan", "vulnerability scan", "vuln scan", "security assessment",
    "penetration test", "pentest", "cve scan", "subdomain enum",
)

_FILE_EXTENSIONS = (
    ".py", ".sh", ".bash", ".zsh", ".txt", ".log", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".md", ".csv", ".xml", ".sql", ".js",
    ".ts", ".c", ".cpp", ".h", ".go", ".rs", ".rb", ".java", ".deb", ".iso",
    ".zip", ".tar", ".gz", ".xz", ".exe", ".bin", ".elf", ".img",
)


def is_scan_request(text: str, has_target: bool = False) -> bool:
    """
    Determine whether the user intent is an active network/web security scan
    or general conversational / Kali OS agent work (which also has execute_command).
    """
    import re

    t = text.strip().lower()
    if not t:
        return False

    if t.startswith(("/scan", "scan:")):
        return True
    if t.startswith(("/chat", "chat ", "ask ")):
        return False

    # Conversational question starters never want a full autonomous scan pipeline
    question_starters = (
        "what is", "what are", "what does", "how does", "how to", "how do", "how can",
        "why does", "why is", "why do", "explain", "describe", "tell me about",
        "who are you", "what can you do", "difference between", "compare",
        "hi", "hello", "hey",
    )
    if any(t.startswith(q) for q in question_starters) or t in ("test",):
        return False

    has_explicit_sec_tool = any(kw in t for kw in _EXPLICIT_SECURITY_TOOLS)

    # Local OS / storage / file / system tasks belong in chat() where execute_command
    # runs real Linux commands (df, du, find, ps, ls, etc.), NEVER nmap/whatweb plans.
    is_local_host_task = any(kw in t for kw in _LOCAL_HOST_TASK_KEYWORDS)
    if is_local_host_task and not has_explicit_sec_tool:
        return False

    # Check for real network/web target indicators (ignore source/config filenames)
    has_url_or_ip = bool(
        re.search(r"https?://", t)
        or re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", t)
        or "localhost" in t
        or "127.0.0.1" in t
    )
    domain_tokens = [
        tok.strip(",;:\"'()[]{}<>!?")
        for tok in t.split()
        if re.match(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?$", tok.strip(",;:\"'()[]{}<>!?"))
        and not tok.strip(",;:\"'()[]{}<>!?").endswith(_FILE_EXTENSIONS)
    ]
    preposition_target = re.search(r"\b(?:on|against|target)\s+([a-z0-9_.-]+)", t)
    non_target_words = {
        "my", "this", "the", "a", "an", "it", "kali", "linux", "system",
        "storage", "disk", "drive", "local", "files", "folder", "folders", "all",
    }
    has_prep_target = bool(
        preposition_target
        and preposition_target.group(1) not in non_target_words
        and not preposition_target.group(1).endswith(_FILE_EXTENSIONS)
    )
    has_target_in_text = has_url_or_ip or bool(domain_tokens) or has_prep_target

    if has_explicit_sec_tool and (has_target_in_text or has_target or t.startswith(_EXPLICIT_SECURITY_TOOLS)):
        return True

    # Red team exploitation verbs always route to assessment pipeline (they need tool access)
    exploit_verbs = (
        "exploit", "attack", "hack", "dump database", "dump db", "dump tables",
        "extract data", "get shell", "reverse shell", "payload", "brute force",
        "bruteforce", "crack password", "crack credentials", "bypass", "inject",
        "sql inject", "xss", "lfi", "rfi", "rce", "command inject",
    )
    has_exploit_intent = any(v in t for v in exploit_verbs)
    if has_exploit_intent and (has_target_in_text or has_target):
        return True

    # Content/purpose queries (e.g. "scan example.com and tell what is the purpose / what do they offer")
    # should route to chat mode with fetch_webpage — NOT a heavy multi-step pentest report.
    content_info_phrases = (
        "purpose of", "what do they offer", "what does it offer", "what does this site offer",
        "what do they do", "what does the website do", "what is this website",
        "what is the website", "about this website", "about the website",
        "summarize the website", "summary of", "services they offer", "products they offer",
        "what they sell", "what they offer",
    )
    security_intent_terms = (
        "vuln", "vulnerabilit", "exploit", "pentest", "penetration", "sql", "xss", "lfi",
        "rce", "idor", "csrf", "ssrf", "port", "subdomain", "directory", "dir ", "header",
        "ssl", "tls", "cve", "misconfig", "brute", "hack", "attack", "security audit",
        "security scan",
    )
    if (
        any(p in t for p in content_info_phrases)
        and not has_explicit_sec_tool
        and not any(s in t for s in security_intent_terms)
    ):
        return False

    # Generic scan/audit/recon verbs and natural-language security discovery phrases
    # trigger assessment mode whenever targeting a real host/URL.
    generic_sec_verbs = (
        "scan", "audit", "recon", "enumerate", "security test", "vuln check",
        "pentest", "penetration test", "fuzz", "dirbust", "directory brute",
        "hidden path", "hidden paths", "hidden dir", "hidden file", "hidden endpoint",
        "hidden page", "sensitive file", "exposed file", "discover path",
        "vulnerabilit", "security issue", "security flaw", "security bug",
        "find bug", "find flaw", "misconfig", "open port", "subdomains",
        "check security", "check for vuln", "test for vuln",
    )
    has_generic_sec = any(
        (re.search(rf"\b{re.escape(v)}\b", t) if " " not in v and len(v) <= 6 else v in t)
        for v in generic_sec_verbs
    )
    if has_generic_sec and (has_target_in_text or has_target):
        return True

    return False


async def _run_osint_cli(user_input: str, lower: str) -> None:
    """
    Handle /osint commands directly in the CLI with live progress bar.
    Dispatches to the OSINT scanner engine and prints a formatted Markdown report.

    Usage patterns:
      /osint <target>              — auto-detect type
      /osint user <username>       — force username scan
      /osint email <addr>          — force email scan
      /osint domain <domain>       — force domain scan
      /osint phone <number>        — force phone scan
      /osint person <full name>    — force person/name search
      /osint deep <target>         — deep mode (all 690+ platforms)
      osint framework [<query>]    — browse OSINT Framework catalog
    """
    from backend.services.osint.scanner import (
        username_scan, email_scan, domain_scan, phone_scan,
        person_search, detect_osint_target_type, OSINTReport,
    )
    from backend.services.osint.data_manager import search_arf, get_arf_categories

    # Parse the command
    raw = user_input.strip()
    # strip leading /osint or osint
    for prefix in ("/osint ", "osint "):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix):]
            break
    else:
        raw = raw.lstrip("/").strip()
        if raw.lower().startswith("osint"):
            raw = raw[5:].strip()

    tokens = raw.strip().split(None, 1)

    # osint framework
    if not tokens or tokens[0].lower() == "framework":
        query_str = tokens[1].strip() if len(tokens) > 1 else ""
        rprint("\n[bold cyan]🔍 OSINT Framework Catalog[/bold cyan]")
        if not query_str:
            cats = get_arf_categories()
            rprint("[dim]Top-level categories:[/dim]")
            for c in cats:
                rprint(f"  • [yellow]{c}[/yellow]")
            rprint("\n[dim]Usage: /osint framework <query>  or  /osint framework <category>[/dim]")
        else:
            results = search_arf(query_str, max_results=12)
            if results:
                for t in results:
                    rprint(
                        f"  [bold]{t['name']}[/bold] [[cyan]{t.get('pricing','?')}[/cyan]] "
                        f"[dim]{t.get('category','')}[/dim]"
                    )
                    rprint(f"    {t.get('description','')[:120]}")
                    rprint(f"    🔗 [link={t.get('url','')}]{t.get('url','')}[/link]\n")
            else:
                rprint(f"[yellow]No tools found for '{query_str}'[/yellow]")
        return

    # Determine scan_type and target
    type_aliases = {
        "user": "username", "username": "username",
        "email": "email", "mail": "email",
        "domain": "domain", "site": "domain", "web": "domain",
        "phone": "phone", "number": "phone", "tel": "phone",
        "person": "person", "people": "person", "name": "person",
        "deep": "auto",
    }

    mode = "quick"
    scan_type = "auto"
    target = ""

    first = tokens[0].lower()
    if first == "deep":
        mode = "deep"
        target = tokens[1].strip() if len(tokens) > 1 else ""
        scan_type = "auto"
    elif first in type_aliases:
        scan_type = type_aliases[first]
        target = tokens[1].strip() if len(tokens) > 1 else ""
    else:
        target = raw.strip()

    if not target:
        rprint("[yellow]Usage: /osint <target>  or  /osint user <username>  etc.[/yellow]")
        return

    if scan_type == "auto":
        scan_type = detect_osint_target_type(target)

    rprint(f"\n[bold cyan]🕵️  OSINT — {scan_type.upper()} scan:[/bold cyan] [yellow]{target}[/yellow]  "
           f"[dim](mode: {mode})[/dim]")
    rprint("[dim]Checking platforms... this may take a few seconds.[/dim]\n")

    # Progress callback
    _last_printed = [-1]

    def _progress(checked: int, total: int, found: int) -> None:
        pct = int(checked / total * 20)
        bar = "█" * pct + "░" * (20 - pct)
        line = (
            f"\r  [{bar}] {checked}/{total}  "
            f"✅ Found: {found}"
        )
        # Only reprint if changed to avoid flickering
        if checked != _last_printed[0]:
            print(line, end="", flush=True)
            _last_printed[0] = checked

    try:
        if scan_type == "username":
            report = await username_scan(target, mode=mode, on_progress=_progress)
        elif scan_type == "email":
            report = await email_scan(target, on_progress=_progress)
        elif scan_type == "domain":
            report = await domain_scan(target)
        elif scan_type == "phone":
            report = await phone_scan(target)
        elif scan_type == "person":
            report = await person_search(target)
        else:
            report = await username_scan(target, mode=mode, on_progress=_progress)
    except Exception as exc:
        rprint(f"\n[red]OSINT scan error: {exc}[/red]")
        return

    # Clear progress line
    print("\r" + " " * 70 + "\r", end="", flush=True)

    if HAS_RICH:
        console.rule("[bold cyan]KALI AI — OSINT REPORT[/bold cyan]", style="cyan")
        console.print(Markdown(report.to_markdown()))
        console.rule(style="dim")
    else:
        print(report.to_markdown())

    # Offer to save report
    report_dir = ROOT / "reports"
    report_dir.mkdir(exist_ok=True)
    import re as _re
    safe_name = _re.sub(r"[^a-zA-Z0-9_.-]", "_", target)
    report_path = report_dir / f"osint_{safe_name}_{scan_type}.md"
    try:
        report_path.write_text(report.to_markdown(), encoding="utf-8")
        rprint(f"\n[dim]📄 Report saved → [cyan]{report_path}[/cyan][/dim]")
    except Exception:
        pass


async def run_chat(orchestrator, message: str, history: list[dict[str, str]]) -> None:
    """Run conversational chat turn with live streaming for fast Q&A and tool status updates."""
    clean_msg = message
    if clean_msg.lower().startswith("/chat "):
        clean_msg = clean_msg[6:].strip()

    # Attack intent bypasses the LLM entirely: a natural-language attack
    # instruction ("attack juice shop, do xss") runs the real engine instead
    # of being answered (and refused) by the chat model.
    _intent_target = _detect_attack_intent(clean_msg)
    if _intent_target:
        await _handle_attack_intent(clean_msg, _intent_target, history)
        return

    rprint("")
    # Fast streaming path for pure Q&A (skips 15 tool schemas + renders tokens immediately!)
    fast_fn = getattr(orchestrator, "is_fast_chat", None)
    stream_fn = getattr(orchestrator, "stream_chat", None)
    if callable(fast_fn) and callable(stream_fn) and fast_fn(clean_msg):
        if HAS_RICH:
            console.rule("[bold cyan]KALI AI[/bold cyan]", style="cyan")
        else:
            print("\nKali AI:")
        chunks: list[str] = []
        async for chunk in stream_fn(clean_msg, history=history):
            chunks.append(chunk)
            print(chunk, end="", flush=True)
        print()
        if HAS_RICH:
            console.rule(style="dim")
        reply = "".join(chunks)
        history.append({"role": "user", "content": clean_msg})
        history.append({"role": "assistant", "content": reply})
        rprint("")
        return

    if HAS_RICH:
        with console.status("[bold cyan]Kali AI is thinking...[/bold cyan]", spinner="dots") as status:
            def _on_tool_event(ev_type: str, ev_data: dict) -> None:
                tool_id = ev_data.get("tool_id", "tool")
                if ev_type == "tool_start":
                    args = ev_data.get("arguments") or {}
                    cmd_hint = args.get("command") or args.get("target") or ""
                    label = f"{tool_id}: {cmd_hint}" if cmd_hint else tool_id
                    status.update(f"[bold yellow]⚡ Running {label}...[/bold yellow]")
                elif ev_type == "tool_result":
                    status.update("[bold cyan]Kali AI is analyzing output...[/bold cyan]")

            reply = await orchestrator.chat(clean_msg, history=history, on_tool_event=_on_tool_event)
        console.rule("[bold cyan]KALI AI[/bold cyan]", style="cyan")
        console.print(Markdown(reply))
        console.rule(style="dim")
    else:
        print("\nKali AI:")
        def _on_tool_event_plain(ev_type: str, ev_data: dict) -> None:
            if ev_type == "tool_start":
                args = ev_data.get("arguments") or {}
                print(f"  [running {ev_data.get('tool_id', 'tool')} {args.get('command', '')}]")
        reply = await orchestrator.chat(clean_msg, history=history, on_tool_event=_on_tool_event_plain)
        print(reply)
        print("─" * 60)

    history.append({"role": "user", "content": clean_msg})
    history.append({"role": "assistant", "content": reply})


# ─── Core Runner ─────────────────────────────────────────────────
async def run_assessment(orchestrator, objective: str, target: str | None, history: list[dict[str, str]] | None = None) -> None:
    """Stream agent events and display them."""
    clean_obj = objective
    if clean_obj.lower().startswith("/scan "):
        clean_obj = clean_obj[6:].strip()

    try:
        last_report = ""
        async for event in orchestrator.run_assessment(objective=clean_obj, target=target, tools_first=True):
            render_event(event.event_type, event.data)
            if event.event_type == "complete" and event.data.get("report"):
                last_report = event.data.get("report")

        if history is not None and last_report:
            history.append({"role": "user", "content": f"Security scan objective: {clean_obj} against {target or 'target'}"})
            history.append({"role": "assistant", "content": f"Scan completed. Key summary:\n{last_report[:600]}..."})

    except KeyboardInterrupt:
        rprint("")
        rprint("[bold yellow]  ⚠  Assessment interrupted by user.[/bold yellow]")
        rprint("")


def _print_inventory() -> None:
    """Show which security tools this machine really has, straight from PATH."""
    from backend.services import tool_manager as tm

    data = tm.inventory()
    if HAS_RICH:
        console.rule("[bold cyan]SYSTEM TOOL INVENTORY[/bold cyan]", style="cyan")
        rprint(f"  [cyan]{tm.summarise_inventory(data)}[/cyan]")
        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan",
                      border_style="dim")
        table.add_column("Tool", style="cyan bold", no_wrap=True)
        table.add_column("Category", style="white")
        table.add_column("Path", style="dim")
        for item in data["catalog_installed"]:
            table.add_row(item["id"], item["category"], item["path"])
        console.print(table)
        if data["catalog_missing"]:
            rprint("[yellow]  Missing (run: install <tool>):[/yellow]")
            rprint("   " + ", ".join(item["id"] for item in data["catalog_missing"]))
    else:
        print("--- SYSTEM TOOL INVENTORY ---")
        print(" ", tm.summarise_inventory(data))
        for item in data["catalog_installed"]:
            print(f"  {item['id']:<15} {item['category']:<12} {item['path']}")
        if data["catalog_missing"]:
            print("  MISSING:", ", ".join(item["id"] for item in data["catalog_missing"]))
    rprint("")


async def _needs_flow(query: str) -> None:
    """Answer "what do I need for this?" and offer the installs that are missing."""
    import sys as _sys

    from backend.services import tool_manager as tm

    report = tm.missing_for_query(query or "")
    if not report["needed"]:
        rprint("  [dim]No catalogued tool is required for that request.[/dim]")
        rprint("")
        return

    rprint(f"  [cyan]This request needs:[/cyan] {', '.join(report['needed'])}")
    if report["installed"]:
        rprint(f"  [green]Already installed:[/green] {', '.join(report['installed'])}")
    if not report["missing"]:
        rprint("  [green]Nothing is missing - it can run now.[/green]")
        rprint("")
        return

    rprint(f"  [yellow]Missing:[/yellow] {', '.join(report['missing'])}")
    installable: list[str] = []
    for tool_id in report["missing"]:
        plans = report["plans"].get(tool_id) or []
        if plans:
            installable.append(tool_id)
            needs_root = " (needs root - run it yourself)" if plans[0].needs_root else ""
            rprint(f"    {tool_id} -> {plans[0].label}{needs_root}")
        else:
            spec = tm.CATALOG_BY_ID.get(tool_id)
            hint = getattr(spec, "manual", "") or "no package manager here provides it"
            rprint(f"    {tool_id} -> [dim]{hint}[/dim]")

    if not installable or not _sys.stdin.isatty():
        rprint("")
        return
    try:
        answer = input("  Install the missing tools now? [y/N] ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        answer = ""
    if answer not in ("y", "yes"):
        rprint("  [yellow]Nothing was installed.[/yellow]")
        rprint("")
        return
    for tool_id in installable:
        result = await tm.install_tool(tool_id, confirm=True)
        colour = "green" if result["status"] == "installed" else "yellow"
        detail = f" -> {result['path']}" if result.get("path") else ""
        rprint(f"  [bold {colour}]-[/bold {colour}] {tool_id}: {result['status']}{detail}")
        if result["status"] in ("manual", "failed") and (result.get("hint") or result.get("error")):
            rprint(f"      [dim]{result.get('hint') or result.get('error')}[/dim]")
    rprint("")


async def _install_flow(raw_name: str) -> None:
    """Install one tool: show the exact command, ask, run, verify."""
    import sys as _sys

    from backend.services import tool_manager as tm

    spec_id = tm.resolve_tool_name(raw_name or "") or (raw_name or "").strip().lower()
    if not spec_id:
        rprint("[yellow]  Usage: install <tool>[/yellow]")
        return

    preview = await tm.install_tool(spec_id, confirm=False)
    status = preview["status"]
    if status == "already_installed":
        rprint(f"  [green]OK {spec_id} is already installed:[/green] "
               f"[cyan]{preview.get('path', '')}[/cyan]")
        return
    if status == "unknown_tool":
        rprint(f"  [red]Not in the tool catalog:[/red] {spec_id}")
        rprint("  [dim]Run: inventory   to see the known tools[/dim]")
        return
    if status == "manual":
        rprint(f"  [yellow]{spec_id} cannot be installed automatically here.[/yellow]")
        rprint(f"  [dim]{preview.get('hint', '')}[/dim]")
        return

    plans = preview.get("plans") or []
    rprint(f"  [cyan]Install plan for {spec_id}:[/cyan]")
    for index, plan in enumerate(plans, 1):
        needs_root = "  [yellow](needs root - you run it, I never sudo)[/yellow]" \
            if plan["needs_root"] else ""
        rprint(f"    {index}. [white]{plan['label']}[/white]{needs_root}")
    if preview.get("hint"):
        rprint(f"  [dim]{preview['hint']}[/dim]")

    if not _sys.stdin.isatty():
        rprint("  [yellow]Nothing was installed (non-interactive session).[/yellow]")
        return
    try:
        answer = input("  Install this? Type yes to confirm: ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        answer = ""
    if answer not in ("y", "yes"):
        rprint("  [yellow]Cancelled - nothing was installed.[/yellow]")
        return

    rprint("  [cyan]Installing... this can take a minute.[/cyan]")
    result = await tm.install_tool(spec_id, confirm=True)
    if result["status"] == "installed":
        rprint(f"  [green]OK {spec_id} installed:[/green] [cyan]{result.get('path', '')}[/cyan]")
        rprint(f"  [dim]{result.get('plan', {}).get('label', '')}[/dim]")
    elif result["status"] == "manual":
        rprint(f"  [yellow]{result.get('hint', '')}[/yellow]")
    elif result["status"] == "installed_unverified":
        rprint(f"  [yellow]{spec_id}: the installer reported success, but it is not on PATH yet.[/yellow]")
        rprint("  [dim]Open a new terminal, or check the install path, then try again.[/dim]")
    else:
        rprint(f"  [red]{spec_id} is still missing ({result['status']}).[/red]")
        if result.get("error"):
            rprint(f"  [dim]{result['error']}[/dim]")
    rprint("")


async def _offer_missing_scanners(deep: bool, tools_enabled: bool) -> None:
    """Before an attack, offer to install the scanners this run would use."""
    import sys as _sys

    from backend.services import tool_manager as tm

    if not tools_enabled:
        return
    wanted = ["nmap", "whatweb", "nikto", "nuclei"]
    if deep:
        wanted += ["sqlmap", "gobuster"]
    installed = tm.scan_installed()
    missing = [tool_id for tool_id in wanted if tool_id not in installed]
    if not missing:
        return

    plans = {tool_id: tm.plan_install(tool_id) for tool_id in missing}
    installable = [tool_id for tool_id in missing if plans[tool_id]]
    rprint(f"  [yellow]Scanners not installed:[/yellow] {', '.join(missing)}")
    if not installable:
        rprint("  [dim]No package manager here can install them; the built-in checks still run.[/dim]")
        return
    for tool_id in installable:
        plan = plans[tool_id][0]
        needs_root = " [yellow](needs root - run it yourself)[/yellow]" if plan.needs_root else ""
        rprint(f"    [white]{tool_id}[/white] -> {plan.label}{needs_root}")
    if not _sys.stdin.isatty():
        return
    try:
        answer = input("  Install the missing scanners now? [y/N] ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        answer = ""
    if answer not in ("y", "yes"):
        return
    for tool_id in installable:
        result = await tm.install_tool(tool_id, confirm=True)
        colour = "green" if result["status"] == "installed" else "yellow"
        detail = f" -> {result['path']}" if result.get("path") else ""
        rprint(f"  [bold {colour}]-[/bold {colour}] {tool_id}: {result['status']}{detail}")
        if result["status"] == "manual" and result.get("hint"):
            rprint(f"      [dim]{result['hint']}[/dim]")
    rprint("")


def _parse_attack_line(line: str) -> tuple[str, bool, dict]:
    """Split attack arguments into the target, the deep flag and scan options.

    Supported: ``attack <target> [deep] [--login user:pass] [--login-path PATH]
    [--cookie "a=b; c=d"] [--header "Name: Value"] [--bearer TOKEN]
    [--proxy http://127.0.0.1:8080] [--rate RPS] [--spa] [--no-cve]
    [--endpoint URL] [--tools nmap,nuclei] [--no-tools]``
    (``--endpoint`` and ``--header`` are repeatable).
    """
    import shlex

    opts: dict = {
        "cookies": {}, "headers": {}, "proxy": "", "rate": 0.0,
        "use_spa": False, "enrich_cves": True,
        "login": "", "login_path": "/login", "endpoints": [],
        "use_tools": True, "scanners": None, "exploit": True,
    }
    try:
        tokens = shlex.split(line or "")
    except ValueError:
        tokens = (line or "").split()

    target = ""
    deep = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        key, separator, inline = token.partition("=")
        if token in ("deep", "--deep"):
            deep = True
        elif token == "--no-exploit":
            opts["exploit"] = False
        elif token == "--exploit":
            opts["exploit"] = True
        elif token == "--no-tools":
            opts["use_tools"] = False
        elif token == "--spa":
            opts["use_spa"] = True
        elif token == "--no-cve":
            opts["enrich_cves"] = False
        elif key == "--tools":
            value = inline if separator else (tokens[index + 1] if index + 1 < len(tokens) else "")
            if not separator:
                index += 1
            picked = [item.strip() for item in value.split(",") if item.strip()]
            if picked:
                opts["scanners"] = picked
        elif key in ("--cookie", "--login", "--login-path", "--endpoint", "--header", "--bearer", "--proxy", "--rate"):
            value = inline if separator else (tokens[index + 1] if index + 1 < len(tokens) else "")
            if not separator:
                index += 1
            if key == "--cookie":
                from backend.services.python_scanner import parse_cookie_string
                opts["cookies"].update(parse_cookie_string(value))
            elif key == "--header":
                if ":" in value:
                    h_name, _, h_val = value.partition(":")
                    if h_name.strip():
                        opts["headers"][h_name.strip()] = h_val.strip()
            elif key == "--bearer":
                tok = value.strip()
                if tok:
                    opts["headers"]["Authorization"] = f"Bearer {tok}"
            elif key == "--proxy":
                opts["proxy"] = value.strip()
            elif key == "--rate":
                try:
                    opts["rate"] = max(0.0, float(value.strip()))
                except ValueError:
                    pass
            elif key == "--login":
                opts["login"] = value.strip()
            elif key == "--login-path":
                opts["login_path"] = value.strip() or "/login"
            else:
                opts["endpoints"].append(value.strip())
        elif not target:
            target = token
        index += 1
    return target, deep, opts


async def _run_exploit_direct(raw_args: str) -> None:
    """Exploit one known vulnerable URL directly: exploit <url> <kind> [--param P] [--login u:p]."""
    import shlex
    from urllib.parse import parse_qs, urlparse

    from backend.services import exploiter as ex
    from backend.services.python_scanner import clear_scan_cache, login_form

    try:
        parts = shlex.split(raw_args)
    except ValueError:
        parts = raw_args.split()
    if len(parts) < 2 or parts[1] not in ("sqli", "xss", "lfi", "rce"):
        rprint("[red]  Usage: exploit <url> <sqli|xss|lfi|rce> [--param name] "
               "[--method GET|POST] [--login user:pass] [--cookie \"a=b\"] "
               "[--header \"K: V\"] [--listener http://ip:8000][/red]")
        return
    url, kind = parts[0], parts[1]
    param = ""
    method = "GET"
    login = ""
    cookie = ""
    listener = ""
    headers: dict[str, str] = {}
    i = 2
    while i < len(parts):
        if parts[i] == "--param" and i + 1 < len(parts):
            param = parts[i + 1]; i += 2
        elif parts[i] == "--method" and i + 1 < len(parts):
            method = parts[i + 1].upper(); i += 2
        elif parts[i] == "--login" and i + 1 < len(parts):
            login = parts[i + 1]; i += 2
        elif parts[i] == "--cookie" and i + 1 < len(parts):
            cookie = parts[i + 1]; i += 2
        elif parts[i] == "--header" and i + 1 < len(parts):
            if ":" in parts[i + 1]:
                hk, _, hv = parts[i + 1].partition(":")
                if hk.strip():
                    headers[hk.strip()] = hv.strip()
            i += 2
        elif parts[i] == "--listener" and i + 1 < len(parts):
            listener = parts[i + 1]; i += 2
        else:
            i += 1
    if not param:
        qs = parse_qs(urlparse(url).query)
        if not qs:
            rprint("[red]  No parameter found in URL — pass --param name[/red]")
            return
        param = next(iter(qs))
    jar: dict = {}
    if cookie:
        from backend.services.python_scanner import parse_cookie_string
        jar = parse_cookie_string(cookie)
    if login:
        user, _, secret = login.partition(":")
        if user and secret:
            attempt = await login_form(url, user, secret, cookies=jar or None)
            jar = attempt["cookies"]
    clear_scan_cache()
    rprint(f"  [bold red]EXPLOIT[/bold red] -> [cyan]{url}[/cyan] param [yellow]{param}[/yellow] kind [yellow]{kind}[/yellow]")
    form = {param: "test"} if method == "POST" else None
    point = {"url": url, "param": param, "method": method, "form": form}
    found = await ex.exploit_point(point, kind, cookies=jar or None, headers=headers or None, listener=listener)
    if not found:
        rprint("  [yellow]No proof of exploitation — the vulnerability may not be real.[/yellow]")
        return
    from backend.services.attack_pipeline import render_report
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in found:
        sev = str(f.get("severity") or "informational").lower()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    result = {"tool": "exploit", "target": url, "findings": found, "reachable": True,
              "severity_counts": severity_counts, "finding_count": len(found),
              "exploits_proven": len(found), "duration": "0s"}
    _render_report(render_report(result))

_KNOWN_TARGETS = {
    "juice shop": "http://localhost:3000",
    "juiceshop": "http://localhost:3000",
    "juice-shop": "http://localhost:3000",
    "owasp juice shop": "http://localhost:3000",
    "dvwa": "http://localhost",
    "webgoat": "http://localhost:8080/WebGoat",
    "metasploitable": "192.168.56.101",
    "vulnhub": "192.168.56.101",
}

_ATTACK_VERBS = re.compile(
    r"\b(attack|exploit|hack|pentest|pen\s*test|scan|inject|xss|sqli|sql\s*injection|"
    r"rce|lfi|brute|pwn|break\s*into|penetrat)\b", re.I,
)
_URL_RE = re.compile(r'https?://[^\s"\']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/\S*)?', re.I)


_QUESTION_PREFIXES = (
    "what is", "what are", "what does", "how does", "how to", "how do", "how can",
    "why does", "why is", "why do", "explain", "describe", "tell me about",
    "difference between", "compare", "can you explain", "define",
)


def _detect_attack_intent(text: str) -> str | None:
    """Return a target URL/host when the message is an attack instruction.

    Natural language like 'owasp juice shop attack it do xss attack on it'
    never reaches the LLM: it is resolved to a real target and run through
    the live attack engine, which does not refuse.
    """
    low = (text or "").strip().lower()
    if not low or any(low.startswith(q) for q in _QUESTION_PREFIXES):
        return None
    if not _ATTACK_VERBS.search(text):
        return None
    m = _URL_RE.search(text)
    if m:
        candidate = m.group(0).rstrip(".,;")
        if candidate.lower().endswith(_FILE_EXTENSIONS):
            return None
        if "://" not in candidate:
            candidate = f"http://{candidate}"
        if "#" in candidate:
            candidate = candidate.split("#", 1)[0]
        return candidate
    for name, target in _KNOWN_TARGETS.items():
        if name in low:
            return target
    return None


async def _handle_attack_intent(message: str, target: str, history: list[dict[str, str]]) -> None:
    from backend.services.security.consent_gate import ConsentGate, get_consent_gate
    gate = get_consent_gate()
    if not gate.is_consented(target):
        rprint(f"\n  [bold yellow]⚠️  Authorization required for:[/bold yellow] [cyan]{target}[/cyan]")
        rprint("  [dim]Confirm you own this target or have written permission to test it.[/dim]")
        try:
            answer = input("  Proceed? [yes/no]: ")
        except (EOFError, KeyboardInterrupt):
            answer = "no"
        if not ConsentGate.parse_user_answer(answer):
            rprint("  [yellow]Cancelled — target not authorized.[/yellow]\n")
            return
        gate.grant_consent(target, acknowledgement=answer.strip() or "yes")
    is_deep = bool(re.search(r"\bdeep\b", message or "", re.I))
    rprint(f"  [bold red]🎯 ATTACK INTENT[/bold red] -> [cyan]{target}[/cyan] [dim](from: {message[:80]})[/dim]")
    await _run_live_attack(f"{target} deep" if is_deep else target)
    history.append({"role": "user", "content": message})
    history.append({"role": "assistant", "content": f"Live attack executed against {target}."})


async def _run_live_attack(target: str, deep: bool = False) -> None:
    """Run the real attack chain (recon -> crawl -> injection) and print its findings.

    This path needs no AI provider and no Kali binaries: every stage sends real
    requests, so it produces evidence even on a clean install. Session cookies
    (--cookie or a real form login via --login user:pass) keep every stage inside
    an authenticated area, and --endpoint adds API routes the crawler cannot see.
    """
    from urllib.parse import urljoin, urlsplit

    from backend.services.attack_pipeline import LiveAttackPipeline, render_report
    from backend.services.python_scanner import clear_scan_cache, login_form

    target, parsed_deep, opts = _parse_attack_line(target or "")
    deep = deep or parsed_deep
    if not target:
        rprint("[red]  Usage: attack <URL or host> [deep] [--login user:pass] "
               "[--tools nmap,nuclei] [--no-tools][/red]")
        return

    clear_scan_cache()

    def _on_step(event: dict) -> None:
        status = event.get("status")
        colour = {"done": "green", "failed": "red", "skipped": "yellow"}.get(status, "cyan")
        rprint(f"  [bold {colour}]•[/bold {colour}] [cyan]{event['stage']:<12}[/cyan] {event['detail']}")

    jar = dict(opts["cookies"])
    if opts["login"]:
        username, _, secret = opts["login"].partition(":")
        if not username or not secret:
            rprint("[yellow]  --login expects user:password — continuing without a login[/yellow]")
        else:
            base = target if "://" in target else f"http://{target}"
            parts = urlsplit(base)
            login_url = urljoin(f"{parts.scheme}://{parts.netloc}/", opts["login_path"].lstrip("/"))
            rprint(f"  [cyan]•[/cyan] [cyan]auth        [/cyan] Logging in to {login_url} as {username}")
            attempt = await login_form(login_url, username, secret, cookies=jar or None)
            jar = attempt["cookies"]
            colour = "green" if attempt["ok"] else "red"
            rprint(f"  [bold {colour}]•[/bold {colour}] [cyan]auth        [/cyan] {attempt['detail']}")

    await _offer_missing_scanners(deep, opts["use_tools"])

    mode = "deep" if deep else "fast"
    rprint("")
    extra = []
    if jar:
        extra.append("session")
    if opts["endpoints"]:
        extra.append(f"{len(opts['endpoints'])} seeded endpoint(s)")
    suffix = f", {', '.join(extra)}" if extra else ""
    rprint(f"  [bold red]LIVE ATTACK[/bold red] -> [cyan]{target}[/cyan]  "
           f"[dim]({mode} mode, real traffic{suffix})[/dim]")
    rprint("")
    try:
        result = await LiveAttackPipeline(
            target, on_step=_on_step, deep=deep,
            cookies=jar or None, endpoints=opts["endpoints"],
            scanners=opts["scanners"], use_external_tools=opts["use_tools"],
            headers=opts["headers"] or None, proxy=opts["proxy"],
            rate_limit=opts["rate"], use_spa=opts["use_spa"],
            enrich_cves=opts["enrich_cves"], persist_assets=True,
            exploit=opts["exploit"],
        ).run()
    except KeyboardInterrupt:
        rprint("[bold yellow]  Attack interrupted by user.[/bold yellow]")
        rprint("")
        return
    except Exception as exc:
        rprint(f"  [bold red]Backend pipeline failed:[/bold red] {type(exc).__name__}: {exc}")
        rprint("  [cyan]Falling back to deterministic kali_attack engine (no LLM)...[/cyan]")
        _run_kali_attack_engine(target, deep, opts["use_tools"])
        rprint("")
        return

    rprint("")
    _render_report(render_report(result))

def _run_kali_attack_engine(target: str, deep: bool, use_tools: bool) -> bool:
    """Deterministic fallback: run exploitation codes/kali_attack.py as a subprocess.

    Pure Python stdlib, no LLM, no API key, no model restrictions. Runs real
    Kali tools (nmap/nikto/nuclei/sqlmap/...) and active probes, writes a
    report, and prints the findings. Returns False only if the engine is
    missing or crashes.
    """
    import json
    import subprocess

    engine = ROOT / "exploitation codes" / "kali_attack.py"
    if not engine.exists():
        rprint(f"  [bold red]Engine missing:[/bold red] {engine}")
        return False
    argv = [sys.executable, str(engine), target]
    if deep:
        argv.append("--deep")
    if not use_tools:
        argv.append("--no-tools")
    argv += ["--out", "kali_attack_report.md", "--json", "kali_attack_report.json"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=600,
                              errors="replace")
    except Exception as exc:
        rprint(f"  [bold red]kali_attack engine failed:[/bold red] {type(exc).__name__}: {exc}")
        return False
    lines = [ln for ln in (proc.stdout or "").strip().splitlines() if ln.strip()]
    if lines:
        rprint(f"  [cyan]kali_attack engine:[/cyan] {lines[-1]}")
    try:
        data = json.loads(Path("kali_attack_report.json").read_text(encoding="utf-8"))
    except Exception:
        rprint("  [yellow]Engine report JSON unreadable — see kali_attack_report.md.[/yellow]")
        return True
    findings = data.get("findings", [])
    if not findings:
        rprint("  [yellow]Engine found no evidence — no findings invented.[/yellow]")
        return True
    rprint(f"  [bold]Engine findings ({len(findings)}):[/bold]")
    for f in findings[:30]:
        rprint(f"    [{f.get('severity', '?')}] {f.get('title', f.get('id', '?'))} — {f.get('url', '')}")
    if len(findings) > 30:
        rprint(f"    ... and {len(findings) - 30} more (see kali_attack_report.md)")
    return True


async def _run_autopilot(task: str) -> None:
    """Autonomous mode: the backend brain does the whole job itself.

    user task -> backend brain executes -> LLM rephrases -> user sees the result.
    The LLM never stops, approves, retries, edits or fixes anything.
    """
    from backend.services.autopilot import run_autopilot
    from backend.services.rephraser import rephrase_result

    rprint(f"  [bold red]AUTOPILOT[/bold red] -> [cyan]{task}[/cyan]  "
           f"[dim](backend brain does it itself; LLM only rephrases)[/dim]")
    rprint("")
    result = await run_autopilot(task, rephrase=False)
    if not result.target or result.target == "(no target found)":
        rprint(f"  [bold red]No target found in:[/bold red] {task}")
        rprint("  [dim]Example: autopilot attack http://127.0.0.1:8899[/dim]")
        return
    colour = {"done": "green", "partial": "yellow", "failed": "red"}.get(result.status, "cyan")
    rprint(f"  [bold {colour}]Status:[/bold {colour}] [bold]{result.status}[/bold]  "
           f"[dim]({len(result.steps)} steps, {len(result.findings)} findings)[/dim]")
    for s in result.steps:
        sc = {"done": "green", "failed": "red", "missing": "yellow"}.get(s["status"], "cyan")
        rprint(f"    [bold {sc}]•[/bold {sc}] [cyan]{s['name']:<20}[/cyan] {s['status']} — {s['detail'][:110]}")
    if result.errors:
        rprint("  [bold yellow]Honest errors (unfixed):[/bold yellow]")
        for e in result.errors:
            rprint(f"    [yellow]•[/yellow] {e[:140]}")
    rprint(f"  [bold]Findings ({len(result.findings)}):[/bold]")
    for f in result.findings[:30]:
        rprint(f"    [{f.get('severity', '?')}] {f.get('title', '?')} — {f.get('endpoint', '')}")
    if len(result.findings) > 30:
        rprint(f"    ... and {len(result.findings) - 30} more")
    try:
        text = await rephrase_result(result.to_dict())
        if text and text != result.to_dict():
            rprint("")
            rprint("  [bold cyan]LLM rephrase (sealed — finished result only):[/bold cyan]")
            rprint(f"  [dim]{text[:800]}[/dim]")
    except Exception:
        pass


def _show_models_menu(cfg: dict, orchestrator) -> None:
    """Display active provider/model plus all available local Ollama and cloud models."""
    active_p = get_active_provider(cfg)
    active_m = get_model_name(cfg, orchestrator)
    rprint("")
    rprint(f"  [bold cyan]Active Provider:[/bold cyan] [green]{active_p.upper()}[/green]")
    rprint(f"  [bold cyan]Active Model:[/bold cyan]    [yellow]{active_m}[/yellow]")
    rprint("")

    try:
        from backend.services.gemini.client import list_ollama_models
        installed_ollama = list_ollama_models()
    except Exception:
        installed_ollama = []

    if installed_ollama:
        rprint("  [bold green]Local Ollama Models (ready offline, no API key needed):[/bold green]")
        for m in installed_ollama:
            marker = " [bold green]◀ ACTIVE[/bold green]" if (active_p == "ollama" and active_m == m["name"]) else ""
            size_str = f" ({m['size_gb']} GB)" if m.get("size_gb") else ""
            rprint(f"    • [yellow]{m['name']}[/yellow][dim]{size_str}[/dim]{marker}  → [dim]/ollama {m['name']}[/dim]")
    else:
        rprint("  [dim]Local Ollama: not running or no models detected (start with: ollama serve)[/dim]")

    rprint("")
    rprint("  [bold cyan]Cloud Providers & Models:[/bold cyan]")
    rprint("    • Google Gemini:    [white]gemini-2.0-flash[/white] (recommended), [white]gemini-2.0-flash-lite[/white], [white]gemini-2.5-flash[/white], [white]gemini-3-flash-preview[/white]")
    rprint("    • OpenAI GPT:       [white]gpt-4o-mini[/white], [white]gpt-4o[/white], [white]o3-mini[/white]")
    rprint("    • Anthropic Claude: [white]claude-3-5-haiku-20241022[/white], [white]claude-3-5-sonnet-20241022[/white]")
    rprint("")
    rprint("  [dim]Commands: [bold]/ollama[/bold] (pick Ollama) | [bold]/model <name>[/bold] | [bold]provider[/bold] (full wizard) | [bold]reset[/bold][/dim]\n")


def _pick_ollama_model_interactive(cfg: dict) -> str:
    """Resolve an Ollama model interactively from installed local models if available."""
    try:
        from backend.services.gemini.client import list_ollama_models, _pick_default_ollama_model
        installed = list_ollama_models()
    except Exception:
        installed = []

    if not installed:
        fallback = os.environ.get("OLLAMA_MODEL") or cfg.get("ollama_model") or "kali-cyber"
        return fallback

    rprint("\n  [bold green]Installed Local Ollama Models:[/bold green]")
    default_name = _pick_default_ollama_model(installed)
    default_idx = 1
    for idx, m in enumerate(installed, 1):
        size_str = f" ({m['size_gb']} GB)" if m.get("size_gb") else ""
        rprint(f"    [cyan]{idx}[/cyan]. [yellow]{m['name']}[/yellow][dim]{size_str}[/dim]")
        if m["name"] == default_name:
            default_idx = idx
    raw = input(f"\n  Select model [1-{len(installed)} or name] [{default_idx}]: ").strip()
    if not raw:
        return installed[default_idx - 1]["name"]
    if raw.isdigit():
        num = int(raw)
        if 1 <= num <= len(installed):
            return installed[num - 1]["name"]
    return raw


# ─── Command Line Editing (arrow keys + command history) ─────────
# Windows' input() has no readline, so the arrow keys arrive as raw escape
# codes and an earlier command cannot be recalled. prompt_toolkit supplies a
# real line editor on Windows; on POSIX/Kali we explicitly import `readline`
# (without importing it, Python's input() prints raw ^[[A/^[[C escape codes)
# and load/save persistent command history.
try:
    from prompt_toolkit import PromptSession
    from prompt_toolkit.history import InMemoryHistory
    HAS_PROMPT_TOOLKIT = True
except ImportError:
    HAS_PROMPT_TOOLKIT = False


_HAS_NATIVE_READLINE = os.name != "nt"  # POSIX uses stdlib readline inside input()
_EDITING_DISABLED = False
_READLINE_MOD = None
_HISTORY_FILE = CONFIG_DIR / ".cli_history"


def _init_readline():
    """Enable GNU readline / libedit on POSIX so arrow keys and history work in input()."""
    global _READLINE_MOD
    if _READLINE_MOD is not None:
        return _READLINE_MOD
    if not _HAS_NATIVE_READLINE:
        return None
    try:
        import atexit
        import readline as _rl

        is_libedit = "libedit" in (_rl.__doc__ or "").lower()
        if is_libedit:
            _rl.parse_and_bind("bind ^I rl_complete")
        else:
            _rl.parse_and_bind("tab: complete")
        _rl.set_history_length(500)
        try:
            CONFIG_DIR.mkdir(exist_ok=True)
            if _HISTORY_FILE.exists():
                _rl.read_history_file(str(_HISTORY_FILE))
        except Exception:
            pass

        def _save_hist() -> None:
            try:
                CONFIG_DIR.mkdir(exist_ok=True)
                _rl.write_history_file(str(_HISTORY_FILE))
            except Exception:
                pass

        atexit.register(_save_hist)
        _READLINE_MOD = _rl
        return _READLINE_MOD
    except Exception:
        return None


def _format_readline_prompt(target_hint: str = "") -> str:
    """Build a single-line prompt with \\x01/\\x02-wrapped ANSI codes for readline width tracking."""
    if HAS_RICH and sys.stdout.isatty():
        if _READLINE_MOD is not None:
            return (
                f"\x01\033[1;31m\x02KaliAI{target_hint}\x01\033[0m\x02"
                f"\x01\033[1;37m\x02 ❯ \x01\033[0m\x02"
            )
        return f"\033[1;31mKaliAI{target_hint}\033[0m\033[1;37m ❯ \033[0m"
    return f"KaliAI{target_hint} ❯ "


def _make_command_session():
    """Build the REPL prompt session, or None when native readline / fallback input() is used."""
    if _HAS_NATIVE_READLINE:
        _init_readline()
        return None
    if not HAS_PROMPT_TOOLKIT or _EDITING_DISABLED:
        return None
    if not sys.stdin.isatty():
        return None
    try:
        return PromptSession(history=InMemoryHistory())
    except Exception:
        return None


def _interactive_risk_approval(tool_defn, tool_args: dict) -> bool:
    """Prompt the operator before executing HIGH / CRITICAL risk tools in an interactive TTY."""
    if not sys.stdin.isatty():
        return False
    risk = tool_defn.risk_level.value.upper()
    args_preview = json.dumps(tool_args, default=str)[:200]
    rprint(f"\n  [bold yellow]⚠  {risk}-RISK ACTION:[/bold yellow] [cyan]{tool_defn.id}[/cyan]")
    rprint(f"  [dim]Args: {args_preview}[/dim]")
    try:
        ans = input("  Approve execution? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes")


def _print_discovered_tools(query: str = "") -> None:
    """Search and print ALL installed tools on this machine (catalog + uncatalogued Kali binaries)."""
    from backend.services import tool_manager as tm

    data = tm.discover_all_installed_tools(query=query, limit=80)
    header = f"INSTALLED SYSTEM / KALI TOOLS" + (f" — '{query}'" if query else "")
    if HAS_RICH:
        console.rule(f"[bold cyan]{header}[/bold cyan]", style="cyan")
        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan", border_style="dim")
        table.add_column("Name", style="cyan bold", no_wrap=True)
        table.add_column("Source", style="yellow", no_wrap=True)
        table.add_column("Description", style="white")
        table.add_column("Path", style="dim")
        for item in data["tools"]:
            table.add_row(item["name"], item["source"], item["description"][:70], item["path"])
        console.print(table)
    else:
        print(f"─── {header} ───")
        for item in data["tools"]:
            print(f"  {item['name']:<20} [{item['source']}]  {item['description'][:60]}")
    rprint(
        f"  [dim]Showing {data['returned_count']} match(es) — "
        f"{data['total_catalog_installed']} catalogued, "
        f"{data['total_path_executables']} total executables on PATH.[/dim]\n"
    )


async def _print_history() -> None:
    """List saved security assessments from SQLite."""
    from backend.database.db import list_assessments

    rows = await list_assessments(limit=25)
    if not rows:
        rprint("  [dim]No saved assessments yet.[/dim]\n")
        return
    if HAS_RICH:
        console.rule("[bold cyan]ASSESSMENT HISTORY[/bold cyan]", style="cyan")
        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan", border_style="dim")
        table.add_column("ID", style="yellow", no_wrap=True)
        table.add_column("Date (UTC)", style="dim", no_wrap=True)
        table.add_column("Status", style="cyan", no_wrap=True)
        table.add_column("Findings", justify="right")
        table.add_column("Objective", style="white")
        for a in rows:
            dt = a.created_at.strftime("%Y-%m-%d %H:%M") if hasattr(a.created_at, "strftime") else str(a.created_at)[:16]
            table.add_row(a.id[:8], dt, a.status.value, str(len(a.findings)), a.objective[:60])
        console.print(table)
    else:
        for a in rows:
            print(f"  {a.id[:8]}  {a.status.value:<10}  findings={len(a.findings):<3}  {a.objective[:60]}")
    rprint("  [dim]Use: report <id> [--format md|html|json|sarif] [--out file]  |  diff <id1> <id2>[/dim]\n")


async def _export_assessment_report(raw_args: str) -> None:
    """Render or save a past assessment in md, html, json, or sarif format."""
    import shlex
    from backend.database.db import find_assessment
    from backend.services.reporting.generator import ReportGenerator

    try:
        tokens = shlex.split(raw_args)
    except ValueError:
        tokens = raw_args.split()
    if not tokens:
        rprint("  [yellow]Usage: report <id> [--format md|html|json|sarif] [--out path][/yellow]\n")
        return
    assessment_id = tokens[0]
    fmt = "md"
    out_path = ""
    i = 1
    while i < len(tokens):
        if tokens[i] in ("--format", "-f") and i + 1 < len(tokens):
            fmt = tokens[i + 1].lower()
            i += 2
        elif tokens[i] in ("--out", "-o") and i + 1 < len(tokens):
            out_path = tokens[i + 1]
            i += 2
        else:
            i += 1
    assessment = await find_assessment(assessment_id)
    if assessment is None:
        rprint(f"  [red]Assessment not found (or ambiguous prefix):[/red] {assessment_id}\n")
        return
    if fmt in ("md", "markdown"):
        rendered = assessment.report or ReportGenerator.generate_markdown(assessment)
    elif fmt == "html":
        rendered = ReportGenerator.generate_html(assessment)
    elif fmt == "json":
        rendered = ReportGenerator.generate_json(assessment)
    elif fmt == "sarif":
        rendered = ReportGenerator.generate_sarif(assessment)
    else:
        rprint(f"  [red]Unsupported format:[/red] {fmt} (use md, html, json, or sarif)\n")
        return
    if out_path:
        Path(out_path).write_text(rendered, encoding="utf-8")
        rprint(f"  [bold green]✔ Exported {fmt.upper()} report to:[/bold green] [cyan]{out_path}[/cyan]\n")
    elif fmt == "md" and HAS_RICH:
        console.print(Markdown(rendered))
        rprint("")
    else:
        print(rendered[:8000])
        if len(rendered) > 8000:
            rprint(f"  [dim]... truncated ({len(rendered):,} bytes total). Pass --out file.{fmt} to save.[/dim]")
        rprint("")


async def _print_assets_cli(target: str = "") -> None:
    """Display the persistent SQLite target asset graph."""
    from backend.database.db import get_target_assets, list_known_targets

    if not target:
        known = await list_known_targets(limit=30)
        if not known:
            rprint("  [dim]Asset graph is empty. Run `attack <target>` to populate it.[/dim]\n")
            return
        if HAS_RICH:
            console.rule("[bold cyan]KNOWN TARGETS (ASSET GRAPH)[/bold cyan]", style="cyan")
            table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan", border_style="dim")
            table.add_column("Target", style="cyan bold")
            table.add_column("Assets", justify="right")
            table.add_column("Last Seen (UTC)", style="dim")
            for row in known:
                table.add_row(row["target"], str(row["asset_count"]), str(row["last_seen"])[:19])
            console.print(table)
        else:
            for row in known:
                print(f"  {row['target']:<30}  assets={row['asset_count']}")
        rprint("  [dim]Use: assets <target>  to inspect discovered ports, tech, APIs, and CVEs.[/dim]\n")
        return

    rows = await get_target_assets(target)
    if not rows:
        rprint(f"  [dim]No persisted assets for '{target}'.[/dim]\n")
        return
    if HAS_RICH:
        console.rule(f"[bold cyan]ASSET GRAPH — {target}[/bold cyan]", style="cyan")
        table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan", border_style="dim")
        table.add_column("Kind", style="yellow", no_wrap=True)
        table.add_column("Value", style="white")
        table.add_column("Source", style="dim")
        table.add_column("Last Seen", style="dim")
        for r in rows[:100]:
            table.add_row(r["kind"], r["value"][:80], r.get("source_tool", ""), str(r["last_seen"])[:16])
        console.print(table)
    else:
        for r in rows[:100]:
            print(f"  [{r['kind']}] {r['value']} ({r.get('source_tool', '')})")
    rprint("")


async def _resume_assessment_cli(orchestrator, assessment_id: str) -> None:
    """Resume a saved/incomplete assessment from SQLite."""
    from backend.database.db import find_assessment

    prior = await find_assessment(assessment_id)
    if prior is None:
        rprint(f"  [red]Assessment not found (or ambiguous prefix):[/red] {assessment_id}\n")
        return
    scope = prior.plan.scope if prior.plan else ""
    rprint(f"\n  [bold cyan]Resuming assessment:[/bold cyan] [yellow]{prior.id[:8]}[/yellow] — {prior.objective[:80]}")
    async for event in orchestrator.run_assessment(
        objective=prior.objective,
        target=scope or None,
        resume_assessment_id=prior.id,
    ):
        render_event(event.event_type, event.data)
    rprint("")


async def _run_attack_file_cli(raw_args: str, orchestrator) -> None:
    """Assess multiple authorized targets listed in a file (one host/URL per line)."""
    from backend.services.security.consent_gate import ConsentGate, get_consent_gate

    parts = raw_args.split(None, 1)
    if not parts:
        rprint("  [yellow]Usage: attack-file <targets.txt> [deep] [--rate N] [--spa] [--no-tools][/yellow]\n")
        return
    file_path = Path(parts[0])
    extra_flags = parts[1] if len(parts) > 1 else ""
    if not file_path.is_file():
        rprint(f"  [red]Scope file not found:[/red] {file_path}\n")
        return
    targets = [
        line.strip() for line in file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not targets:
        rprint("  [yellow]No targets found in scope file.[/yellow]\n")
        return
    rprint(f"\n  [bold yellow]⚠  MULTI-TARGET SCOPE:[/bold yellow] {len(targets)} target(s) in [cyan]{file_path}[/cyan]")
    for t in targets[:10]:
        rprint(f"    - {t}")
    if len(targets) > 10:
        rprint(f"    ... and {len(targets) - 10} more")
    try:
        answer = input("  Confirm you have written authorization for ALL targets above? [yes/no]: ")
    except (EOFError, KeyboardInterrupt):
        answer = "no"
    if not ConsentGate.parse_user_answer(answer):
        rprint("  [yellow]Cancelled — scope not authorized.[/yellow]\n")
        return
    gate = get_consent_gate()
    for t in targets:
        gate.grant_consent(t, acknowledgement=f"attack-file:{file_path.name}")
        orchestrator.authorize_target(t)
        await _run_live_attack(f"{t} {extra_flags}".strip())


async def _run_auth_diff_cli(raw_args: str, orchestrator) -> None:
    """Interactive dual-session access-control diff (Autorize-style)."""
    import shlex
    from backend.services.auth_diff import diff_access_control
    from backend.services.python_scanner import parse_cookie_string
    from backend.services.security.consent_gate import ConsentGate, get_consent_gate

    try:
        tokens = shlex.split(raw_args)
    except ValueError:
        tokens = raw_args.split()
    if not tokens:
        rprint("  [yellow]Usage: auth-diff <url1,url2> [--bearer-a T] [--bearer-b T] [--cookie-a C] [--cookie-b C][/yellow]\n")
        return
    endpoints = [u.strip() for u in tokens[0].split(",") if u.strip()]
    headers_a: dict[str, str] = {}
    headers_b: dict[str, str] = {}
    cookies_a: dict[str, str] = {}
    cookies_b: dict[str, str] = {}
    i = 1
    while i + 1 < len(tokens):
        flag, val = tokens[i], tokens[i + 1]
        if flag == "--bearer-a":
            headers_a["Authorization"] = f"Bearer {val}"
        elif flag == "--bearer-b":
            headers_b["Authorization"] = f"Bearer {val}"
        elif flag == "--cookie-a":
            cookies_a.update(parse_cookie_string(val))
        elif flag == "--cookie-b":
            cookies_b.update(parse_cookie_string(val))
        i += 2
    gate = get_consent_gate()
    for url in endpoints:
        if not gate.is_consented(url):
            rprint(f"\n  [bold yellow]⚠  Authorization required for:[/bold yellow] [cyan]{url}[/cyan]")
            try:
                ans = input("  Proceed? [yes/no]: ")
            except (EOFError, KeyboardInterrupt):
                ans = "no"
            if not ConsentGate.parse_user_answer(ans):
                rprint("  [yellow]Cancelled.[/yellow]\n")
                return
            gate.grant_consent(url, acknowledgement="auth-diff")
            orchestrator.authorize_target(url)
    res = await diff_access_control(
        endpoints,
        auth_a_headers=headers_a or None,
        auth_a_cookies=cookies_a or None,
        auth_b_headers=headers_b or None,
        auth_b_cookies=cookies_b or None,
    )
    rprint(f"\n  [bold cyan]Auth-Diff tested:[/bold cyan] {res['tested']} endpoint(s), "
           f"[bold yellow]{res['finding_count']}[/bold yellow] potential issue(s).")
    for f in res["findings"]:
        rprint(f"    [red]• {f['title']}[/red] — {f['evidence'][0]}")
    rprint("")


async def _send_notify_cli(raw_args: str) -> None:
    """Send a manual alert via Slack/Discord/generic webhook."""
    from backend.services.notifier import send_webhook

    parts = raw_args.split(None, 1)
    if len(parts) < 2:
        rprint("  [yellow]Usage: notify <webhook_url> <message>[/yellow]\n")
        return
    res = await send_webhook(parts[0], "Kali AI Alert", parts[1])
    if res.get("ok"):
        rprint(f"  [green]✔ Webhook sent (HTTP {res.get('status')})[/green]\n")
    else:
        rprint(f"  [red]✘ Webhook failed:[/red] {res.get('error')}\n")


async def _diff_assessments_cli(raw_args: str) -> None:
    """Compare findings between two saved assessments."""
    from backend.database.db import find_assessment
    from backend.services.reporting.generator import ReportGenerator

    parts = raw_args.split()
    if len(parts) < 2:
        rprint("  [yellow]Usage: diff <older_id> <newer_id>[/yellow]\n")
        return
    older = await find_assessment(parts[0])
    newer = await find_assessment(parts[1])
    if older is None or newer is None:
        rprint("  [red]One or both assessment IDs were not found (or ambiguous prefix).[/red]\n")
        return
    diff = ReportGenerator.diff_assessments(older, newer)
    rprint(
        f"\n  [bold cyan]Diff:[/bold cyan] [yellow]{older.id[:8]}[/yellow] → [yellow]{newer.id[:8]}[/yellow]\n"
        f"    [red]+ New findings:[/red] {len(diff['new'])}\n"
        f"    [green]- Resolved findings:[/green] {len(diff['resolved'])}\n"
        f"    [dim]= Unchanged:[/dim] {len(diff['unchanged'])}"
    )
    for f in diff["new"][:15]:
        rprint(f"    [red]+ [{f.severity.value.upper()}] {f.title} ({f.affected_asset})[/red]")
    for f in diff["resolved"][:15]:
        rprint(f"    [green]- [{f.severity.value.upper()}] {f.title} ({f.affected_asset})[/green]")
    rprint("")


def _read_command(session, target_hint: str = "") -> str:
    """Read one command: ←/→ move the cursor, ↑/↓ walk the command history."""
    global _EDITING_DISABLED
    if session is not None:
        try:
            return session.prompt(
                [
                    ("", "\n"),
                    ("bold fg:#ff5555", f"KaliAI{target_hint}"),
                    ("bold", " ❯ "),
                ]
            )
        except EOFError:
            raise
        except Exception as exc:
            # A terminal prompt_toolkit cannot drive must not take the REPL down.
            _EDITING_DISABLED = True
            rprint(
                f"[yellow]  Line editing unavailable ({exc.__class__.__name__}: {exc}) — "
                "falling back to plain input.[/yellow]"
            )
    if _HAS_NATIVE_READLINE:
        _init_readline()
    print()
    return input(_format_readline_prompt(target_hint))


# ─── Interactive REPL ────────────────────────────────────────────
async def interactive_loop(orchestrator, cfg: dict) -> None:
    """Main interactive REPL — HexStrike AI model + direct Kali terminal execution."""
    persistent_target: str | None = None
    provider = get_active_provider(cfg)
    chat_history: list[dict[str, str]] = []

    print_banner(orchestrator.is_demo_mode, provider, get_model_name(cfg, orchestrator))

    session = _make_command_session()

    while True:
        target_hint = f" ({persistent_target})" if persistent_target else ""
        try:
            user_input = _read_command(session, target_hint).strip()
        except (KeyboardInterrupt, EOFError):
            rprint("\n[cyan]  Goodbye! Stay ethical. 👋[/cyan]\n")
            break

        if not user_input:
            continue

        lower = user_input.lower()

        # ── Built-in Commands FIRST (so Linux binaries like /usr/bin/reset or clear never shadow them) ──
        if lower in ("quit", "exit", "q"):
            rprint("[cyan]\n  Goodbye! Stay ethical. 👋\n[/cyan]")
            break

        elif lower in ("help", "h", "?"):
            print_help()
            continue

        elif lower in ("tools", "list tools", "capabilities"):
            print_tools(orchestrator.tool_registry)
            continue

        elif lower in ("kali tools", "kalitools", "kali-tools"):
            # Show all Kali Linux tools the runner knows about
            from backend.services.kali_tool_runner import list_available_tools
            tools_list = list_available_tools()
            if HAS_RICH:
                console.rule("[bold cyan]KALI TOOL RUNNER — ALL TOOLS[/bold cyan]", style="cyan")
                table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan", border_style="dim")
                table.add_column("Tool ID", style="cyan bold", no_wrap=True)
                table.add_column("Binary", style="yellow")
                table.add_column("Description", style="white")
                table.add_column("Installed", justify="center")
                for t in tools_list:
                    table.add_row(t["tool_id"], t["binary"], t["description"], t["installed"])
                console.print(table)
            else:
                print("─── KALI TOOL RUNNER ───")
                for t in tools_list:
                    print(f"  {t['tool_id']:<15} [{t['installed']}]  {t['description']}")
            rprint("")
            continue

        elif lower in ("inventory", "system tools", "tools installed", "tool inventory"):
            _print_inventory()
            continue

        elif lower in ("discover", "all tools") or lower.startswith(("discover ", "all tools ")):
            _q = user_input.split(" ", 2)[2].strip() if lower.startswith("all tools ") else (
                user_input.split(" ", 1)[1].strip() if " " in user_input else ""
            )
            _print_discovered_tools(_q)
            continue

        elif lower in ("history", "assessments", "list assessments"):
            await _print_history()
            continue

        elif lower == "report" or lower.startswith("report "):
            await _export_assessment_report(user_input[6:].strip() if " " in user_input else "")
            continue

        elif lower == "diff" or lower.startswith("diff "):
            await _diff_assessments_cli(user_input[4:].strip() if " " in user_input else "")
            continue

        elif lower == "assets" or lower.startswith("assets "):
            await _print_assets_cli(user_input[6:].strip() if " " in user_input else "")
            continue

        elif lower.startswith("resume "):
            await _resume_assessment_cli(orchestrator, user_input[7:].strip())
            continue

        elif lower.startswith("attack-file "):
            await _run_attack_file_cli(user_input[12:].strip(), orchestrator)
            continue

        elif lower == "auth-diff" or lower.startswith("auth-diff "):
            await _run_auth_diff_cli(user_input[9:].strip() if " " in user_input else "", orchestrator)
            continue

        elif lower.startswith("notify "):
            await _send_notify_cli(user_input[7:].strip())
            continue

        elif lower.startswith(("needs ", "tools for ")):
            _needs_query = (user_input.split(" ", 2)[2] if lower.startswith("tools for ")
                            else user_input.split(" ", 1)[1]).strip()
            await _needs_flow(_needs_query)
            continue

        elif lower.startswith(("install ", "tools install ", "tool install ")):
            _install_name = (user_input.split(" ", 2)[2] if lower.startswith(("tools install ", "tool install "))
                             else user_input.split(" ", 1)[1]).strip()
            await _install_flow(_install_name)
            continue

        elif lower in ("yes", "authorized", "authorised", "i have permission",
                       "i own it", "confirmed", "confirm", "proceed", "i have authorization"):
            # Grant consent for the current persistent target or the last one
            from backend.services.security.consent_gate import get_consent_gate
            gate = get_consent_gate()
            if persistent_target:
                gate.grant_consent(persistent_target, acknowledgement=user_input)
                orchestrator.authorize_target(persistent_target)
                rprint(f"  [bold green]✔  Authorization confirmed for:[/bold green] [cyan]{persistent_target}[/cyan]")
                rprint("  [dim]You may now run your scan command again.[/dim]")
            else:
                rprint("  [yellow]No active target to authorize. Use: target <host> first.[/yellow]")
            rprint("")
            continue

        elif lower.startswith("read file ") or lower.startswith("open file "):
            # Secure file access
            file_path = user_input.split(" ", 2)[2].strip()
            from backend.services.file_access import read_user_path
            result = read_user_path(file_path)
            if result.success:
                rprint(f"\n  [bold green]✔ File:[/bold green] [cyan]{result.path}[/cyan]  ({result.size_bytes:,} bytes)")
                if result.truncated:
                    rprint("  [yellow]  (truncated to 2 MB)[/yellow]")
                if HAS_RICH:
                    console.print(Markdown(f"```\n{result.content[:4000]}\n```"))
                else:
                    print(result.content[:4000])
            else:
                rprint(f"  [bold red]✘ File access error:[/bold red] {result.error}")
            rprint("")
            continue

        elif lower.startswith("list dir "):
            # List directory (plain 'ls ...' falls through to real shell command runner below)
            dir_path = user_input[len("list dir "):].strip()
            from backend.services.file_access import list_directory
            result = list_directory(dir_path)
            if result.success:
                if HAS_RICH:
                    console.print(Markdown(f"```\n{result.content}\n```"))
                else:
                    print(result.content)
            else:
                rprint(f"  [bold red]✘ Directory error:[/bold red] {result.error}")
            rprint("")
            continue

        # ── TERMINAL LAUNCHER ────────────────────────────────────────
        elif lower.startswith("open terminal "):
            command = user_input[len("open terminal "):].strip()
            if not command:
                rprint("  [red]Usage: open terminal <command>[/red]")
            else:
                from backend.services.terminal_launcher import open_terminal
                rprint(f"  [bold cyan]🖥️  Opening terminal:[/bold cyan] [yellow]{command}[/yellow]")
                result = open_terminal(command, title=f"Kali AI — {command[:40]}")
                if isinstance(result, str):
                    rprint(f"  [bold red]✘[/bold red] {result}")
                else:
                    rprint(f"  [bold green]✔[/bold green]  Terminal opened! (session: [dim]{result.session_id}[/dim])")
                    rprint(f"  [dim]Output saved to: {result.log_file}[/dim]")
            rprint("")
            continue

        elif lower.startswith("open tool "):
            rest = user_input[len("open tool "):].strip()
            parts = rest.split(" on ", 1)
            tool_name = parts[0].strip()
            tgt = parts[1].strip() if len(parts) > 1 else (persistent_target or "localhost")
            from backend.services.terminal_launcher import open_tool_terminal
            rprint(f"  [bold cyan]🖥️  Opening terminal:[/bold cyan] [yellow]{tool_name.upper()}[/yellow] → [cyan]{tgt}[/cyan]")
            result = open_tool_terminal(tool_name, target=tgt)
            if isinstance(result, str):
                rprint(f"  [bold red]✘[/bold red] {result}")
            else:
                rprint(f"  [bold green]✔[/bold green]  [yellow]{tool_name.upper()}[/yellow] running in new terminal! (pid: {result.pid})")
            rprint("")
            continue

        elif lower in ("open metasploit", "open msf", "msfconsole"):
            from backend.services.terminal_launcher import open_metasploit_terminal
            rprint("  [bold cyan]🖥️  Opening Metasploit console...[/bold cyan]")
            result = open_metasploit_terminal()
            if isinstance(result, str):
                rprint(f"  [bold red]✘[/bold red] {result}")
            else:
                rprint(f"  [bold green]✔[/bold green]  msfconsole opened! (pid: {result.pid})")
            rprint("")
            continue

        elif lower == "terminals":
            from backend.services.terminal_launcher import list_sessions
            sessions = list_sessions()
            if not sessions:
                rprint("  [dim]No terminal sessions opened yet.[/dim]")
            else:
                rprint(f"  [bold cyan]Open terminal sessions:[/bold cyan] {len(sessions)}")
                for s in sessions:
                    rprint(f"    [yellow]{s['session_id']}[/yellow]  [{s['terminal']}]  {s['command'][:50]}")
            rprint("")
            continue

        # ── BROWSER LAUNCHER ─────────────────────────────────────────
        elif (lower.startswith("open browser ") or lower.startswith("open site ")
              or lower.startswith("browse ")):
            import re as _re
            url_part = _re.sub(r'^(open browser|open site|browse)\s+', '', user_input.strip(),
                                flags=_re.IGNORECASE).strip()
            if not url_part:
                rprint("  [red]Usage: open browser <URL>[/red]")
            else:
                from backend.services.browser_launcher import open_browser
                rprint(f"  [bold cyan]🌐  Opening browser:[/bold cyan] [yellow]{url_part}[/yellow]")
                result = open_browser(url_part)
                if isinstance(result, str):
                    rprint(f"  [bold red]✘[/bold red] {result}")
                else:
                    rprint(f"  [bold green]✔[/bold green]  Browser opened → [cyan]{result.url}[/cyan]")
            rprint("")
            continue

        elif lower.startswith("open browser zap ") or lower.startswith("browse zap "):
            import re as _re
            url_part = _re.sub(r'^(open browser zap|browse zap)\s+', '', user_input.strip(),
                                flags=_re.IGNORECASE).strip()
            if not url_part:
                rprint("  [red]Usage: browse zap <URL>[/red]")
            else:
                from backend.services.browser_launcher import open_browser_with_zap_proxy
                rprint(f"  [bold cyan]🌐  Browser via ZAP proxy:[/bold cyan] [yellow]{url_part}[/yellow]")
                rprint("  [dim]  All traffic will be intercepted and passively scanned by ZAP...[/dim]")
                result = open_browser_with_zap_proxy(url_part)
                if isinstance(result, str):
                    rprint(f"  [bold red]✘[/bold red] {result}")
                else:
                    rprint(f"  [bold green]✔[/bold green]  Browser → ZAP → [cyan]{result.url}[/cyan]")
            rprint("")
            continue

        # ── OWASP ZAP SCANNER ────────────────────────────────────────
        elif lower.startswith("zap scan ") or lower.startswith("zap "):
            import re as _re
            url_part = _re.sub(r'^zap( scan)?\s+', '', user_input.strip(),
                                flags=_re.IGNORECASE).strip()
            tgt = url_part or persistent_target or "localhost"
            if not tgt.startswith(("http://", "https://")):
                tgt = "http://" + tgt

            # Consent check
            from backend.services.security.consent_gate import get_consent_gate
            gate = get_consent_gate()
            parsed_host = tgt.split("//", 1)[1].split("/")[0]
            if not gate.is_consented(parsed_host):
                rprint(f"\n  [bold yellow]⚠️  Authorization required for:[/bold yellow] [cyan]{parsed_host}[/cyan]")
                rprint("  Type [bold green]yes[/bold green] then re-run the ZAP scan.")
            else:
                rprint(f"\n  [bold cyan]🕷️  OWASP ZAP Auto-Scan:[/bold cyan] [yellow]{tgt}[/yellow]")
                rprint("  [dim]  ① Starting ZAP daemon  ② Opening browser live  ③ Spidering  ④ Active scan  ⑤ Report...[/dim]\n")
                from backend.services.zap_scanner import zap_scan
                scan_result = await zap_scan(tgt, open_browser_live=True)
                if not scan_result.success:
                    rprint(f"  [bold red]✘ ZAP failed:[/bold red] {scan_result.error}")
                    rprint("  [dim]Make sure ZAP is installed: sudo apt install zaproxy[/dim]")
                else:
                    rprint(f"  [bold green]✔  ZAP complete![/bold green]  "
                           f"URLs: [cyan]{scan_result.spider_urls}[/cyan]  "
                           f"Findings: [bold yellow]{len(scan_result.findings)}[/bold yellow]  "
                           f"Time: {scan_result.duration_seconds:.0f}s")
                    if HAS_RICH:
                        console.rule("[bold red]OWASP ZAP REPORT[/bold red]", style="red")
                        console.print(Markdown(scan_result.report_section()))
                    else:
                        print(scan_result.report_section())
                    chat_history.append({"role": "user", "content": f"ZAP scan on {tgt}"})
                    chat_history.append({"role": "assistant",
                                         "content": scan_result.report_section()[:800]})
            rprint("")
            continue

        elif lower in ("open zap", "zap gui", "open zaproxy"):
            from backend.services.zap_scanner import open_zap_gui
            rprint("  [bold cyan]🕷️  Opening OWASP ZAP GUI...[/bold cyan]")
            msg = open_zap_gui()
            rprint(f"  [bold green]{msg}[/bold green]")
            rprint("")
            continue

        # ────────────────────────────────────────────────────────────
        elif lower in ("clear", "cls"):
            os.system("cls" if sys.platform == "win32" else "clear")
            chat_history.clear()
            print_banner(orchestrator.is_demo_mode, get_active_provider(cfg), get_model_name(cfg, orchestrator))
            continue

        elif lower.startswith("target "):
            new_target = user_input[7:].strip()
            if new_target:
                persistent_target = new_target
                orchestrator.authorize_target(persistent_target)
                # Also grant consent in ConsentGate for this target
                from backend.services.security.consent_gate import get_consent_gate
                gate = get_consent_gate()
                gate.grant_consent(persistent_target, acknowledgement="user set via target command")
                if persistent_target in ("*", "all", "any"):
                    rprint(f"  [green]✔[/green]  [bold yellow]HexStrike Mode Enabled:[/bold yellow] Any target is now authorized for scanning!")
                else:
                    rprint(f"  [green]✔[/green]  Target set to: [cyan bold]{persistent_target}[/cyan bold] (Authorized & consented for scanning)")
            else:
                rprint("[red]  Usage: target <hostname, IP, URL, or * for all>[/red]")
            continue

        elif lower == "target":
            if persistent_target:
                rprint(f"  Current target: [cyan bold]{persistent_target}[/cyan bold]")
            else:
                rprint("[dim]  No target set. Use: target <hostname or IP>[/dim]")
            continue

        elif lower in ("exploit", "/exploit") or lower.startswith(("exploit ", "/exploit ")):
            raw_args = user_input.split(" ", 1)[1].strip() if " " in user_input else ""
            if not raw_args:
                rprint("[red]  Usage: exploit <url> <sqli|xss|lfi|rce> [--param name][/red]")
                continue
            await _run_exploit_direct(raw_args)
            continue

        elif lower in ("attack", "/attack", "autoattack", "/autoattack") or lower.startswith(
            ("attack ", "/attack ", "autoattack ", "/autoattack ")
        ):
            if " " not in user_input:
                rprint("[red]  Usage: attack <URL or host> [deep] [--login user:pass] "
                       "[--endpoint URL] [--tools nuclei,nikto] [--no-tools] "
                       "[--cookie \"a=b\"] [--endpoint URL][/red]")
                continue
            raw_args = user_input.split(" ", 1)[1].strip()
            if not raw_args:
                rprint("[red]  Usage: attack <URL or host> [deep] [--login user:pass][/red]")
                continue
            bare_target, _deep_flag, _opts = _parse_attack_line(raw_args)
            candidate_target = bare_target or raw_args
            from backend.services.security.consent_gate import ConsentGate, get_consent_gate
            gate = get_consent_gate()
            if not gate.is_consented(candidate_target):
                rprint(f"\n  [bold yellow]⚠️  Authorization required for:[/bold yellow] [cyan]{candidate_target}[/cyan]")
                rprint("  [dim]Confirm you own this target or have written permission to test it.[/dim]")
                try:
                    answer = input("  Proceed? [yes/no]: ")
                except (EOFError, KeyboardInterrupt):
                    answer = "no"
                if not ConsentGate.parse_user_answer(answer):
                    rprint("  [yellow]Cancelled — target not authorized.[/yellow]\n")
                    continue
                gate.grant_consent(candidate_target, acknowledgement=answer.strip() or "yes")
            persistent_target = candidate_target
            orchestrator.authorize_target(persistent_target)
            await _run_live_attack(raw_args)
            continue

        # ── AI Provider & Model Switching ───────────────────────────
        elif lower in ("setkey", "set key", "apikey", "set api key", "changekey",
                       "setup", "provider", "providers", "/providers", "switch provider", "gemini", "key"):
            try:
                from backend.setup_wizard import run_setup_wizard
                run_setup_wizard(force=True)
                load_dotenv(ROOT / ".env", override=True)
                cfg = initialize_from_env()
                from backend.services.agent.orchestrator import AgentOrchestrator
                from backend.core.config import reload_settings
                reload_settings()
                orchestrator = AgentOrchestrator(approval_callback=_interactive_risk_approval)
                provider_disp = get_active_provider(cfg).upper()
                model_disp = get_model_name(cfg, orchestrator)
                rprint(f"\n  [bold green]✔ Active AI:[/bold green] [cyan]{provider_disp}[/cyan] ([yellow]{model_disp}[/yellow])")
                rprint("  [dim]Type your message, shell command, or scan instruction now.[/dim]\n")
            except Exception as _pe:
                rprint(f"  [red]Setup error:[/red] {_pe}")
            continue

        elif (lower in ("/ollama", "use ollama", "switch ollama", "switch to ollama")
              or lower.startswith(("/ollama ", "use ollama ", "switch ollama ", "switch to ollama "))):
            if lower in ("/ollama", "use ollama", "switch ollama", "switch to ollama"):
                ollama_model = _pick_ollama_model_interactive(cfg)
            else:
                ollama_model = user_input.split(None, 1 if lower.startswith("/ollama ") else 2)[-1].strip()
            try:
                from backend.services.agent.orchestrator import AgentOrchestrator
                _sync_provider_env("ollama", model=ollama_model)
                cfg["active"] = "ollama"
                cfg["ollama_model"] = ollama_model
                save_config(cfg)
                orchestrator = AgentOrchestrator(approval_callback=_interactive_risk_approval)
                rprint(f"\n  [bold green]✔ Switched to Local Ollama:[/bold green] [yellow]{ollama_model}[/yellow]")
                rprint("  [dim]Type a prompt to chat or any shell command (e.g. ollama list).[/dim]\n")
            except Exception as _oe:
                rprint(f"  [red]Ollama switch error:[/red] {_oe}")
            continue

        elif lower.startswith(("/model ", "model ")):
            raw_arg = user_input.split(None, 1)[1].strip()
            try:
                from backend.services.agent.orchestrator import AgentOrchestrator
                from backend.services.gemini.client import list_ollama_models
                p = get_active_provider(cfg)
                new_model = raw_arg

                # Support explicit provider:model prefix (except Ollama tag suffixes like qwen3.8:27b)
                if ":" in raw_arg and raw_arg.split(":", 1)[0].lower() in ("gemini", "ollama", "openai", "anthropic"):
                    p, new_model = raw_arg.split(":", 1)
                    p = p.lower().strip()
                    new_model = new_model.strip()
                else:
                    # Auto-detect Ollama model if it matches an installed local model
                    installed_names = {m["name"] for m in list_ollama_models()}
                    if raw_arg in installed_names or "/" in raw_arg:
                        p = "ollama"
                    elif raw_arg.startswith(("gpt-", "o1", "o3", "o4")):
                        p = "openai"
                    elif raw_arg.startswith("claude-"):
                        p = "anthropic"
                    elif raw_arg.startswith("gemini-"):
                        p = "gemini"

                if p in ("gemini", "openai", "anthropic"):
                    key_env = f"{p.upper()}_API_KEY"
                    if not os.environ.get(key_env) or os.environ.get(key_env) == "your_key_here":
                        rprint(f"  [yellow]⚠ No {key_env} set yet. Run [bold]provider[/bold] to add your key or [bold]/ollama[/bold] for offline local models.[/yellow]")
                        continue

                _sync_provider_env(p, model=new_model)
                cfg["active"] = p
                cfg[f"{p}_model"] = new_model
                save_config(cfg)
                orchestrator = AgentOrchestrator(approval_callback=_interactive_risk_approval)
                rprint(f"[green]  ✔  Switched live to: [cyan]{p.upper()}[/cyan] ([yellow]{new_model}[/yellow])[/green]")
            except Exception as _me:
                rprint(f"  [red]Model switch error:[/red] {_me}")
            continue

        elif lower in ("/models", "models", "list models", "ollama models", "/ollama models"):
            _show_models_menu(cfg, orchestrator)
            continue

        elif lower in ("reset", "reset config", "resetconfig", "reset setup"):
            if CONFIG_FILE.exists():
                CONFIG_FILE.unlink()
            cfg = {}
            chat_history.clear()
            rprint("[bold red]  Config and session history cleared. Re-running setup wizard...[/bold red]")
            rprint("[dim]  Choose [bold]1[/bold] Gemini | [bold]2[/bold] Local Ollama | [bold]3[/bold] OpenAI | [bold]4[/bold] Claude | [bold]5[/bold] Demo[/dim]")
            try:
                from backend.setup_wizard import reset_config
                reset_config()
                load_dotenv(ROOT / ".env", override=True)
                cfg = initialize_from_env()
                from backend.core.config import reload_settings
                reload_settings()
                from backend.services.agent.orchestrator import AgentOrchestrator
                orchestrator = AgentOrchestrator(approval_callback=_interactive_risk_approval)
                new_provider = get_active_provider(cfg).upper()
                new_model = get_model_name(cfg, orchestrator)
                rprint(f"\n  [bold green]✔ Active AI:[/bold green] [cyan]{new_provider}[/cyan] ([yellow]{new_model}[/yellow])")
                if new_provider.lower() == "ollama":
                    rprint("  [dim]Local Ollama active — ready offline with zero rate limits![/dim]")
                rprint("")
            except Exception as _re_err:
                rprint(f"  [yellow]Setup wizard error: {_re_err}[/yellow]")
                cfg = setup_provider(cfg)
                from backend.services.agent.orchestrator import AgentOrchestrator
                orchestrator = AgentOrchestrator(approval_callback=_interactive_risk_approval)
            continue

        # ── Direct Shell Command Routing (after built-ins, before AI) ──────
        # Handles: ollama list, ls -la, nmap 192.168.1.1, ip a, !any_command, etc.

        # ── /osint command ────────────────────────────────────────────────────
        elif (lower.startswith(("/osint", "osint ")) or lower in ("osint", "osint framework")):
            await _run_osint_cli(user_input, lower)
            continue

        # ─────────────────────────────────────────────────────────────────────
        try:
            from backend.services.system_executor import is_direct_shell_command, is_interactive_command
            _is_shell, _shell_cmd = is_direct_shell_command(user_input)
        except Exception:
            _is_shell, _shell_cmd = False, ""

        if _is_shell and _shell_cmd:
            if is_interactive_command(_shell_cmd):
                from backend.services.terminal_launcher import open_terminal
                rprint(f"\n  [bold cyan]🖥️  Opening interactive session:[/bold cyan] [yellow]{_shell_cmd}[/yellow]")
                result = open_terminal(_shell_cmd, title=f"KaliAI — {_shell_cmd[:40]}")
                if isinstance(result, str):
                    rprint(f"  [bold red]✘[/bold red] {result}")
                else:
                    rprint("  [bold green]✔[/bold green]  Terminal opened!")
            else:
                from backend.services.system_executor import run_system_command
                rprint(f"\n  [dim]⚡ [bold cyan]$ {_shell_cmd}[/bold cyan][/dim]")
                result = await run_system_command(_shell_cmd, timeout=120)
                output = result.to_output().strip()
                if output:
                    if HAS_RICH:
                        from rich.syntax import Syntax
                        console.print(Syntax(output, "bash", theme="monokai", line_numbers=False))
                    else:
                        print(output)
                elif result.success:
                    rprint("  [dim](command completed with no output)[/dim]")
                if not result.success:
                    rprint(f"  [red]Exit code {result.exit_code}[/red]")
            rprint("")
            continue

        # ── Intent-first: run ONLY what the user asked (no LLM, no assessment) ──
        if re.match(r"^(do|run|perform|execute|try)\b", user_input.strip(), re.I) or \
           any(k in user_input.lower() for k in ("sql injection", "sqli", "xss", "commix", "nuclei scan", "nikto scan", "port scan", "subdomain")):
            from backend.services.intent import run_intent, render_intent
            result = run_intent(user_input)
            rprint(f"  [bold cyan]Intent:[/bold cyan] {result['intent']}  [dim]→[/dim] "
                   f"[cyan]{', '.join(result['tools'])}[/cyan] on [cyan]{result['target'] or '?'}[/cyan]")
            for line in render_intent(result).splitlines()[2:]:
                rprint(f"  {line}")
            rprint("")
            continue

        # ── Autonomous Scan Mode vs Conversational Chat Mode ──
        if is_scan_request(user_input, has_target=bool(persistent_target)):
            scan_target = persistent_target
            if not scan_target:
                from backend.services.agent.orchestrator import extract_effective_target
                extracted = extract_effective_target(user_input, None)
                if extracted and extracted != "localhost":
                    scan_target = extracted

            if orchestrator.is_demo_mode:
                # With no provider configured the LLM cannot drive tools, but the
                # attack pipeline still talks to the target. Run it for real.
                rprint("  [yellow]No AI provider configured - running the live attack pipeline directly.[/yellow]")
                await _run_live_attack(scan_target or "localhost")
            else:
                if HAS_RICH:
                    with console.status("[bold cyan]  Engaging security tool pipeline...[/bold cyan]", spinner="dots"):
                        await asyncio.sleep(0.3)
                await run_assessment(orchestrator, objective=user_input, target=scan_target, history=chat_history)

        else:
            # Conversational Chat (with execute_command & terminal tools enabled)
            await run_chat(orchestrator, message=user_input, history=chat_history)


# ─── Entry Point ─────────────────────────────────────────────────
async def main() -> None:
    parser = argparse.ArgumentParser(
        description="Kali x Whiark AI — Autonomous Cybersecurity Terminal Operator (Chatbot: Kali AI)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              python cli.py                                    # Interactive REPL
              python cli.py -o "nmap scan" -t localhost        # One-shot scan
              python cli.py -o "what is sql injection"         # One-shot chat
              python cli.py -o "full assessment" -t 192.168.1.1
              python cli.py -o "attack http://demo.testfire.net"   # live attack chain
              python cli.py --no-color
        """)
    )
    parser.add_argument("-o", "--objective", type=str, help="One-shot objective")
    parser.add_argument("-t", "--target",    type=str, help="Scan target (IP, hostname, URL)")
    parser.add_argument("--no-color",        action="store_true", help="Disable Rich styling")
    parser.add_argument("--setup",           action="store_true", help="Force provider setup")
    args = parser.parse_args()

    global HAS_RICH
    if args.no_color:
        HAS_RICH = False

    # Windows consoles default to cp1252, which cannot encode the ASCII banner or
    # report typography (and crashes whenever output is redirected).
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    # Load / initialize config
    cfg = initialize_from_env()

    # NO-LLM attack path: if a one-shot attack was passed, run the
    # deterministic engine immediately — no provider, no API key, no model.
    if args.objective and args.objective.strip().lower().startswith(("attack ", "/attack ", "autoattack ", "attack-file ")):
        _obj = args.objective.strip()
        if _obj.lower().startswith("attack-file"):
            await _run_attack_file_cli(_obj.split(None, 1)[1] if " " in _obj else "", None)
        else:
            await _run_live_attack(_obj.split(" ", 1)[1].strip() if " " in _obj else (args.target or "localhost"))
        return

    # Run setup wizard if no active provider is configured or --setup flag
    env_active = os.environ.get("ACTIVE_PROVIDER", "").strip().lower()
    needs_gemini_key = (
        env_active == "gemini"
        and os.environ.get("GEMINI_API_KEY", "") in ("", "your_key_here")
    )
    if args.setup or not env_active or not cfg.get("active") or needs_gemini_key:
        try:
            from backend.setup_wizard import run_setup_wizard
            run_setup_wizard(force=bool(args.setup or not env_active or needs_gemini_key))
            load_dotenv(ROOT / ".env", override=True)
            cfg = initialize_from_env()
        except Exception as _we:
            rprint(f"[yellow]  ⚠  Setup wizard error: {_we}. Falling back to provider selector.[/yellow]")
            if not cfg:
                cfg = setup_provider(cfg)

    # Import backend
    try:
        from backend.services.agent.orchestrator import AgentOrchestrator
    except ImportError as e:
        rprint(f"[bold red][ERROR] Failed to import backend: {e}[/bold red]")
        rprint("[dim]Make sure you're running from the project root directory.[/dim]")
        sys.exit(1)

    orchestrator = AgentOrchestrator(approval_callback=_interactive_risk_approval)
    provider = get_active_provider(cfg)

    # Kick off background OSINT data refresh (WhatsMyName + OSINT-Framework cache)
    try:
        from backend.services.osint.data_manager import refresh_data_async
        refresh_data_async()
    except Exception:
        pass

    # One-shot mode
    if args.objective:
        print_banner(orchestrator.is_demo_mode, provider, get_model_name(cfg, orchestrator))
        _one_shot = args.objective.strip()
        if _one_shot.lower() in ("inventory", "tools installed", "system tools", "tool inventory"):
            _print_inventory()
        elif _one_shot.lower().startswith(("needs ", "tools for ")):
            await _needs_flow(_one_shot.split("needs ", 1)[1].strip()
                              if _one_shot.lower().startswith("needs ")
                              else _one_shot.split("for ", 1)[1].strip())
        elif _one_shot.lower().startswith(("install ", "tools install ", "tool install ")):
            await _install_flow(_one_shot.split("install ", 1)[1].strip())
        elif _one_shot.lower().startswith(("attack ", "/attack ", "autoattack ")):
            await _run_live_attack(_one_shot.split(" ", 1)[1].strip() or (args.target or "localhost"))
        elif is_scan_request(args.objective, has_target=bool(args.target)):
            await run_assessment(orchestrator, objective=args.objective, target=args.target)
        else:
            await run_chat(orchestrator, message=args.objective, history=[])
    else:
        await interactive_loop(orchestrator, cfg)


if __name__ == "__main__":
    asyncio.run(main())
