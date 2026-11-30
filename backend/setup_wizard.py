"""
Kali AI - Multi-Provider Setup Wizard
=====================================
Supports Google Gemini, Local Ollama (auto-detecting installed models),
OpenAI GPT, Anthropic Claude, and Offline Demo Mode.
Automatically writes to .env and reloads runtime configuration live.
"""

from __future__ import annotations

import getpass
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"

C = {
    "RED":    "\033[91m",
    "GREEN":  "\033[92m",
    "YELLOW": "\033[93m",
    "CYAN":   "\033[96m",
    "BOLD":   "\033[1m",
    "DIM":    "\033[2m",
    "RESET":  "\033[0m",
}

_PROVIDER_ENV_KEYS = (
    "ACTIVE_PROVIDER",
    "GEMINI_API_KEY",
    "GEMINI_MODEL",
    "OPENAI_API_KEY",
    "OPENAI_MODEL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_MODEL",
    "OLLAMA_MODEL",
    "OLLAMA_HOST",
)


def _c(color: str, text: str) -> str:
    return f"{C.get(color, '')}{text}{C['RESET']}"


def _banner() -> None:
    print(_c("CYAN", """
╔══════════════════════════════════════════════════════════════╗
║              ⚡ WHIARK × KALI AI — SETUP ⚡                  ║
╚══════════════════════════════════════════════════════════════╝"""))


def _read_env() -> dict[str, str]:
    """Read existing .env into a dict."""
    env: dict[str, str] = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def _write_env(env: dict[str, str]) -> None:
    """Write dict back to .env preserving comments from .env.example."""
    example = ROOT / ".env.example"
    if example.exists():
        lines = []
        written_keys: set[str] = set()
        for line in example.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                k = stripped.split("=", 1)[0].strip()
                if k in env:
                    lines.append(f"{k}={env[k]}")
                    written_keys.add(k)
                else:
                    lines.append(line)
            else:
                lines.append(line)
        for k, v in env.items():
            if k not in written_keys:
                lines.append(f"{k}={v}")
        ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    else:
        lines = [f"{k}={v}" for k, v in env.items()]
        ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _get_installed_ollama(host: str = "") -> list[dict]:
    try:
        from backend.services.gemini.client import list_ollama_models
        return list_ollama_models(host)
    except Exception:
        return []


def _choose_from_list(title: str, options: list[tuple[str, str]], default_idx: int = 1) -> str:
    """Display a numbered menu of (value, label) pairs and allow picking by number or typing a custom value."""
    print(f"\n  {_c('BOLD', title)}")
    for idx, (val, label) in enumerate(options, 1):
        suffix = f"  {_c('DIM', label)}" if label else ""
        print(f"    {_c('CYAN', str(idx))}. {val}{suffix}")
    raw = input(f"\n  Select model [1-{len(options)} or custom name] [{default_idx}]: ").strip()
    if not raw:
        return options[default_idx - 1][0]
    if raw.isdigit():
        num = int(raw)
        if 1 <= num <= len(options):
            return options[num - 1][0]
    return raw


def _read_secret(prompt_text: str, existing: str = "") -> str:
    """Prompt for an API key using hidden input, keeping existing value on Enter."""
    if existing and existing != "your_key_here":
        masked = existing[:6] + "••••••••" + existing[-4:] if len(existing) > 10 else "••••••••"
        print(f"  {_c('YELLOW', 'Current key:')} {masked} {_c('DIM', '(Press Enter to keep, or paste new key)')}")
    try:
        key = getpass.getpass(f"  {prompt_text}").strip()
    except Exception:
        key = input(f"  {prompt_text}").strip()
    if not key and existing and existing != "your_key_here":
        return existing
    return key


def run_setup_wizard(force: bool = False, **kwargs) -> dict[str, str]:
    """
    Multi-provider interactive setup wizard:
      1. Google Gemini (Cloud)
      2. Local Ollama  (Offline — auto-detects installed models)
      3. OpenAI GPT    (Cloud)
      4. Anthropic Claude (Cloud)
      5. Offline Demo Mode
    """
    env = _read_env()

    existing_active = env.get("ACTIVE_PROVIDER", "").lower()
    existing_key = env.get("GEMINI_API_KEY", "")

    if not force:
        if existing_active == "ollama":
            return env
        if existing_active == "openai" and env.get("OPENAI_API_KEY"):
            return env
        if existing_active == "anthropic" and env.get("ANTHROPIC_API_KEY"):
            return env
        if existing_active == "demo":
            return env
        if existing_key and existing_key != "your_key_here":
            return env

    ollama_host = env.get("OLLAMA_HOST", os.environ.get("OLLAMA_HOST", "http://localhost:11434"))
    installed_ollama = _get_installed_ollama(ollama_host)

    if installed_ollama:
        names_preview = ", ".join(m["name"] for m in installed_ollama[:3])
        if len(installed_ollama) > 3:
            names_preview += f", +{len(installed_ollama) - 3} more"
        ollama_note = _c("GREEN", f"(Offline — detected: {names_preview})")
    else:
        ollama_note = _c("DIM", "(Offline local models — no rate limits)")

    # Prefer Ollama as default suggestion if local models exist & no valid AIza Gemini key is configured
    default_choice = "2" if (installed_ollama and not existing_key.startswith("AIza")) else "1"

    _banner()
    print(f"\n  {_c('BOLD', 'Choose AI Provider / Model:')}")
    print(f"    {_c('CYAN', '1')}. Google Gemini        {_c('DIM', '(Cloud — requires Google AI Studio key)')}")
    print(f"    {_c('CYAN', '2')}. Local Ollama         {ollama_note}")
    print(f"    {_c('CYAN', '3')}. OpenAI ChatGPT / GPT {_c('DIM', '(Cloud — requires OpenAI API key)')}")
    print(f"    {_c('CYAN', '4')}. Anthropic Claude     {_c('DIM', '(Cloud — requires Anthropic API key)')}")
    print(f"    {_c('CYAN', '5')}. Offline Demo Mode    {_c('DIM', '(No API key needed, simulated tools)')}\n")

    choice = ""
    while not choice:
        raw = input(f"  Choose Provider [1-5] (Enter = {default_choice}): ").strip().lower()
        choice = raw or default_choice
        alias_map = {
            "1": "1", "gemini": "1", "google": "1",
            "2": "2", "ollama": "2", "local": "2",
            "3": "3", "openai": "3", "gpt": "3", "chatgpt": "3",
            "4": "4", "anthropic": "4", "claude": "4",
            "5": "5", "demo": "5", "offline": "5",
        }
        if choice in alias_map:
            choice = alias_map[choice]
        else:
            print(f"  {_c('YELLOW', 'Please enter 1, 2, 3, 4, or 5.')}")
            choice = ""

    if choice == "2":
        # ── Local Ollama ──
        if installed_ollama:
            opts = [(m["name"], f"({m['size_gb']} GB)" if m.get("size_gb") else "") for m in installed_ollama]
            # Default to compact/responsive model if available
            default_idx = 1
            for i, m in enumerate(installed_ollama, 1):
                if 0 < m.get("size_gb", 0) < 12.0:
                    default_idx = i
                    break
            ollama_model = _choose_from_list("Installed Local Ollama Models:", opts, default_idx=default_idx)
        else:
            print(f"\n  {_c('YELLOW', '⚠ Ollama server not detected or no models pulled yet at')} {ollama_host}")
            print(f"  {_c('DIM', 'Start Ollama with: ollama serve   |   Pull model: ollama pull qwen2.5:7b')}")
            opts = [
                ("kali-cyber", "(Custom cybersecurity Modelfile)"),
                ("qwen2.5:7b", "(Fast tool-calling 7B model)"),
                ("CyberCrew/notmythos-8b:latest", "(8B cybersecurity model)"),
                ("llama3.1:8b", "(Meta Llama 3.1 8B)"),
            ]
            ollama_model = _choose_from_list("Ollama Model Options:", opts, default_idx=1)

        env["ACTIVE_PROVIDER"] = "ollama"
        env["OLLAMA_MODEL"] = ollama_model
        env["OLLAMA_HOST"] = ollama_host
        print(f"\n  {_c('GREEN', f'✔ Configured Local Ollama ({ollama_model} @ {ollama_host})!')}")
        if not installed_ollama:
            print(f"  {_c('DIM', f'Make sure Ollama is running (ollama serve) and model exists (ollama pull {ollama_model})')}")

    elif choice == "3":
        # ── OpenAI GPT ──
        print(f"\n  {_c('BOLD', 'Enter your OpenAI API Key:')}")
        print(f"  {_c('DIM', 'Get your key at: https://platform.openai.com/api-keys')}\n")
        key = _read_secret("OpenAI API Key: ", env.get("OPENAI_API_KEY", ""))
        if key:
            model = _choose_from_list(
                "Choose OpenAI Model:",
                [
                    ("gpt-4o-mini", "(Fast & economical — recommended)"),
                    ("gpt-4o", "(Most capable flagship)"),
                    ("o3-mini", "(Reasoning model)"),
                ],
                default_idx=1,
            )
            env["ACTIVE_PROVIDER"] = "openai"
            env["OPENAI_API_KEY"] = key
            env["OPENAI_MODEL"] = model
            print(f"\n  {_c('GREEN', f'✔ Configured OpenAI GPT ({model})!')}")
        else:
            env["ACTIVE_PROVIDER"] = "demo"
            print(f"\n  {_c('YELLOW', '⚠ No key entered — falling back to Demo Mode.')}")

    elif choice == "4":
        # ── Anthropic Claude ──
        print(f"\n  {_c('BOLD', 'Enter your Anthropic API Key:')}")
        print(f"  {_c('DIM', 'Get your key at: https://console.anthropic.com')}\n")
        key = _read_secret("Anthropic API Key: ", env.get("ANTHROPIC_API_KEY", ""))
        if key:
            model = _choose_from_list(
                "Choose Claude Model:",
                [
                    ("claude-3-5-haiku-20241022", "(Fast & economical)"),
                    ("claude-3-5-sonnet-20241022", "(High accuracy)"),
                    ("claude-sonnet-4-20250514", "(Claude Sonnet 4)"),
                ],
                default_idx=1,
            )
            env["ACTIVE_PROVIDER"] = "anthropic"
            env["ANTHROPIC_API_KEY"] = key
            env["ANTHROPIC_MODEL"] = model
            print(f"\n  {_c('GREEN', f'✔ Configured Anthropic Claude ({model})!')}")
        else:
            env["ACTIVE_PROVIDER"] = "demo"
            print(f"\n  {_c('YELLOW', '⚠ No key entered — falling back to Demo Mode.')}")

    elif choice == "5":
        # ── Offline Demo Mode ──
        env["ACTIVE_PROVIDER"] = "demo"
        print(f"\n  {_c('YELLOW', '✔ Offline Demo Mode active.')}")
        print(f"  {_c('DIM', 'Run provider or /ollama anytime to switch to a real LLM.')}")

    else:
        # ── Google Gemini ──
        print(f"\n  {_c('BOLD', 'Enter your Google Gemini API Key:')}")
        print(f"  {_c('DIM', 'Get your free AI Studio key at: https://aistudio.google.com/app/apikey')}")
        print(f"  {_c('DIM', '🔐 Keystrokes are hidden for security. Press Enter with no key for Demo Mode.')}\n")

        key = _read_secret("Gemini API Key: ", existing_key)

        if key:
            live_models: list[str] = []
            try:
                from backend.services.gemini.client import list_gemini_models
                live_models = list_gemini_models(key)
            except Exception:
                live_models = []

            if live_models:
                opts = [(m, "(Available on your API key)" if i == 0 else "") for i, m in enumerate(live_models[:6])]
            else:
                opts = [
                    ("gemini-2.0-flash",        "(Recommended — works on all free AI Studio keys)"),
                    ("gemini-2.0-flash-lite",   "(Lightweight — fastest on free keys)"),
                    ("gemini-2.5-flash",        "(Gemini 2.5 Flash if enabled on your key)"),
                    ("gemini-3-flash-preview",  "(Preview — may require special access)"),
                    ("gemini-3.1-pro-preview",  "(Pro Preview — may require special access)"),
                ]
            model = _choose_from_list(
                "Choose Gemini Model:",
                opts,
                default_idx=0,
            )
            env["ACTIVE_PROVIDER"] = "gemini"
            env["GEMINI_API_KEY"] = key
            env["GEMINI_MODEL"] = model
            print(f"\n  {_c('GREEN', '✔ API key saved!')}")
            print(f"  {_c('GREEN', f'✔ Configured Google Gemini ({model})')}")
        else:
            env["ACTIVE_PROVIDER"] = "demo"
            env["GEMINI_API_KEY"] = ""
            env["GEMINI_MODEL"] = "gemini-3-flash-preview"
            print(f"\n  {_c('YELLOW', '⚠ No key entered — running in Demo Mode.')}")
            print(f"  {_c('DIM', 'Configure Ollama, Gemini, OpenAI, or Claude anytime with: provider')}")

    # Common pentest limits
    env.setdefault("ALLOWED_TARGETS", "*")
    env.setdefault("MAX_AGENT_ITERATIONS", "10")
    env.setdefault("MAX_TOOL_CALLS", "15")
    env.setdefault("TOOL_EXECUTION_TIMEOUT", "120")

    _write_env(env)

    # Sync back to process environment cleanly (removing cleared stale keys)
    for k in _PROVIDER_ENV_KEYS:
        if k in env and env[k]:
            os.environ[k] = env[k]
        elif k in env and env[k] == "":
            os.environ.pop(k, None)
    for k, v in env.items():
        if k not in _PROVIDER_ENV_KEYS:
            os.environ[k] = v

    try:
        from backend.core.config import reload_settings
        reload_settings()
    except Exception:
        pass

    print(f"  {_c('GREEN', '✔ Updated .env file automatically!')}\n")
    return env


def change_api_key(provider: str = "") -> None:
    """Mid-session provider / key update."""
    run_setup_wizard(force=True)


def reset_config() -> None:
    """Clear stored provider credentials/config and re-run setup wizard."""
    if ENV_FILE.exists():
        ENV_FILE.unlink()
    for k in _PROVIDER_ENV_KEYS:
        os.environ.pop(k, None)
    try:
        from backend.core.config import reload_settings
        reload_settings()
    except Exception:
        pass
    print("  Configuration cleared. Select your AI provider and model below:\n")
    run_setup_wizard(force=True)
