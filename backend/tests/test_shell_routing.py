"""
Unit tests for direct shell routing, AI tool-call parsing, Ollama model discovery,
multi-provider switching, and reset_config / setup_wizard behavior.
"""
import builtins
import io
import json
import os
import pytest

from backend.services.system_executor import (
    is_direct_shell_command,
    is_dangerous_ai_command,
    is_interactive_command,
)
from backend.services.gemini.client import (
    extract_tool_call_from_text,
    strip_think_blocks,
    list_ollama_models,
    create_ai_client,
    OllamaClient,
)
from backend.core.config import reload_settings


# ---------------------------------------------------------------------------
# is_direct_shell_command
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("cmd,expected_shell", [
    ("ollama list",          True),
    ("ollama serve",         True),
    ("ls -la /home",         True),
    ("ls -la",               True),
    ("ip a",                 True),
    ("ip addr",              True),
    ("nmap 192.168.1.1",     True),
    ("ifconfig",             True),
    ("whoami",               True),
    ("pwd",                  True),
    ("id",                   True),
    ("cat /etc/passwd",      True),
    ("docker ps",            True),
    ("!ls -la /tmp",         True),
    ("!ollama list",         True),
    ("$ uname -a",           True),
    ("/sh whoami",           True),
    # CLI flags on Kali tools -> shell, README natural-language scans -> AI
    ("nmap -sV 192.168.1.1",            True),
    ("sqlmap -u http://test.com --dbs", True),
    ("nmap scan on 192.168.1.1",        False),
    ("sqlmap on http://test.com",       False),
    # Natural language -> NOT shell
    ("what is sql injection?",          False),
    ("how does nmap work",              False),
    ("hi how are you",                  False),
    ("help me understand hacking",      False),
    ("explain metasploit",              False),
    ("tell me about burp suite",        False),
    ("write a python port scanner",     False),
    ("can you help me",                 False),
    ("could you explain",               False),
])
def test_is_direct_shell_command(cmd, expected_shell):
    is_shell, shell_cmd = is_direct_shell_command(cmd)
    assert is_shell is expected_shell, (
        f"Expected is_direct_shell_command({cmd!r}) -> {expected_shell}, got {is_shell}"
    )
    if expected_shell:
        assert isinstance(shell_cmd, str) and shell_cmd
    if cmd.startswith(("!", "$ ", "/sh ")) and expected_shell:
        assert not shell_cmd.startswith(("!", "$ ", "/sh "))


# ---------------------------------------------------------------------------
# is_dangerous_ai_command
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("cmd,expect_blocked", [
    ("rm -rf /",                  True),
    ("rm -rf /*",                 True),
    ("mkfs.ext4 /dev/sda",        True),
    ("dd if=/dev/zero of=/dev/sda", True),
    (":(){ :|:& };:",             True),
    ("shutdown -h now",           True),
    ("ls -la",                    False),
    ("ollama list",               False),
    ("nmap localhost",            False),
    ("cat /etc/os-release",       False),
])
def test_is_dangerous_ai_command(cmd, expect_blocked):
    blocked, reason = is_dangerous_ai_command(cmd)
    assert blocked is expect_blocked, (
        f"Expected is_dangerous_ai_command({cmd!r}) -> {expect_blocked}, got {blocked} ({reason})"
    )


# ---------------------------------------------------------------------------
# is_interactive_command
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("cmd,expected_interactive", [
    ("msfconsole",      True),
    ("vim /etc/hosts",  True),
    ("nano /etc/hosts", True),
    ("python",          True),
    ("python3",         True),
    ("ollama list",     False),
    ("nmap 127.0.0.1",  False),
    ("ls -la",          False),
    ("cat /etc/passwd", False),
])
def test_is_interactive_command(cmd, expected_interactive):
    assert is_interactive_command(cmd) is expected_interactive


# ---------------------------------------------------------------------------
# AI text parser & think stripping
# ---------------------------------------------------------------------------

def test_extract_tool_call_from_execute_bash():
    raw = "Okay let me check.\n<execute_bash> ollama list </execute_bash>"
    fc = extract_tool_call_from_text(raw, {"execute_command", "open_terminal"})
    assert fc == {"name": "execute_command", "args": {"command": "ollama list"}}


def test_extract_tool_call_from_qwen_tool_call_and_think():
    raw = (
        "<think>I should run execute_command</think>\n"
        '<tool_call>{"name": "execute_command", "arguments": {"command": "uname -a"}}</tool_call>'
    )
    fc = extract_tool_call_from_text(raw, {"execute_command"})
    assert fc == {"name": "execute_command", "args": {"command": "uname -a"}}
    assert strip_think_blocks("<think>hidden</think>\nVisible answer") == "Visible answer"


# ---------------------------------------------------------------------------
# Ollama model discovery & multi-provider setup / reset
# ---------------------------------------------------------------------------

def test_list_ollama_models_parses_tags(monkeypatch):
    import urllib.request

    class FakeResp:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def read(self):
            return json.dumps({
                "models": [
                    {"name": "CyberCrew/notmythos-8b:latest", "size": 2 * (1024 ** 3)},
                    {"name": "qwen3.8:27b", "size": 17 * (1024 ** 3)},
                ]
            }).encode("utf-8")

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=2.0: FakeResp())
    models = list_ollama_models("http://localhost:11434")
    assert [m["name"] for m in models] == ["CyberCrew/notmythos-8b:latest", "qwen3.8:27b"]
    assert models[0]["size_gb"] == 2.0
    assert models[1]["size_gb"] == 17.0


def test_create_ai_client_picks_installed_ollama_model(monkeypatch):
    import urllib.request

    class FakeResp:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def read(self):
            return json.dumps({
                "models": [
                    {"name": "qwen3.8:27b", "size": 17 * (1024 ** 3)},
                    {"name": "CyberCrew/notmythos-8b:latest", "size": 2 * (1024 ** 3)},
                ]
            }).encode("utf-8")

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=2.0: FakeResp())
    monkeypatch.setenv("ACTIVE_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_MODEL", "kali-cyber")
    reload_settings()

    client = create_ai_client()
    assert isinstance(client, OllamaClient)
    # Auto-picks compact installed model when placeholder 'kali-cyber' is absent
    assert client._model == "CyberCrew/notmythos-8b:latest"


def test_reset_config_clears_gemini_and_allows_ollama_selection(tmp_path, monkeypatch):
    import backend.setup_wizard as wiz

    fake_env = tmp_path / ".env"
    fake_example = tmp_path / ".env.example"
    fake_example.write_text(
        "ACTIVE_PROVIDER=\nGEMINI_API_KEY=your_key_here\nOLLAMA_MODEL=kali-cyber\n",
        encoding="utf-8",
    )
    fake_env.write_text(
        "ACTIVE_PROVIDER=gemini\nGEMINI_API_KEY=old_bad_key\nGEMINI_MODEL=gemini-1.5-flash\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(wiz, "ROOT", tmp_path)
    monkeypatch.setattr(wiz, "ENV_FILE", fake_env)
    monkeypatch.setenv("ACTIVE_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "old_bad_key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-1.5-flash")

    monkeypatch.setattr(
        wiz,
        "_get_installed_ollama",
        lambda host="": [
            {"name": "CyberCrew/notmythos-8b:latest", "size_gb": 2.0},
            {"name": "qwen3.8:27b", "size_gb": 17.0},
        ],
    )

    answers = iter(["2", "1"])  # Choose 2 (Local Ollama), then 1 (CyberCrew/notmythos-8b:latest)
    monkeypatch.setattr(builtins, "input", lambda prompt="": next(answers))

    wiz.reset_config()

    saved = wiz._read_env()
    assert saved["ACTIVE_PROVIDER"] == "ollama"
    assert saved["OLLAMA_MODEL"] == "CyberCrew/notmythos-8b:latest"
    assert os.environ.get("ACTIVE_PROVIDER") == "ollama"
    assert os.environ.get("OLLAMA_MODEL") == "CyberCrew/notmythos-8b:latest"
    assert "GEMINI_API_KEY" not in os.environ


def test_list_gemini_models_filters_and_sorts(monkeypatch):
    import urllib.request
    from backend.services.gemini.client import list_gemini_models

    class FakeResp:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def read(self):
            return json.dumps({
                "models": [
                    {"name": "models/text-embedding-004", "supportedGenerationMethods": ["embedContent"]},
                    {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
                    {"name": "models/gemini-3.1-pro-preview", "supportedGenerationMethods": ["generateContent"]},
                    {"name": "models/gemini-3-flash-preview", "supportedGenerationMethods": ["generateContent"]},
                    {"name": "models/imagen-3.0-generate-002", "supportedGenerationMethods": ["predict"]},
                ]
            }).encode("utf-8")

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=3.0: FakeResp())
    models = list_gemini_models("AQ.DummyTestKey")
    assert models[0] == "gemini-3-flash-preview"
    assert "gemini-3.1-pro-preview" in models
    assert "text-embedding-004" not in models
    assert "imagen-3.0-generate-002" not in models


def test_cli_scan_request_and_execute_command_registry():
    import cli
    from backend.services.system_executor import detect_system_query
    from backend.services.tool_registry.registry import create_registry

    # Actual network/web scans -> True
    assert cli.is_scan_request("can you scan localhost") is True
    assert cli.is_scan_request("scan localhost") is True
    assert cli.is_scan_request("nmap scan on testphp.vulnweb.com") is True
    assert cli.is_scan_request("/scan my system") is True

    # Conversational & local OS/storage/file tasks -> False (handled by chat + execute_command)
    assert cli.is_scan_request("what is sql injection?") is False
    assert cli.is_scan_request("scan my kal linux storage and tell me which are consuming high storage") is False
    assert cli.is_scan_request("scan my disk for large files") is False
    assert cli.is_scan_request("scan script.py for bugs") is False
    assert cli.is_scan_request("audit memory and running processes") is False

    # System query routing distinguishes storage vs RAM and skips conceptual questions
    storage_cmd = detect_system_query("scan my kal linux storage and tell me which are consuming high storage")
    assert storage_cmd is not None
    ram_cmd = detect_system_query("what is consuming my ram")
    assert ram_cmd is not None and ("free" in ram_cmd or "Memory" in ram_cmd)
    assert detect_system_query("how does disk space work in linux") is None

    r = create_registry()
    assert r.tool_exists("execute_command")


def test_gemini_handles_none_parts_and_preserves_thought_signature():
    import asyncio
    from types import SimpleNamespace
    from backend.services.gemini.client import GeminiClient
    from backend.services.tool_registry.registry import create_registry

    # 1. _parse_rest_response handles null content / null parts safely
    resp_null = GeminiClient._parse_rest_response({"candidates": [{"content": None, "finishReason": "SAFETY"}]})
    assert resp_null.text == ""
    assert resp_null.function_call is None

    # 2. _parse_rest_response captures raw_parts (including thoughtSignature)
    raw_parts = [{"functionCall": {"name": "execute_command", "args": {"command": "ls /usr"}}, "thoughtSignature": "sig123"}]
    resp_fc = GeminiClient._parse_rest_response({"candidates": [{"content": {"role": "model", "parts": raw_parts}}]})
    assert resp_fc.function_call == {"name": "execute_command", "args": {"command": "ls /usr"}}
    assert resp_fc.raw_parts == raw_parts

    # 3. _build_rest_payload preserves raw_parts when present on model_function_call
    payload = GeminiClient._build_rest_payload(
        [
            {"role": "user", "content": "what is in /usr"},
            {"role": "model_function_call", "name": "execute_command", "args": {"command": "ls /usr"}, "raw_parts": raw_parts},
            {"role": "function_result", "name": "execute_command", "content": {"stdout": "bin\nlib\n"}},
        ],
        [],
    )
    assert payload["contents"][1]["parts"] == raw_parts

    # 4. SDK response with Candidate.content.parts=None must not raise "'NoneType' object is not iterable"
    reg = create_registry()
    tools = [reg.get_definition("execute_command")]
    client = GeminiClient(api_key="AQ.Dummy", model="gemini-2.5-flash")

    calls = {"n": 0}

    def fake_generate_content(**kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return SimpleNamespace(candidates=[SimpleNamespace(
                content=SimpleNamespace(parts=None),
                finish_reason="MALFORMED_FUNCTION_CALL",
            )])
        return SimpleNamespace(candidates=[SimpleNamespace(
            content=SimpleNamespace(parts=[SimpleNamespace(
                function_call=None,
                text='{"tool_call": {"name": "execute_command", "arguments": {"command": "ls -la /usr"}}}',
            )]),
            finish_reason="STOP",
        )])

    client._client = SimpleNamespace(models=SimpleNamespace(generate_content=fake_generate_content))
    res = asyncio.run(client.chat([{"role": "user", "content": "what is there in /usr"}], tools))
    assert calls["n"] == 2
    assert "execute_command" in res.text

