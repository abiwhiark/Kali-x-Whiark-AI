"""Fix garbled try: line and insert /osint CLI handler in cli.py."""
import pathlib

cli_path = pathlib.Path("cli.py")
content = cli_path.read_text(encoding="utf-8")

OLD = (
    "        # Handles: ollama list, ls -la, nmap 192.168.1.1, ip a, !any_command, etc."
    "        try:\n"
    "            from backend.services.system_executor import is_direct_shell_command, is_interactive_command"
)

NEW = """\
        # Handles: ollama list, ls -la, nmap 192.168.1.1, ip a, !any_command, etc.

        # ── /osint command ────────────────────────────────────────────────────
        elif (lower.startswith(("/osint", "osint ")) or lower in ("osint", "osint framework")):
            await _run_osint_cli(user_input, lower)
            continue

        # ─────────────────────────────────────────────────────────────────────
        try:
            from backend.services.system_executor import is_direct_shell_command, is_interactive_command"""

if OLD in content:
    content = content.replace(OLD, NEW, 1)
    cli_path.write_text(content, encoding="utf-8")
    print("OK: replaced and inserted /osint block")
else:
    # Show what's actually there
    idx = content.find("# Handles: ollama list")
    print("NOT FOUND. Actual text around marker:")
    print(repr(content[idx - 10 : idx + 300]))
