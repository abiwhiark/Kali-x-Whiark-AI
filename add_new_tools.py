"""Script to append target_check and http_sqli_test tools to _register_redteam_tools"""

NEW_TOOLS = '''
    # 9. Target Check (pre-flight reachability)
    registry.register(
        ToolDefinition(
            id="target_check",
            name="Target Reachability Check",
            description=(
                "Pre-flight DNS resolution and HTTP reachability check for any target. "
                "Verifies a host is online before running expensive tools like sqlmap or metasploit. "
                "Use FIRST before any exploitation or scan to avoid wasting time on offline targets. "
                "Returns: reachable=True/False, HTTP status code, error message if offline, "
                "and suggestions for alternative test targets."
            ),
            category=ToolCategory.RECON,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target URL or hostname (e.g. http://testphp.vulnweb.com or acunetix-art.com)",
                    },
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.LOW,
            timeout=15,
        ),
        _target_check,
    )

    # 10. Pure-Python SQLi Test (no sqlmap needed)
    registry.register(
        ToolDefinition(
            id="http_sqli_test",
            name="HTTP SQL Injection Tester (Pure Python)",
            description=(
                "Test for SQL injection vulnerabilities using pure Python — no sqlmap required. "
                "Tests boolean-blind and error-based SQLi on URL parameters by comparing responses. "
                "Automatically discovers common injectable endpoints if the base URL has no query params. "
                "Use as fallback when sqlmap is not installed, or for quick initial SQLi confirmation. "
                "Works on any URL with ?param=value format."
            ),
            category=ToolCategory.EXPLOITATION,
            input_schema={
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target URL (e.g. http://testphp.vulnweb.com/listproducts.php?cat=1)",
                    },
                },
                "required": ["target"],
            },
            status=ToolStatus.AVAILABLE,
            risk_level=RiskLevel.MEDIUM,
            timeout=60,
        ),
        _http_sqli_test,
    )
'''

REGISTRY_PATH = r"c:\Users\whiar\.antigravity\kali ai\backend\services\tool_registry\registry.py"
content = open(REGISTRY_PATH, encoding="utf-8").read()

# Insert before the last closing of _register_redteam_tools
# The function ends after: _real_reverse_shell_handler,\n    )\n
ANCHOR = "_real_reverse_shell_handler,\n    )\n"
idx = content.find(ANCHOR)
if idx == -1:
    print("ERROR: anchor not found")
    # Try alternate
    ANCHOR = "_real_reverse_shell_handler,\r\n    )\r\n"
    idx = content.find(ANCHOR)
    print(f"Alt anchor found at: {idx}")
else:
    insert_at = idx + len(ANCHOR)
    new_content = content[:insert_at] + NEW_TOOLS + content[insert_at:]
    open(REGISTRY_PATH, "w", encoding="utf-8").write(new_content)
    print(f"Done. New size: {len(new_content)} chars")
