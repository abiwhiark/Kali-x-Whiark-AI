"""Update initial_user_msg dump database guidance in orchestrator.py"""

OLD = '''            if any(kw in obj_lower for kw in ["dump database", "dump db", "dump tables", "extract database", "enumerate database", "get databases", "list databases", "dump data"]):
                exploit_guidance = (
                    "EXPLOITATION TASK — DATABASE DUMP:\\n"
                    "The user wants to dump databases via SQL injection. Follow this sequence:\\n"
                    "1. Call `sqlmap_exploit` with action='dbs' to enumerate all databases.\\n"
                    "2. If databases found, call `sqlmap_exploit` with action='tables' and the database name.\\n"
                    "3. If tables found, call `sqlmap_exploit` with action='dump' to extract the data.\\n"
                    "Do NOT run nmap, curl_probe, gobuster, or other recon tools — go straight to sqlmap_exploit.\\n"
                    "If sqlmap is not installed, tell the user: sudo apt install sqlmap"
                )
            elif any(kw in obj_lower for kw in ["exploit sql", "sql inject", "sqli", "test for sql"]):
                exploit_guidance = (
                    "SQL INJECTION TASK:\\n"
                    "1. Call `sqlmap_scan` to detect injectable parameters.\\n"
                    "2. If SQLi confirmed, call `sqlmap_exploit` with action='dbs' to enumerate databases.\\n"
                    "3. Continue dumping if requested. Report all injectable parameters with CVSS severity.\\n"
                    "Do NOT run gobuster or unrelated tools unless the user asked for them."
                )'''

NEW = '''            if any(kw in obj_lower for kw in ["dump database", "dump db", "dump tables", "extract database", "enumerate database", "get databases", "list databases", "dump data"]):
                exploit_guidance = (
                    "EXPLOITATION TASK — DATABASE DUMP:\\n"
                    "The user wants to dump databases via SQL injection. Follow this EXACT sequence:\\n"
                    "1. Call `target_check` first to verify the target is online. If UNREACHABLE, stop and report.\\n"
                    "2. If online: call `sqlmap_exploit` with action='dbs' to enumerate all databases.\\n"
                    "   If the URL has no query params, sqlmap_exploit will auto-discover injectable endpoints.\\n"
                    "3. If databases found: call `sqlmap_exploit` with action='tables' and the database name.\\n"
                    "4. If tables found: call `sqlmap_exploit` with action='dump' to extract data.\\n"
                    "5. If sqlmap fails: call `http_sqli_test` as a pure-Python fallback.\\n"
                    "Do NOT run nmap, curl_probe, gobuster — go straight to target_check then sqlmap_exploit.\\n"
                    "If the target is offline, tell the user clearly and suggest: testphp.vulnweb.com"
                )
            elif any(kw in obj_lower for kw in ["exploit sql", "sql inject", "sqli", "test for sql"]):
                exploit_guidance = (
                    "SQL INJECTION TASK:\\n"
                    "1. Call `target_check` first to verify the target is online.\\n"
                    "2. Call `http_sqli_test` for quick pure-Python SQLi confirmation.\\n"
                    "3. Call `sqlmap_scan` for full automated detection.\\n"
                    "4. If SQLi confirmed: call `sqlmap_exploit` with action='dbs' to enumerate databases.\\n"
                    "Report all injectable parameters with CVSS severity.\\n"
                    "Do NOT run gobuster or unrelated tools unless the user asked."
                )'''

ORCHESTRATOR_PATH = r"c:\Users\whiar\.antigravity\kali ai\backend\services\agent\orchestrator.py"
content = open(ORCHESTRATOR_PATH, encoding="utf-8").read()
if 'dump database", "dump db"' in content:
    # Locate and replace
    old_start = content.find('            if any(kw in obj_lower for kw in ["dump database"')
    old_end = content.find('            elif any(kw in obj_lower for kw in ["xss"')
    if old_start != -1 and old_end != -1:
        new_content = content[:old_start] + NEW + "\n" + content[old_end:]
        open(ORCHESTRATOR_PATH, "w", encoding="utf-8").write(new_content)
        print("Done — initial_user_msg dump guidance updated")
    else:
        print(f"ERROR: start={old_start} end={old_end}")
else:
    print("ERROR: anchor not found")
