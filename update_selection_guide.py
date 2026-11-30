"""Update SELECTION GUIDE in orchestrator.py"""

OLD = """SELECTION GUIDE:
     * Quick recon        → nmap_scan → whatweb_scan → nuclei_scan
     * SQL injection test → curl_probe → sqlmap_scan  (ONLY these two — no nmap flood)
     * SQL injection exploit → sqlmap_scan → sqlmap_exploit (action=dbs → tables → dump)
     * XSS testing        → curl_probe → nuclei_scan (xss templates) → xss_exploit
     * XSS exploitation   → xss_exploit
     * LFI testing        → lfi_exploit
     * RCE / cmd inject   → rce_test
     * Reverse shell      → msfvenom_payload → reverse_shell_handler
     * Metasploit exploit → metasploit (set module + options)"""

NEW = """SELECTION GUIDE:
     * ALWAYS start exploit/attack tasks with target_check to confirm the target is online!
     * Quick recon        → nmap_scan → whatweb_scan → nuclei_scan
     * SQL injection test → target_check → http_sqli_test → sqlmap_scan (no nmap/gobuster flood)
     * SQL injection exploit → target_check → sqlmap_exploit (action=dbs → tables → dump)
     * SQLi (no sqlmap)   → target_check → http_sqli_test (pure Python, confirms SQLi without sqlmap)
     * XSS testing        → target_check → xss_exploit
     * XSS exploitation   → target_check → xss_exploit
     * LFI testing        → target_check → lfi_exploit
     * RCE / cmd inject   → target_check → rce_test
     * Reverse shell      → msfvenom_payload → reverse_shell_handler
     * Metasploit exploit → target_check → metasploit (set module + options)"""

ORCHESTRATOR_PATH = r"c:\Users\whiar\.antigravity\kali ai\backend\services\agent\orchestrator.py"
content = open(ORCHESTRATOR_PATH, encoding="utf-8").read()
if OLD in content:
    new_content = content.replace(OLD, NEW, 1)
    open(ORCHESTRATOR_PATH, "w", encoding="utf-8").write(new_content)
    print("Done — SELECTION GUIDE updated")
else:
    print("ERROR: OLD string not found")
    idx = content.find("SELECTION GUIDE")
    print(repr(content[idx:idx+400]))
